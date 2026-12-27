package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/coronas2k/labwarden/server/internal/version"
)

// HostRepos is what a host's package manager answered on its last run: every
// installed OS package and the version it would install now.
type HostRepos struct {
	Age      int64         `json:"age"` // seconds since the host refreshed its package lists
	Packages []RepoPackage `json:"packages"`
}

// RepoPackage is one installed OS package.
type RepoPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Candidate string `json:"candidate,omitempty"` // newer version on offer, if any
	Origin    string `json:"origin,omitempty"`    // who published it, unless the distribution did
	Held      bool   `json:"held,omitempty"`
}

// maxListAge is how old a host's package lists may be, in seconds, to say
// that it is not offered a version.
const maxListAge = 7 * 24 * 3600

// replaceHostReposTx stores the answer of a finished run. A run without one
// removes the last: it no longer describes the host.
func replaceHostReposTx(ctx context.Context, tx *sql.Tx, hostID int64, r *HostRepos) error {
	if r == nil {
		_, err := tx.ExecContext(ctx, `DELETE FROM host_repos WHERE host_id = ?`, hostID)
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO host_repos(host_id, data, received_at) VALUES (?, ?, ?)
		ON CONFLICT(host_id) DO UPDATE SET data = excluded.data, received_at = excluded.received_at`, hostID, string(raw), time.Now().Unix())
	return err
}

// hostOffers is a host's answer by package name. Some packages, such as rpm
// kernels, are installed in several versions at once.
type hostOffers struct {
	recent   bool
	packages map[string][]RepoPackage
}

func loadHostOffers(ctx context.Context, q *sql.Tx) (map[int64]*hostOffers, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, data, received_at FROM host_repos`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*hostOffers{}
	for rows.Next() {
		var hostID, received int64
		var raw []byte
		if err := rows.Scan(&hostID, &raw, &received); err != nil {
			return nil, err
		}
		var r HostRepos
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("package offers of host %d: %w", hostID, err)
		}
		// The lists kept aging after the host reported them.
		recent := time.Now().Unix()-received <= maxListAge-r.Age
		o := &hostOffers{recent: recent, packages: make(map[string][]RepoPackage, len(r.Packages))}
		for _, p := range r.Packages {
			o.packages[p.Name] = append(o.packages[p.Name], p)
		}
		out[hostID] = o
	}
	return out, rows.Err()
}

// patchOffer is what a host said about the fix of one of its OS packages.
type patchOffer struct {
	state  offerState
	to     string // the version that brings the fix, when it is offered
	origin string // who published the installed build, unless the distribution did
	held   bool
}

type offerState int

const (
	offerUnknown offerState = iota // no answer, or not one to rely on
	offerReady                     // the host can install the fix now
	offerMissing                   // the host's repositories do not have it
)

// offer looks up what the finding's host can install. Only the packages of the
// host's own system count: the answer says nothing about other directories.
func (c *patchContext) offer(f *patchRawFinding) patchOffer {
	h := c.offers[f.hostID]
	if h == nil || f.targetName != "/" || !version.IsOSPackage(f.pkgType) {
		return patchOffer{}
	}
	// rpm reports an epoch of 0 that the SBOM leaves out.
	epochless := func(v string) string { return strings.TrimPrefix(v, "0:") }
	var o patchOffer
	known, update := false, "" // update is a newer build of another publisher
	for _, p := range h.packages[f.pkgName] {
		if epochless(p.Version) == epochless(f.pkgVersion) {
			known = true
			o.origin, o.held = p.Origin, p.Held
			if p.Origin != "" && p.Candidate != "" {
				update = p.Candidate
			}
		}
		to := p.Candidate
		if to == "" {
			to = p.Version
		}
		// Newer than the fix and still a finding: staying on it fixes nothing.
		if epochless(to) != epochless(f.pkgVersion) && version.Clears(to, f.fixVersions, f.pkgType) {
			o.state, o.to = offerReady, to
		}
	}
	switch {
	case !known: // installed or updated after the host answered
		return patchOffer{}
	case o.origin != "":
		// Comparing another publisher's version with the distribution's fix
		// proves nothing either way, but the update is there.
		o.state, o.to = offerUnknown, update
	case o.state == offerUnknown && h.recent:
		o.state = offerMissing
	}
	return o
}
