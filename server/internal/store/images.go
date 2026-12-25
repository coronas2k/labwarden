package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/registry"
)

// ContainerImage is one running container and the image it runs, as an agent
// reported it (validated and normalised by the API).
type ContainerImage struct {
	Container    string
	Ref          string
	Registry     string
	Repository   string
	Tag          string
	PinnedDigest string
	ImageID      string
	RepoDigest   string
	ImageCreated string // RFC 3339, "" = unknown
}

// ReplaceHostImages makes imgs the complete list of containers running on
// host: new ones are added, known ones refreshed, missing ones removed.
func (s *Store) ReplaceHostImages(ctx context.Context, host string, imgs []ContainerImage) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hostID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name=?`, host).Scan(&hostID); err != nil {
		return err
	}
	if err := replaceHostImagesTx(ctx, tx, hostID, imgs); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.bumpGen()
	return nil
}

func replaceHostImagesTx(ctx context.Context, tx *sql.Tx, hostID int64, imgs []ContainerImage) error {
	// The agent (agent/labwarden-agent.sh) scans one target per distinct
	// image_id and names it after the container's Config.Image (ref), or the
	// 12-char image_id prefix when the container was started from a bare ID.
	// Link each container to its target so its findings show on the image.
	targets := map[string]int64{}
	trows, err := tx.QueryContext(ctx, `SELECT name, id FROM targets WHERE host_id=? AND retired_at IS NULL`, hostID)
	if err != nil {
		return err
	}
	for trows.Next() {
		var name string
		var id int64
		if err := trows.Scan(&name, &id); err != nil {
			trows.Close()
			return err
		}
		targets[name] = id
	}
	if err := trows.Err(); err != nil {
		trows.Close()
		return err
	}
	trows.Close()
	targetIDs := make([]int64, len(imgs))
	byImageID := map[string]int64{}
	for i, c := range imgs {
		id := targets[c.Ref]
		if id == 0 {
			id = targets[shortID(c.ImageID)]
		}
		targetIDs[i] = id
		if id != 0 {
			byImageID[c.ImageID] = id
		}
	}
	for i, c := range imgs {
		if targetIDs[i] == 0 {
			// The agent deduplicates scans by image_id: two containers sharing
			// one image under different refs link to the same single target.
			targetIDs[i] = byImageID[c.ImageID]
		}
	}
	ts := now()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO container_images(host_id, container, ref, registry, repository, tag, pinned_digest, image_id, repo_digest, image_created, target_id, first_seen, last_seen)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(host_id, container) DO UPDATE SET
		  ref=excluded.ref, registry=excluded.registry, repository=excluded.repository, tag=excluded.tag,
		  pinned_digest=excluded.pinned_digest, image_id=excluded.image_id, repo_digest=excluded.repo_digest,
		  image_created=excluded.image_created, target_id=excluded.target_id, last_seen=excluded.last_seen,
		  first_seen=CASE WHEN container_images.image_id = excluded.image_id THEN container_images.first_seen ELSE excluded.first_seen END`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i, c := range imgs {
		var tid any
		if targetIDs[i] != 0 {
			tid = targetIDs[i]
		}
		if _, err := stmt.ExecContext(ctx, hostID, c.Container, c.Ref, c.Registry, c.Repository, c.Tag, c.PinnedDigest,
			c.ImageID, c.RepoDigest, c.ImageCreated, tid, ts, ts); err != nil {
			return err
		}
	}
	// Everything not reported has stopped running.
	q := `DELETE FROM container_images WHERE host_id=?`
	args := []any{hostID}
	if len(imgs) > 0 {
		names := make([]string, len(imgs))
		for i, c := range imgs {
			names[i] = c.Container
		}
		raw, err := json.Marshal(names)
		if err != nil {
			return err
		}
		q += ` AND container NOT IN (SELECT value FROM json_each(?))`
		args = append(args, string(raw))
	}
	_, err = tx.ExecContext(ctx, q, args...)
	return err
}

// ImageHost is a host running an image, with the containers that run it.
type ImageHost struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	TargetID   int64    `json:"target_id,omitempty"` // the scanned image target the containers link to
	Containers []string `json:"containers"`
}

// ImageRow is one image running somewhere: a repository and tag at one
// digest, across every host that runs it.
type ImageRow struct {
	Name         string      `json:"name"` // short form: nginx, ghcr.io/x/y
	Repository   string      `json:"repository"`
	Registry     string      `json:"registry"`
	Tag          string      `json:"tag"`
	Ref          string      `json:"ref"`
	PinnedDigest string      `json:"pinned_digest"`
	Digest       string      `json:"digest"` // the digest it was pulled at; "" = local build
	ImageID      string      `json:"image_id"`
	ImageCreated string      `json:"image_created"`
	Status       string      `json:"status"`
	Hosts        []ImageHost `json:"hosts"`
	Containers   int         `json:"containers"`
	FirstSeen    string      `json:"first_seen"`
	LastSeen     string      `json:"last_seen"`

	// Findings of the linked image targets, deduplicated across the targets
	// so N containers or M hosts running the same digest count once.
	Counts
	TargetID int64 `json:"target_id"`
	Vulns    int   `json:"vulns"`
	KEV      int   `json:"kev"`
	Score    int   `json:"score"`

	// From the last registry check of repository:tag.
	UpstreamDigest string `json:"upstream_digest"`
	Drift          bool   `json:"drift"` // the tag points at another build upstream
	NewestTag      string `json:"newest_tag"`
	NewestInMajor  string `json:"newest_in_major"`
	CheckedAt      string `json:"checked_at"`
	CheckError     string `json:"check_error"`  // why the last check did not finish
	UpdateSince    string `json:"update_since"` // since when an update is available
}

// ImageStatuses are the values of ImageRow.Status.
var ImageStatuses = []string{"local", "pinned", "unchecked", "current", "outdated", "not_found", "error"}

// imageStatusSQL works on the grouped columns of imageGroupSQL (g) joined
// with image_upstream (u). A check that failed after an earlier good one
// keeps the earlier result; check_error says why it is old.
const imageStatusSQL = `CASE
	WHEN g.digest = '' THEN 'local'
	WHEN g.tag = '' THEN 'pinned'
	WHEN u.outcome IS NULL OR u.outcome = 'not_allowed' THEN 'unchecked'
	WHEN u.outcome = 'not_found' THEN 'not_found'
	WHEN u.digest = '' THEN 'error'
	WHEN u.newest_tag <> '' OR (g.pinned_digest = '' AND u.digest <> g.digest) THEN 'outdated'
	WHEN u.listed_at IS NULL THEN 'error'
	ELSE 'current' END`

// driftSinceSQL: when upstream first pointed the tag (g) away from the
// running build: the first digest seen after the running one, or the first
// check when upstream never pointed at the running one.
const driftSinceSQL = `(SELECT MIN(d.first_seen) FROM image_upstream_digests d
	WHERE d.repository = g.repository AND d.tag = g.tag AND d.digest <> g.digest
	  AND d.first_seen >= COALESCE((SELECT r.first_seen FROM image_upstream_digests r
	    WHERE r.repository = g.repository AND r.tag = g.tag AND r.digest = g.digest), ''))`

// checkableImageSQL picks the containers (ci) whose image can be checked:
// pulled (or pinned) from a repository under a tag.
const checkableImageSQL = `ci.repository <> '' AND ci.tag <> '' AND (ci.repo_digest <> '' OR ci.pinned_digest <> '')`

// imageGroupBareSQL groups containers into images without building the
// members JSON array; used by MetricsSnapshot and ListImages COUNT(*).
const imageGroupBareSQL = `SELECT ci.repository, ci.tag, ci.pinned_digest, ci.repo_digest AS digest,
	MIN(ci.image_id) AS image_id
	FROM container_images ci JOIN hosts h ON h.id = ci.host_id%s
	GROUP BY ci.repository, ci.tag, ci.pinned_digest, CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END`

// imageGroupSQL groups containers into images. Local builds have no repo
// digest and are told apart by image ID. The %s takes the WHERE clause.
const imageGroupSQL = `SELECT ci.repository, ci.registry, ci.tag, ci.pinned_digest, ci.repo_digest AS digest,
	MIN(ci.ref) AS ref, MIN(ci.image_id) AS image_id, MIN(ci.image_created) AS image_created,
	COUNT(*) AS containers, COUNT(DISTINCT ci.host_id) AS hosts, MIN(ci.first_seen) AS first_seen, MAX(ci.last_seen) AS last_seen,
	COALESCE(MIN(ci.target_id), 0) AS target_id,
	json_group_array(json_object('id', h.id, 'name', h.name, 'container', ci.container, 'target', COALESCE(ci.target_id, 0))) AS members
	FROM container_images ci JOIN hosts h ON h.id = ci.host_id%s
	GROUP BY ci.repository, ci.tag, ci.pinned_digest, CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END`

// imageVulnSQL aggregates the active findings of the targets linked to each
// image group. The inner SELECT deduplicates findings across the group's
// distinct targets by (vuln, package, type, location) so several containers
// or hosts running the same digest do not multiply counts; the severity
// bucket comes from the highest sev_rank seen. Containers are reduced to one row
// per image and target first (gt), and images numbered (gid), so that each
// target's findings are read once and grouped by a number instead of the image's
// names. The %s takes the same WHERE clause as imageGroupSQL. Column letters
// match the Counts field order.
const imageVulnSQL = `SELECT repository, tag, pinned_digest, gkey,
	SUM(sev_rank=5) c, SUM(sev_rank=4) h, SUM(sev_rank=3) m, SUM(sev_rank=2) l,
	SUM(sev_rank=1) n, SUM(sev_rank=0) u, COUNT(*) t, SUM(fixable) f,
	COUNT(DISTINCT vuln_id) vulns, COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END) kev
	FROM (SELECT gt.gid, gt.repository, gt.tag, gt.pinned_digest, gt.gkey,
	    cf.vuln_id, MAX(cf.sev_rank) sev_rank, MAX(cf.kev) kev, MAX(cf.fix_state='fixed') fixable
	  FROM (SELECT repository, tag, pinned_digest, gkey, target_id,
	      DENSE_RANK() OVER (ORDER BY repository, tag, pinned_digest, gkey) gid
	    FROM (SELECT DISTINCT ci.repository, ci.tag, ci.pinned_digest,
	        CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END AS gkey, ci.target_id
	      FROM container_images ci JOIN hosts h ON h.id = ci.host_id%s)) gt
	  JOIN current_findings cf ON cf.target_id = gt.target_id AND cf.status IN ('open','acknowledged')
	  GROUP BY gt.gid, cf.vuln_id, cf.pkg_name, cf.pkg_type, cf.location)
	GROUP BY gid`

// imageScoreSQL weights deduplicated severities like scoreSQL does for hosts,
// plus a bonus per distinct KEV vulnerability.
const imageScoreSQL = `(COALESCE(v.c,0)*100 + COALESCE(v.h,0)*20 + COALESCE(v.m,0)*5 + COALESCE(v.l,0) + COALESCE(v.kev,0)*50)`

var imageSorts = map[string]string{
	"name":       "g.repository",
	"tag":        "g.tag",
	"hosts":      "g.hosts",
	"containers": "g.containers",
	"status":     "status",
	"created":    "g.image_created",
	"first_seen": "g.first_seen",
	"checked":    "u.checked_at",
	"severity":   "score",
	"vulns":      "vulns",
	"kev":        "kev",
	"findings":   "total",
}

// ImageFilter narrows the Images page.
type ImageFilter struct {
	Q          string
	HostID     int64
	Registry   string
	Status     string
	Vulnerable bool
	KEV        bool
	Severity   []string
}

// imageSevCols maps a severity name onto its deduplicated count column in
// imageVulnSQL; only these names ever reach SQL.
var imageSevCols = map[string]string{
	"Critical": "v.c", "High": "v.h", "Medium": "v.m",
	"Low": "v.l", "Negligible": "v.n", "Unknown": "v.u",
}

func (s *Store) ListImages(ctx context.Context, f ImageFilter, p Page) (*List[ImageRow], error) {
	p.norm()
	var inner where
	if f.Q != "" {
		inner.add(`(ci.repository LIKE ? ESCAPE '\' OR ci.tag LIKE ? ESCAPE '\' OR ci.container LIKE ? ESCAPE '\' OR h.name LIKE ? ESCAPE '\')`,
			like(f.Q), like(f.Q), like(f.Q), like(f.Q))
	}
	if f.HostID > 0 {
		inner.add("ci.host_id = ?", f.HostID)
	}
	if f.Registry != "" {
		inner.add("ci.registry = ?", f.Registry)
	}
	var outer where
	needStatus := f.Status != ""
	if needStatus {
		outer.add(imageStatusSQL+" = ?", f.Status)
	}
	sevWant := validImageSeverities(f.Severity)
	needVuln := f.Vulnerable || f.KEV || len(sevWant) > 0
	vulnSort := p.Sort == "severity" || p.Sort == "vulns" || p.Sort == "kev" || p.Sort == "findings"

	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	out := &List[ImageRow]{Items: []ImageRow{}, Page: p.Page, Size: p.Size}
	from := ` FROM (` + strings.Replace(imageGroupSQL, "%s", inner.sql(), 1) + `) g
		LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag` + outer.sql()
	args := append(append([]any{}, inner.args...), outer.args...)

	q := `SELECT g.repository, g.registry, g.tag, g.pinned_digest, g.digest, g.ref, g.image_id, g.image_created,
		` + imageStatusSQL + ` AS status, g.containers, g.first_seen, g.last_seen, g.members, g.target_id,
		COALESCE(u.digest, ''), COALESCE(` + driftSinceSQL + `, ''), COALESCE(u.newest_tag, ''), COALESCE(u.newest_in_major, ''),
		COALESCE(u.newest_since, ''), COALESCE(u.checked_at, ''), COALESCE(u.error, '')` + from

	if !needVuln && !vulnSort {
		// Paginate in SQL first so only the returned page's targets are scanned for findings.
		countFrom := ` FROM (` + strings.Replace(imageGroupBareSQL, "%s", inner.sql(), 1) + `) g`
		if needStatus {
			countFrom += ` LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag`
		}
		countFrom += outer.sql()
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+countFrom, args...).Scan(&out.Total); err != nil {
			return nil, err
		}
		if out.Total == 0 {
			return out, nil
		}
		q += p.orderBy(imageSorts, "name", "g.repository, g.tag, g.digest") + p.limit()
	} else {
		q += " ORDER BY g.repository, g.tag, g.digest"
	}

	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var items []ImageRow
	var itemTargets [][]int64
	for rows.Next() {
		var r ImageRow
		var members, driftSince, newestSince string
		if err := rows.Scan(&r.Repository, &r.Registry, &r.Tag, &r.PinnedDigest, &r.Digest, &r.Ref, &r.ImageID, &r.ImageCreated,
			&r.Status, &r.Containers, &r.FirstSeen, &r.LastSeen, &members, &r.TargetID,
			&r.UpstreamDigest, &driftSince, &r.NewestTag, &r.NewestInMajor, &newestSince, &r.CheckedAt, &r.CheckError); err != nil {
			rows.Close()
			return nil, err
		}
		r.upstream(driftSince, newestSince)
		r.Name = registry.ShortName(r.Repository)
		if r.Repository == "" { // started from an image ID
			r.Name = shortID(r.ImageID)
		}
		hosts, tids, err := imageHostsAndTargets(members)
		if err != nil {
			rows.Close()
			return nil, err
		}
		r.Hosts = hosts
		items = append(items, r)
		itemTargets = append(itemTargets, tids)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if err := loadImageVulnsTx(ctx, tx, items, itemTargets); err != nil {
		return nil, err
	}

	if !needVuln && !vulnSort {
		if items != nil {
			out.Items = items
		}
		return out, nil
	}

	// Filter by vulnerability predicates, sort by requested column, and paginate.
	filtered := items[:0]
	for _, r := range items {
		if f.Vulnerable && r.Total == 0 {
			continue
		}
		if f.KEV && r.KEV == 0 {
			continue
		}
		if len(sevWant) > 0 && !imageMatchesSeverity(r.Counts, sevWant) {
			continue
		}
		filtered = append(filtered, r)
	}
	out.Total = len(filtered)
	if out.Total == 0 {
		return out, nil
	}
	if vulnSort || p.Sort != "" {
		sortImageRows(filtered, p)
	}
	start := (p.Page - 1) * p.Size
	if start >= len(filtered) {
		return out, nil
	}
	end := min(start+p.Size, len(filtered))
	out.Items = append(out.Items, filtered[start:end]...)
	return out, nil
}

func validImageSeverities(severity []string) []string {
	var out []string
	for _, s := range severity {
		if _, ok := imageSevCols[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

func imageMatchesSeverity(c Counts, want []string) bool {
	for _, s := range want {
		switch s {
		case "Critical":
			if c.Critical > 0 {
				return true
			}
		case "High":
			if c.High > 0 {
				return true
			}
		case "Medium":
			if c.Medium > 0 {
				return true
			}
		case "Low":
			if c.Low > 0 {
				return true
			}
		case "Negligible":
			if c.Negligible > 0 {
				return true
			}
		case "Unknown":
			if c.Unknown > 0 {
				return true
			}
		}
	}
	return false
}

func sortImageRows(rows []ImageRow, p Page) {
	col := p.Sort
	if _, ok := imageSorts[col]; !ok {
		col = "name"
	}
	asc := strings.EqualFold(p.Order, "asc")
	slices.SortFunc(rows, func(a, b ImageRow) int {
		var c int
		switch col {
		case "name":
			c = cmp.Compare(a.Repository, b.Repository)
		case "tag":
			c = cmp.Compare(a.Tag, b.Tag)
		case "hosts":
			c = cmp.Compare(len(a.Hosts), len(b.Hosts))
		case "containers":
			c = cmp.Compare(a.Containers, b.Containers)
		case "status":
			c = cmp.Compare(a.Status, b.Status)
		case "created":
			c = cmp.Compare(a.ImageCreated, b.ImageCreated)
		case "first_seen":
			c = cmp.Compare(a.FirstSeen, b.FirstSeen)
		case "checked":
			c = cmp.Compare(a.CheckedAt, b.CheckedAt)
		case "severity":
			c = cmp.Compare(a.Score, b.Score)
		case "vulns":
			c = cmp.Compare(a.Vulns, b.Vulns)
		case "kev":
			c = cmp.Compare(a.KEV, b.KEV)
		case "findings":
			c = cmp.Compare(a.Total, b.Total)
		}
		if c != 0 {
			if !asc {
				return -c
			}
			return c
		}
		if c := cmp.Compare(a.Repository, b.Repository); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Tag, b.Tag); c != 0 {
			return c
		}
		return cmp.Compare(a.Digest, b.Digest)
	})
}

// loadImageVulnsTx computes deduplicated active vulnerability counts for each
// ImageRow in one sequential scan over its targets' current findings.
func loadImageVulnsTx(ctx context.Context, tx *sql.Tx, items []ImageRow, itemTargets [][]int64) error {
	targetToRows := make(map[int64][]int, len(items))
	var uniqueTargets []int64
	for i, tids := range itemTargets {
		for _, tid := range tids {
			if _, ok := targetToRows[tid]; !ok {
				uniqueTargets = append(uniqueTargets, tid)
			}
			targetToRows[tid] = append(targetToRows[tid], i)
		}
	}
	if len(uniqueTargets) == 0 {
		return nil
	}

	triage, err := loadActiveTriage(ctx, tx)
	if err != nil {
		return err
	}

	type dedupeKey struct {
		vulnID, pkgName, pkgType, location string
	}
	type dedupeVal struct {
		maxRank int
		fixable bool
		kev     bool
	}
	perRow := make([]map[dedupeKey]dedupeVal, len(items))

	const chunk = 500
	for start := 0; start < len(uniqueTargets); start += chunk {
		batch := uniqueTargets[start:min(start+chunk, len(uniqueTargets))]
		var ph strings.Builder
		args := make([]any, len(batch))
		for i, tid := range batch {
			if i > 0 {
				ph.WriteByte(',')
			}
			ph.WriteByte('?')
			args[i] = tid
		}
		rows, err := tx.QueryContext(ctx, `SELECT t.id, f.vuln_id, f.sev_rank, f.pkg_name, f.pkg_type,
			f.location, f.fix_state = 'fixed', f.kev, h.id, h.grp
			FROM targets t
			JOIN hosts h ON h.id = t.host_id
			JOIN findings f ON f.scan_id = t.latest_scan_id AND f.is_current = 1
			WHERE t.retired_at IS NULL AND t.id IN (`+ph.String()+`)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var tid, hid int64
			var vid, pkgName, pkgType, loc, grp string
			var rank int
			var fixed, kev bool
			if err := rows.Scan(&tid, &vid, &rank, &pkgName, &pkgType, &loc, &fixed, &kev, &hid, &grp); err != nil {
				rows.Close()
				return err
			}
			if !triage.active(vid, tid, hid, grp) {
				continue
			}
			k := dedupeKey{vid, pkgName, pkgType, loc}
			for _, rowIdx := range targetToRows[tid] {
				m := perRow[rowIdx]
				if m == nil {
					m = make(map[dedupeKey]dedupeVal, 64)
					perRow[rowIdx] = m
				}
				v, ok := m[k]
				if !ok || rank > v.maxRank {
					v.maxRank = rank
				}
				v.fixable = v.fixable || fixed
				v.kev = v.kev || kev
				m[k] = v
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}

	for i, m := range perRow {
		if len(m) == 0 {
			continue
		}
		r := &items[i]
		vulns := make(map[string]bool, len(m))
		for k, v := range m {
			r.Total++
			switch v.maxRank {
			case 5:
				r.Critical++
			case 4:
				r.High++
			case 3:
				r.Medium++
			case 2:
				r.Low++
			case 1:
				r.Negligible++
			case 0:
				r.Unknown++
			}
			if v.fixable {
				r.Fixable++
			}
			if v.kev {
				vulns[k.vulnID] = true
			} else if _, ok := vulns[k.vulnID]; !ok {
				vulns[k.vulnID] = false
			}
		}
		r.Vulns = len(vulns)
		for _, isKEV := range vulns {
			if isKEV {
				r.KEV++
			}
		}
		r.Score = r.Critical*100 + r.High*20 + r.Medium*5 + r.Low + r.KEV*50
	}
	return nil
}

// upstream fills in what the row's status needs from the last check.
func (r *ImageRow) upstream(driftSince, newestSince string) {
	if r.Status == "local" || r.Status == "pinned" {
		r.UpstreamDigest, r.NewestTag, r.NewestInMajor, r.CheckedAt, r.CheckError = "", "", "", "", ""
		return
	}
	r.Drift = r.PinnedDigest == "" && r.UpstreamDigest != "" && r.UpstreamDigest != r.Digest
	// The update is as old as the oldest thing that makes the row outdated.
	if r.Drift {
		r.UpdateSince = driftSince
	}
	if r.NewestTag != "" && newestSince != "" && (r.UpdateSince == "" || newestSince < r.UpdateSince) {
		r.UpdateSince = newestSince
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

// imageHosts folds the per-container JSON of a group into hosts.
func imageHosts(members string) ([]ImageHost, error) {
	hosts, _, err := imageHostsAndTargets(members)
	return hosts, err
}

func imageHostsAndTargets(members string) ([]ImageHost, []int64, error) {
	var ms []struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Target    int64  `json:"target"`
		Container string `json:"container"`
	}
	if err := json.Unmarshal([]byte(members), &ms); err != nil {
		return nil, nil, err
	}
	var out []ImageHost
	var targets []int64
	idx := map[int64]int{}
	for _, m := range ms {
		if m.Target > 0 && !slices.Contains(targets, m.Target) {
			targets = append(targets, m.Target)
		}
		i, ok := idx[m.ID]
		if !ok {
			i = len(out)
			idx[m.ID] = i
			out = append(out, ImageHost{ID: m.ID, Name: m.Name})
		}
		if m.Target != 0 {
			out[i].TargetID = m.Target
		}
		out[i].Containers = append(out[i].Containers, m.Container)
	}
	return out, targets, nil
}

// ImageHostOption is a host that runs containers, for the filter.
type ImageHostOption struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// ImageHosts lists the hosts that report running containers, whatever
// their kind (a "vm" agent can scan Docker too).
func (s *Store) ImageHosts(ctx context.Context) ([]ImageHostOption, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT h.id, h.name FROM container_images ci JOIN hosts h ON h.id = ci.host_id ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ImageHostOption{}
	for rows.Next() {
		var h ImageHostOption
		if err := rows.Scan(&h.ID, &h.Name); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ImageRegistries lists the registries of running images, for the filter.
func (s *Store) ImageRegistries(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT registry FROM container_images WHERE registry <> '' ORDER BY registry`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ImageTags lists the running tags of repository that can be checked.
func (s *Store) ImageTags(ctx context.Context, repository string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.tag FROM container_images ci WHERE ci.repository = ? AND `+checkableImageSQL+` ORDER BY ci.tag`, repository)
}

// UncheckedImageRepositories lists the repositories running on host that
// have a tag never checked upstream.
func (s *Store) UncheckedImageRepositories(ctx context.Context, host string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.repository FROM container_images ci JOIN hosts h ON h.id = ci.host_id
		WHERE h.name = ? AND `+checkableImageSQL+`
		  AND NOT EXISTS (SELECT 1 FROM image_upstream u WHERE u.repository = ci.repository AND u.tag = ci.tag)
		ORDER BY ci.repository`, host)
}

// DueImageRepositories lists the running repositories with a tag not
// checked since before (RFC 3339); before = "" lists them all.
func (s *Store) DueImageRepositories(ctx context.Context, before string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.repository FROM container_images ci
		LEFT JOIN image_upstream u ON u.repository = ci.repository AND u.tag = ci.tag
		WHERE `+checkableImageSQL+` AND (? = '' OR u.checked_at IS NULL OR u.checked_at < ?)
		ORDER BY ci.repository`, before, before)
}

// SaveImageCheck records a registry check of repository:tag. Every digest
// the tag points at is kept with its first-seen time; a newer tag keeps its
// time while one stays available. A failed check updates only the outcome,
// so the last good result stays on the page; an OK check whose tag list
// failed keeps the last newer tags and says why in error.
func (s *Store) SaveImageCheck(ctx context.Context, repository, tag string, r registry.Result) error {
	ts := now()
	if r.Outcome != registry.OK {
		_, err := s.w.ExecContext(ctx, `
			INSERT INTO image_upstream(repository, tag, outcome, error, checked_at) VALUES (?,?,?,?,?)
			ON CONFLICT(repository, tag) DO UPDATE SET outcome=excluded.outcome, error=excluded.error, checked_at=excluded.checked_at`,
			repository, tag, string(r.Outcome), r.Error, ts)
		if err == nil {
			s.bumpGen()
		}
		return err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO image_upstream_digests(repository, tag, digest, first_seen) VALUES (?,?,?,?)`,
		repository, tag, r.Digest, ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO image_upstream(repository, tag, digest, digest_since, newest_tag, newest_in_major, newest_since, outcome, error, checked_at, listed_at)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, CASE WHEN ?5 = '' THEN NULL ELSE ?4 END, 'ok', ?8, ?4, CASE WHEN ?7 THEN ?4 END)
		ON CONFLICT(repository, tag) DO UPDATE SET
		  digest_since = CASE WHEN image_upstream.digest = excluded.digest THEN image_upstream.digest_since ELSE excluded.digest_since END,
		  digest = excluded.digest,
		  newest_since = CASE WHEN NOT ?7 THEN image_upstream.newest_since
		                      WHEN excluded.newest_tag = '' THEN NULL
		                      ELSE COALESCE(image_upstream.newest_since, excluded.newest_since) END,
		  newest_tag = CASE WHEN ?7 THEN excluded.newest_tag ELSE image_upstream.newest_tag END,
		  newest_in_major = CASE WHEN ?7 THEN excluded.newest_in_major ELSE image_upstream.newest_in_major END,
		  listed_at = CASE WHEN ?7 THEN excluded.checked_at ELSE image_upstream.listed_at END,
		  outcome = 'ok', error = excluded.error, checked_at = excluded.checked_at`,
		repository, tag, r.Digest, ts, r.Newest, r.NewestInMajor, r.Listed, r.Error); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.bumpGen()
	return nil
}

// PruneImageChecks forgets the checks of tags no container runs any more.
func (s *Store) PruneImageChecks(ctx context.Context) (int64, error) {
	const gone = ` WHERE NOT EXISTS (
		SELECT 1 FROM container_images ci WHERE ci.repository = %[1]s.repository AND ci.tag = %[1]s.tag AND ` + checkableImageSQL + `)`
	if _, err := s.w.ExecContext(ctx, `DELETE FROM image_upstream_digests`+fmt.Sprintf(gone, "image_upstream_digests")); err != nil {
		return 0, err
	}
	res, err := s.w.ExecContext(ctx, `DELETE FROM image_upstream`+fmt.Sprintf(gone, "image_upstream"))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 {
		s.bumpGen()
	}
	return n, err
}

// LastImageCheck is when a registry check last ran ("" = never).
func (s *Store) LastImageCheck(ctx context.Context) (string, error) {
	var t sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT MAX(checked_at) FROM image_upstream`).Scan(&t)
	return t.String, err
}

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
