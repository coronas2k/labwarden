package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// imageCandidateTagSQL is the tag an outdated image (g, u) should move to:
// a newer one, or its own when that points at a newer build. It has to agree
// with patchImageMeta.newest.
const imageCandidateTagSQL = `COALESCE(NULLIF(u.newest_in_major, ''), NULLIF(u.newest_tag, ''), g.tag)`

// imageCandidatesSQL lists the newer images worth a scan: those on offer for
// a running image that has findings.
var imageCandidatesSQL = `SELECT DISTINCT g.repository, ` + imageCandidateTagSQL + ` AS tag
	FROM (` + strings.Replace(imageGroupBareSQL, "%s", "", 1) + `) g
	JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag
	WHERE ` + imageStatusSQL + ` = 'outdated' AND EXISTS (
	  SELECT 1 FROM container_images ci
	  JOIN targets t ON t.id = ci.target_id AND t.retired_at IS NULL
	  JOIN scans s ON s.id = t.latest_scan_id AND s.total > 0
	  WHERE ci.repository = g.repository AND ci.tag = g.tag AND ci.pinned_digest = g.pinned_digest AND ci.repo_digest = g.digest)`

// ImageCandidate is a newer image that running containers could move to.
type ImageCandidate struct {
	Repository string
	Tag        string
	Digest     string // as last looked up; "" = never
	Stale      bool   // look the digest up again
}

// DueImageCandidate returns the next newer image to look up, scan or match
// again, or nil when there is none. It is due when it was not looked up since
// before (RFC 3339), or when its scan is not of this Grype version and DB. One
// whose last attempt failed waits for its next lookup. An update check that saw
// its tag move since makes it due at once.
func (s *Store) DueImageCandidate(ctx context.Context, before, grypeVersion, dbBuilt string) (*ImageCandidate, error) {
	var c ImageCandidate
	err := s.r.QueryRowContext(ctx, `SELECT w.repository, w.tag, COALESCE(c.digest, ''),
		  c.checked_at IS NULL OR c.checked_at < ?1 OR c.digest = '' OR moved.tag IS NOT NULL AS stale
		FROM (`+imageCandidatesSQL+`) w
		LEFT JOIN image_candidates c ON c.repository = w.repository AND c.tag = w.tag
		LEFT JOIN image_candidate_scans s ON s.digest = c.digest
		LEFT JOIN image_upstream moved ON moved.repository = c.repository AND moved.tag = c.tag
		  AND moved.digest <> c.digest AND moved.digest_since > c.checked_at
		WHERE c.checked_at IS NULL OR c.checked_at < ?1 OR moved.tag IS NOT NULL
		  OR (c.error = '' AND (s.digest IS NULL OR s.grype_version <> ?2 OR s.db_built <> ?3))
		ORDER BY s.digest IS NULL, c.checked_at, w.repository, w.tag LIMIT 1`, before, grypeVersion, dbBuilt).
		Scan(&c.Repository, &c.Tag, &c.Digest, &c.Stale)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// SaveImageCandidate records a lookup of the newer image: what its tag points
// at now, or why it could not be looked up (digest ""). A failure keeps the last
// known digest, unless an update check saw the tag move since: then only a new
// lookup may bring a comparison back.
func (s *Store) SaveImageCandidate(ctx context.Context, repository, tag, digest, failure string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO image_candidates(repository, tag, digest, error, checked_at) VALUES (?,?,?,?,?)
		ON CONFLICT(repository, tag) DO UPDATE SET error = excluded.error, checked_at = excluded.checked_at,
		  digest = CASE WHEN excluded.digest = '' AND NOT EXISTS (SELECT 1 FROM image_upstream u
		      WHERE u.repository = excluded.repository AND u.tag = excluded.tag
		        AND u.digest <> image_candidates.digest AND u.digest_since >= image_candidates.checked_at)
		    THEN image_candidates.digest ELSE excluded.digest END`,
		repository, tag, digest, failure, now())
	if err == nil {
		s.bumpGen()
	}
	return err
}

// FailImageCandidate records why the newer image could not be scanned.
func (s *Store) FailImageCandidate(ctx context.Context, repository, tag, failure string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE image_candidates SET error = ? WHERE repository = ? AND tag = ?`, failure, repository, tag)
	if err == nil {
		s.bumpGen()
	}
	return err
}

// ImageCandidateScan returns the SBOM of a scanned newer image ("" = not
// scanned yet) and whether its scan is of this Grype version and DB.
func (s *Store) ImageCandidateScan(ctx context.Context, digest, grypeVersion, dbBuilt string) (sbomSHA string, current bool, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT sbom_sha, grype_version = ? AND db_built = ? FROM image_candidate_scans WHERE digest = ?`,
		grypeVersion, dbBuilt, digest).Scan(&sbomSHA, &current)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return sbomSHA, current, err
}

// SaveImageCandidateScan replaces the scan of a newer image. It touches no
// host, scan or finding of the fleet.
func (s *Store) SaveImageCandidateScan(ctx context.Context, digest, sbomSHA, grypeVersion, dbBuilt string, rep *grype.Report) error {
	type vuln struct {
		rank int
		kev  bool
	}
	catalog, findings := grype.Normalize(rep)
	vulns := map[string]vuln{}
	for _, f := range findings {
		v := vulns[f.VulnID]
		vulns[f.VulnID] = vuln{max(v.rank, grype.SeverityRank(f.Severity)), v.kev || f.KEV}
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_candidate_vulns WHERE digest = ?`, digest); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO image_candidate_scans(digest, sbom_sha, grype_version, db_built, scanned_at) VALUES (?,?,?,?,?)
		ON CONFLICT(digest) DO UPDATE SET sbom_sha = excluded.sbom_sha, grype_version = excluded.grype_version,
		  db_built = excluded.db_built, scanned_at = excluded.scanned_at`, digest, sbomSHA, grypeVersion, dbBuilt, now()); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO image_candidate_vulns(digest, vuln_id, sev_rank, kev, aliases) VALUES (?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for id, v := range vulns {
		if _, err := stmt.ExecContext(ctx, digest, id, v.rank, v.kev, strings.Join(catalog[id].Aliases, ",")); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.bumpGen()
	return nil
}

// PruneImageCandidates forgets the newer images that nothing running could
// move to any more, with their scans.
func (s *Store) PruneImageCandidates(ctx context.Context) error {
	return s.dropImageCandidates(ctx, ` WHERE NOT EXISTS (SELECT 1 FROM (`+imageCandidatesSQL+`) w
		WHERE w.repository = image_candidates.repository AND w.tag = image_candidates.tag)`)
}

// ClearImageCandidates forgets every scan of a newer image, for a server that
// does not make them any more.
func (s *Store) ClearImageCandidates(ctx context.Context) error {
	return s.dropImageCandidates(ctx, "")
}

func (s *Store) dropImageCandidates(ctx context.Context, where string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var gone int64
	for _, q := range []string{
		`DELETE FROM image_candidates` + where,
		`DELETE FROM image_candidate_vulns WHERE digest NOT IN (SELECT digest FROM image_candidates)`,
		`DELETE FROM image_candidate_scans WHERE digest NOT IN (SELECT digest FROM image_candidates)`,
	} {
		res, err := tx.ExecContext(ctx, q)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		gone += n
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if gone > 0 {
		s.bumpGen()
	}
	return nil
}

type patchImageTarget struct {
	key      string
	targetID int64
}

// imageEffect is what a newer image would change for one target. Only open
// vulnerabilities count: what a triage rule settled stays settled.
type imageEffect struct {
	now   map[string]bool // vulnerability ID -> cleared by the newer image
	after []string        // vulnerability IDs of the newer image
	added map[string]bool // those of after that the target does not have
	// better: the newer image is worth moving to. One that swaps a few
	// vulnerabilities for worse ones is no fix.
	better bool
}

func (e *imageEffect) clears(vulnID string) bool { return e.better && e.now[vulnID] }

// effect returns nil when the newer image has no scan that can be compared.
func (c *patchContext) effect(im *patchImageMeta, targetID int64) *imageEffect {
	return c.effects[patchImageTarget{im.key, targetID}]
}

// vulnWeight weighs one vulnerability like imageScoreSQL does.
func vulnWeight(rank int, kev bool) int {
	w := map[int]int{5: 100, 4: 20, 3: 5, 2: 1}[rank]
	if kev {
		w += 50
	}
	return w
}

type effectVuln struct {
	id   string
	rank int
	kev  bool
	keys []string // the ID and its aliases
}

// loadEffects must run before findings are classified. It compares the
// targets of the findings with the scans of their newer images. A newer image
// matched against an older DB than the target is left out: a vulnerability
// that DB did not know yet would look cleared. So is one whose tag was seen to
// point at another build since.
func (c *patchContext) loadEffects(ctx context.Context, tx *sql.Tx, findings []*patchRawFinding) error {
	type pair struct {
		im     *patchImageMeta
		digest string
	}
	type target struct {
		hostID int64
		group  string
		pairs  []pair
	}
	targets := map[int64]*target{}
	for _, f := range findings {
		if targets[f.targetID] == nil && len(c.imagesByTarget[f.targetID]) > 0 {
			targets[f.targetID] = &target{hostID: f.hostID, group: f.hostGroup}
		}
	}
	if len(targets) == 0 {
		return nil
	}

	type scan struct{ digest, dbBuilt string }
	scans := map[[2]string]scan{} // by repository and tag
	rows, err := tx.QueryContext(ctx, `SELECT c.repository, c.tag, s.digest, s.db_built
		FROM image_candidates c JOIN image_candidate_scans s ON s.digest = c.digest
		WHERE NOT EXISTS (SELECT 1 FROM image_upstream u WHERE u.repository = c.repository AND u.tag = c.tag
		  AND u.digest <> c.digest AND u.digest_since >= c.checked_at)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var repo, tag string
		var sc scan
		if err := rows.Scan(&repo, &tag, &sc.digest, &sc.dbBuilt); err != nil {
			return err
		}
		scans[[2]string{repo, tag}] = sc
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(scans) == 0 {
		return nil
	}

	// The targets that have a comparable scan, and those scans.
	digests := map[string][]effectVuln{}
	var ids []int64
	rows, err = tx.QueryContext(ctx, `SELECT t.id, s.db_built FROM targets t JOIN scans s ON s.id = t.latest_scan_id WHERE t.retired_at IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var built string
		if err := rows.Scan(&id, &built); err != nil {
			return err
		}
		t := targets[id]
		if t == nil {
			continue
		}
		for _, im := range c.imagesByTarget[id] {
			sc, ok := scans[[2]string{im.repository, cmp.Or(im.newest(), im.tag)}]
			if ok && im.status == "outdated" && built != "" && sc.dbBuilt >= built {
				t.pairs = append(t.pairs, pair{im, sc.digest})
				digests[sc.digest] = nil
			}
		}
		if len(t.pairs) > 0 {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}

	rows, err = tx.QueryContext(ctx, `SELECT digest, vuln_id, sev_rank, kev, aliases FROM image_candidate_vulns ORDER BY digest, vuln_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var digest, aliases string
		var v effectVuln
		if err := rows.Scan(&digest, &v.id, &v.rank, &v.kev, &aliases); err != nil {
			return err
		}
		if _, ok := digests[digest]; ok {
			v.keys = append(patchSplitList(aliases), v.id)
			digests[digest] = append(digests[digest], v)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	running := map[int64][]effectVuln{}
	rows, err = tx.QueryContext(ctx, `SELECT t.id, f.vuln_id, MAX(f.sev_rank), MAX(f.kev), COALESCE(v.aliases, '')
		FROM json_each(?) j
		JOIN targets t ON t.id = j.value
		JOIN findings f ON f.scan_id = t.latest_scan_id AND f.is_current = 1
		LEFT JOIN vulns v ON v.id = f.vuln_id
		GROUP BY t.id, f.vuln_id`, string(raw))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var aliases string
		var v effectVuln
		if err := rows.Scan(&id, &v.id, &v.rank, &v.kev, &aliases); err != nil {
			return err
		}
		v.keys = append(patchSplitList(aliases), v.id)
		running[id] = append(running[id], v)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	c.effects = map[patchImageTarget]*imageEffect{}
	for _, id := range ids {
		t := targets[id]
		open := func(vulnID string) bool { return c.triage.active(vulnID, id, t.hostID, t.group) }
		for _, p := range t.pairs {
			c.effects[patchImageTarget{p.im.key, id}] = compareImages(running[id], digests[p.digest], open)
		}
	}
	return nil
}

// compareImages compares by vulnerability, whatever package has it: a newer
// image may have it in a renamed package, or under another database's ID.
func compareImages(running, newer []effectVuln, open func(vulnID string) bool) *imageEffect {
	e := &imageEffect{now: map[string]bool{}, added: map[string]bool{}}
	has := map[string]bool{} // the newer image's keys
	for _, v := range newer {
		for _, k := range v.keys {
			has[k] = true
		}
	}
	before, after := 0, 0
	known, settled := map[string]bool{}, map[string]bool{} // the running image's keys: open, and decided by triage
	for _, v := range running {
		keys := settled
		if open(v.id) {
			keys = known
			before += vulnWeight(v.rank, v.kev)
			e.now[v.id] = true
			for _, k := range v.keys {
				if has[k] {
					e.now[v.id] = false
				}
			}
		}
		for _, k := range v.keys {
			keys[k] = true
		}
	}
	for _, v := range newer {
		isKnown, isSettled := false, !open(v.id)
		for _, k := range v.keys {
			isKnown = isKnown || known[k]
			isSettled = isSettled || settled[k]
		}
		if isSettled && !isKnown {
			continue
		}
		after += vulnWeight(v.rank, v.kev)
		e.after = append(e.after, v.id)
		if !isKnown {
			e.added[v.id] = true
		}
	}
	e.better = after < before
	return e
}

// fixEffect sums up an image fix over the targets of its findings. The fix is
// unconfirmed while a target has no comparison, or while the same scanned
// image also runs under another name that has to be updated too.
func (c *patchContext) fixEffect(im *patchImageMeta, fs []*patchRawFinding) (_ *PatchEffect, unconfirmed bool) {
	now, after, added := map[string]bool{}, map[string]bool{}, map[string]bool{}
	seen := map[int64]bool{}
	for _, f := range fs {
		if seen[f.targetID] {
			continue
		}
		seen[f.targetID] = true
		e := c.effect(im, f.targetID)
		if e == nil {
			return nil, true
		}
		for id := range e.now {
			now[id] = true
		}
		for _, id := range e.after {
			after[id] = true
		}
		for id := range e.added {
			added[id] = true
		}
		unconfirmed = unconfirmed || len(c.imagesByTarget[f.targetID]) > 1
	}
	return &PatchEffect{Now: len(now), After: len(after), Added: len(added)}, unconfirmed
}
