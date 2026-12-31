package store

// migrations are applied in order and never edited once released.
// Append new statements to the end.
var migrations = []string{
	`
CREATE TABLE hosts (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  kind          TEXT NOT NULL DEFAULT 'vm',      -- vm | docker | central
  grp           TEXT NOT NULL DEFAULT 'default',
  os            TEXT NOT NULL DEFAULT '',
  arch          TEXT NOT NULL DEFAULT '',
  ip            TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  notes         TEXT NOT NULL DEFAULT '',
  interval_sec  INTEGER NOT NULL DEFAULT 0,      -- agent's declared scan interval
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  last_run_status TEXT NOT NULL DEFAULT ''
);

CREATE TABLE targets (
  id             INTEGER PRIMARY KEY,
  host_id        INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  type           TEXT NOT NULL,                  -- filesystem | image | sbom
  distro         TEXT NOT NULL DEFAULT '',
  latest_scan_id INTEGER,
  first_seen     TEXT NOT NULL,
  last_scanned   TEXT NOT NULL,
  retired_at     TEXT,
  UNIQUE(host_id, name)
);

CREATE TABLE scans (
  id            INTEGER PRIMARY KEY,
  target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  host_id       INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  source        TEXT NOT NULL DEFAULT 'agent',   -- agent | server
  run_id        TEXT NOT NULL DEFAULT '',
  grype_version TEXT NOT NULL DEFAULT '',
  db_built      TEXT NOT NULL DEFAULT '',
  scanned_at    TEXT NOT NULL,
  received_at   TEXT NOT NULL,
  duration_ms   INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0,
  high     INTEGER NOT NULL DEFAULT 0,
  medium   INTEGER NOT NULL DEFAULT 0,
  low      INTEGER NOT NULL DEFAULT 0,
  negligible INTEGER NOT NULL DEFAULT 0,
  unknown  INTEGER NOT NULL DEFAULT 0,
  total    INTEGER NOT NULL DEFAULT 0,
  fixable  INTEGER NOT NULL DEFAULT 0,
  new_count   INTEGER NOT NULL DEFAULT 0,
  fixed_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX scans_target ON scans(target_id, id DESC);
CREATE INDEX scans_host ON scans(host_id, id DESC);

CREATE TABLE vulns (
  id          TEXT PRIMARY KEY,
  severity    TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  data_source TEXT NOT NULL DEFAULT '',
  namespace   TEXT NOT NULL DEFAULT '',
  urls        TEXT NOT NULL DEFAULT '[]',
  cvss_score  REAL NOT NULL DEFAULT 0,
  cvss_vector TEXT NOT NULL DEFAULT '',
  epss        REAL NOT NULL DEFAULT 0,
  epss_pct    REAL NOT NULL DEFAULT 0,
  kev         INTEGER NOT NULL DEFAULT 0,
  cwes        TEXT NOT NULL DEFAULT '',
  aliases     TEXT NOT NULL DEFAULT '',
  risk        REAL NOT NULL DEFAULT 0,
  first_seen  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE findings (
  id          INTEGER PRIMARY KEY,
  scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  vuln_id     TEXT NOT NULL,
  severity    TEXT NOT NULL,
  sev_rank    INTEGER NOT NULL,
  pkg_name    TEXT NOT NULL,
  pkg_version TEXT NOT NULL,
  pkg_type    TEXT NOT NULL,
  purl        TEXT NOT NULL DEFAULT '',
  location    TEXT NOT NULL DEFAULT '',
  fix_state   TEXT NOT NULL,
  fix_versions TEXT NOT NULL DEFAULT '',
  risk        REAL NOT NULL DEFAULT 0,
  epss        REAL NOT NULL DEFAULT 0,
  kev         INTEGER NOT NULL DEFAULT 0,
  cvss_score  REAL NOT NULL DEFAULT 0,
  first_seen  TEXT NOT NULL                       -- first time this vuln+pkg was seen on the target
);
CREATE INDEX findings_scan ON findings(scan_id);
CREATE INDEX findings_vuln ON findings(vuln_id);

CREATE TABLE triage (
  vuln_id    TEXT NOT NULL,
  host_id    INTEGER NOT NULL DEFAULT 0,         -- 0 = applies to every host
  status     TEXT NOT NULL,                      -- open | acknowledged | ignored | false_positive
  note       TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (vuln_id, host_id)
);

CREATE TABLE events (
  id      INTEGER PRIMARY KEY,
  ts      TEXT NOT NULL,
  level   TEXT NOT NULL,                         -- info | warn | error
  source  TEXT NOT NULL,                         -- agent | ingest | scanner | auth | system
  host    TEXT NOT NULL DEFAULT '',
  run_id  TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL
);
CREATE INDEX events_ts ON events(id DESC);

CREATE TABLE tokens (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  prefix     TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_used  TEXT
);

CREATE TABLE stats_daily (
  day        TEXT PRIMARY KEY,
  critical INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL,
  low INTEGER NOT NULL, negligible INTEGER NOT NULL, unknown INTEGER NOT NULL,
  total INTEGER NOT NULL, fixable INTEGER NOT NULL, hosts INTEGER NOT NULL, kev INTEGER NOT NULL
);

CREATE TABLE central_targets (
  id         INTEGER PRIMARY KEY,
  ref        TEXT NOT NULL UNIQUE,               -- image reference, scanned via registry:
  host_name  TEXT NOT NULL,
  grp        TEXT NOT NULL DEFAULT 'central',
  interval_min INTEGER NOT NULL DEFAULT 1440,
  enabled    INTEGER NOT NULL DEFAULT 1,
  last_run   TEXT,
  last_status TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

-- Findings from the latest scan of every live target, with effective triage
-- status (host-specific triage wins over global).
CREATE VIEW current_findings AS
SELECT f.*, t.id AS target_id, t.name AS target_name, t.type AS target_type,
       h.id AS host_id, h.name AS host_name, h.grp AS grp, h.kind AS host_kind,
       COALESCE(th.status, tg.status, 'open') AS status
FROM findings f
JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
JOIN hosts h ON h.id = t.host_id
LEFT JOIN triage th ON th.vuln_id = f.vuln_id AND th.host_id = h.id
LEFT JOIN triage tg ON tg.vuln_id = f.vuln_id AND tg.host_id = 0;
`,
	// 2: the latest SBOM of each target, so a new vulnerability DB can be
	// matched against every host without waiting for its agent.
	`
CREATE TABLE target_sboms (
  target_id   INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
  sha256      TEXT NOT NULL,                     -- file in <data>/sboms
  size_bytes  INTEGER NOT NULL,
  meta        TEXT NOT NULL,                     -- IngestMeta JSON to re-ingest with
  received_at TEXT NOT NULL
);
`,
	// 3: admin sessions, so they can be revoked. Only a hash of the session
	// ID is stored; pw_fp ties a session to the password it was opened with.
	`
CREATE TABLE sessions (
  id_hash    TEXT PRIMARY KEY,                   -- SHA-256 of the cookie value
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  ip         TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  pw_fp      TEXT NOT NULL                       -- HMAC of the admin password
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
`,
	// 4: tokens become enrollment tokens (they can expire, be used up and be
	// revoked) and each enrolled host gets its own agent credential.
	`
ALTER TABLE tokens ADD COLUMN expires_at TEXT;
ALTER TABLE tokens ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 0;   -- 0 = unlimited
ALTER TABLE tokens ADD COLUMN uses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tokens ADD COLUMN revoked_at TEXT;

CREATE TABLE agent_credentials (
  id          INTEGER PRIMARY KEY,
  host        TEXT NOT NULL,
  prefix      TEXT NOT NULL,
  hash        TEXT NOT NULL UNIQUE,                -- SHA-256 of the credential
  created_at  TEXT NOT NULL,
  last_used   TEXT,
  last_ip     TEXT NOT NULL DEFAULT '',
  enrolled_by INTEGER REFERENCES tokens(id) ON DELETE SET NULL,
  revoked_at  TEXT
);
CREATE UNIQUE INDEX agent_credentials_active_host ON agent_credentials(host) WHERE revoked_at IS NULL;
`,
	// 5: the containers running on each Docker host and the image each one
	// runs, as the agent last reported them, for the Images page.
	`
CREATE TABLE container_images (
  id            INTEGER PRIMARY KEY,
  host_id       INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  container     TEXT NOT NULL,
  ref           TEXT NOT NULL,                   -- what it was started from (Config.Image)
  registry      TEXT NOT NULL DEFAULT '',        -- docker.io, ghcr.io, … ('' = started from an image ID)
  repository    TEXT NOT NULL DEFAULT '',        -- normalised: docker.io/library/nginx
  tag           TEXT NOT NULL DEFAULT '',        -- '' for a bare digest
  pinned_digest TEXT NOT NULL DEFAULT '',        -- the digest of repo:tag@sha256:…
  image_id      TEXT NOT NULL,
  repo_digest   TEXT NOT NULL DEFAULT '',        -- digest pulled from repository ('' = local build)
  image_created TEXT NOT NULL DEFAULT '',        -- image build time ('' = unknown)
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  UNIQUE(host_id, container)
);
CREATE INDEX container_images_repo ON container_images(repository, tag);
`,
	// 6: what each running repository:tag points at upstream, as the registry
	// checker last saw it. A failed check keeps the last good data.
	`
CREATE TABLE image_upstream (
  repository      TEXT NOT NULL,
  tag             TEXT NOT NULL,
  digest          TEXT NOT NULL DEFAULT '',      -- the tag's digest upstream ('' = never read)
  digest_since    TEXT,                          -- when that digest was first seen
  newest_tag      TEXT NOT NULL DEFAULT '',      -- newest tag of the same shape, if newer
  newest_in_major TEXT NOT NULL DEFAULT '',
  newest_since    TEXT,                          -- since when a newer tag exists
  outcome         TEXT NOT NULL,                 -- ok, not_found, not_allowed, rate_limited, error
  error           TEXT NOT NULL DEFAULT '',
  checked_at      TEXT NOT NULL,
  PRIMARY KEY(repository, tag)
);
`,
	// 7: when the tag list was last read (NULL: newer versions unknown), and
	// every digest a running tag pointed at upstream, so an update counts
	// from the first build after the running one, not the latest.
	`
ALTER TABLE image_upstream ADD COLUMN listed_at TEXT;
UPDATE image_upstream SET listed_at = checked_at WHERE digest <> '';
CREATE TABLE image_upstream_digests (
  repository TEXT NOT NULL,
  tag        TEXT NOT NULL,
  digest     TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  PRIMARY KEY(repository, tag, digest)
) WITHOUT ROWID;
INSERT INTO image_upstream_digests(repository, tag, digest, first_seen)
  SELECT repository, tag, digest, COALESCE(digest_since, checked_at) FROM image_upstream WHERE digest <> '';
`,
	// 8: link running containers to their scanned image target and add
	// indexes for age and package-upgrade queries.
	`
ALTER TABLE container_images ADD COLUMN target_id INTEGER REFERENCES targets(id) ON DELETE SET NULL;
CREATE INDEX container_images_target ON container_images(target_id);
CREATE INDEX findings_first_seen ON findings(first_seen);
CREATE INDEX findings_pkg ON findings(scan_id, fix_state, pkg_name, pkg_version);
UPDATE container_images
SET target_id = (
  SELECT t.id FROM targets t
  WHERE t.host_id = container_images.host_id
    AND t.retired_at IS NULL
    AND (t.name = container_images.ref
         OR t.name = substr(replace(container_images.image_id, 'sha256:', ''), 1, 12))
  ORDER BY CASE WHEN t.name = container_images.ref THEN 0 ELSE 1 END
  LIMIT 1
)
WHERE target_id IS NULL;
UPDATE container_images
SET target_id = (
  SELECT s.target_id FROM container_images s
  WHERE s.host_id = container_images.host_id
    AND s.image_id = container_images.image_id
    AND s.target_id IS NOT NULL
  LIMIT 1
)
WHERE target_id IS NULL;
`,
	// 9: scoped, expiring triage rules (target > host > group > global),
	// replacing the flat triage table.
	`
CREATE TABLE triage_rules (
  id         INTEGER PRIMARY KEY,
  vuln_id    TEXT NOT NULL,
  scope      TEXT NOT NULL,
  target_id  INTEGER NOT NULL DEFAULT 0,
  host_id    INTEGER NOT NULL DEFAULT 0,
  grp        TEXT NOT NULL DEFAULT '',
  status     TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX triage_rules_scope ON triage_rules(vuln_id, scope, target_id, host_id, grp);
CREATE INDEX triage_rules_vuln ON triage_rules(vuln_id);
CREATE INDEX triage_rules_expiry ON triage_rules(expires_at) WHERE expires_at IS NOT NULL;

INSERT INTO triage_rules(vuln_id, scope, host_id, status, note, created_at, updated_at)
  SELECT vuln_id, CASE WHEN host_id = 0 THEN 'global' ELSE 'host' END, host_id, status, note, updated_at, updated_at
  FROM triage;

DROP VIEW current_findings;
DROP TABLE triage;

CREATE VIEW current_findings AS
SELECT f.*, t.id AS target_id, t.name AS target_name, t.type AS target_type,
       h.id AS host_id, h.name AS host_name, h.grp AS grp, h.kind AS host_kind,
       COALESCE(tt.status, th.status, tg.status, tgl.status, 'open') AS status
FROM findings f
JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
JOIN hosts h ON h.id = t.host_id
LEFT JOIN triage_rules tt
  ON tt.vuln_id = f.vuln_id AND tt.scope = 'target' AND tt.target_id = t.id AND tt.host_id = 0 AND tt.grp = ''
 AND (tt.expires_at IS NULL OR tt.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules th
  ON th.vuln_id = f.vuln_id AND th.scope = 'host' AND th.target_id = 0 AND th.host_id = h.id AND th.grp = ''
 AND (th.expires_at IS NULL OR th.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules tg
  ON tg.vuln_id = f.vuln_id AND tg.scope = 'group' AND tg.target_id = 0 AND tg.host_id = 0 AND tg.grp = h.grp
 AND (tg.expires_at IS NULL OR tg.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules tgl
  ON tgl.vuln_id = f.vuln_id AND tgl.scope = 'global' AND tgl.target_id = 0 AND tgl.host_id = 0 AND tgl.grp = ''
 AND (tgl.expires_at IS NULL OR tgl.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'));
`,
	// 10: notification outbox for queued alerts and operational alert state.
	`
CREATE TABLE notify_pending (
  id           INTEGER PRIMARY KEY,
  host_id      INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  host         TEXT NOT NULL,
  target_id    INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  target       TEXT NOT NULL,
  kind         TEXT NOT NULL,
  vuln_id      TEXT NOT NULL,
  severity     TEXT NOT NULL,
  kev          INTEGER NOT NULL DEFAULT 0,
  pkg_name     TEXT NOT NULL,
  pkg_version  TEXT NOT NULL,
  fix_state    TEXT NOT NULL DEFAULT '',
  fix_versions TEXT NOT NULL DEFAULT '',
  attempts     INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL
);
CREATE INDEX notify_pending_created ON notify_pending(created_at);

CREATE TABLE notify_op_state (
  kind       TEXT NOT NULL,
  subject    TEXT NOT NULL,
  state      TEXT NOT NULL,
  alerted_at TEXT NOT NULL,
  PRIMARY KEY(kind, subject)
) WITHOUT ROWID;
`,
	// 11: scoped read-only api tokens (vxr_…) for dashboards and scrapers.
	// They can only read the GET allowlist; mutations and the sensitive
	// endpoints stay behind an admin session.
	`
CREATE TABLE api_tokens (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  prefix     TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_used  TEXT,
  last_ip    TEXT NOT NULL DEFAULT '',
  expires_at TEXT,
  revoked_at TEXT
);
`,
	// 12: inventory from each target's latest Syft SBOM. Existing SBOMs
	// start pending so the index can be built in bounded batches.
	`
ALTER TABLE target_sboms ADD COLUMN pkgs_sha TEXT NOT NULL DEFAULT '';
ALTER TABLE target_sboms ADD COLUMN pkgs_status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE target_sboms ADD COLUMN pkgs_error TEXT NOT NULL DEFAULT '';
CREATE TABLE target_packages (
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  seq       INTEGER NOT NULL,
  name      TEXT NOT NULL,
  version   TEXT NOT NULL DEFAULT '',
  type      TEXT NOT NULL DEFAULT '',
  purl      TEXT NOT NULL DEFAULT '',
  location  TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (target_id, seq)
) WITHOUT ROWID;
CREATE INDEX target_packages_name ON target_packages(name, version, type, target_id);
`,
	// 13: cached operating system support cycles, including unknown EOL status.
	`
CREATE TABLE eol_cycles (
  product    TEXT NOT NULL,
  cycle      TEXT NOT NULL,
  is_eol     INTEGER,
  eol_from   TEXT NOT NULL DEFAULT '',
  eoas_from  TEXT NOT NULL DEFAULT '',
  is_lts     INTEGER NOT NULL DEFAULT 0,
  latest     TEXT NOT NULL DEFAULT '',
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (product, cycle)
) WITHOUT ROWID;
`,
	// 14: indexes for hot read/cascade/diff paths, drop redundant/unused indexes.
	`
CREATE INDEX targets_latest_live ON targets(latest_scan_id, host_id) WHERE retired_at IS NULL;
CREATE INDEX scans_received ON scans(received_at);
CREATE INDEX findings_scan_key ON findings(scan_id, vuln_id, pkg_name, pkg_type, location);
CREATE INDEX findings_pkg_lookup ON findings(pkg_name, pkg_version, pkg_type, scan_id);
CREATE INDEX target_packages_type ON target_packages(type);
CREATE INDEX notify_pending_host ON notify_pending(host_id);
CREATE INDEX notify_pending_target ON notify_pending(target_id);
CREATE INDEX sessions_last_seen ON sessions(last_seen);
CREATE INDEX events_host ON events(host, id DESC);
CREATE INDEX events_level ON events(level, id DESC);
CREATE INDEX events_source ON events(source, id DESC);
DROP INDEX IF EXISTS events_ts;
DROP INDEX IF EXISTS notify_pending_created;
DROP INDEX IF EXISTS findings_scan;
ANALYZE;
`,
	// 15: content-addressed sbom_packages deduplicated by SBOM SHA-256 so
	// identical images across hosts share one package set instead of copying
	// every package row per target.
	`
CREATE TABLE sbom_package_sets (
  sha256 TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE sbom_packages (
  sha256   TEXT NOT NULL REFERENCES sbom_package_sets(sha256) ON DELETE CASCADE,
  seq      INTEGER NOT NULL,
  name     TEXT NOT NULL,
  version  TEXT NOT NULL DEFAULT '',
  type     TEXT NOT NULL DEFAULT '',
  purl     TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (sha256, seq)
) WITHOUT ROWID;

CREATE INDEX sbom_packages_name ON sbom_packages(name, version, type, sha256);
CREATE INDEX sbom_packages_type ON sbom_packages(type);
CREATE INDEX target_sboms_pkgs_sha ON target_sboms(pkgs_sha, target_id) WHERE pkgs_status = 'indexed';

INSERT OR IGNORE INTO sbom_package_sets(sha256)
SELECT DISTINCT ts.pkgs_sha
FROM target_sboms ts
JOIN targets t ON t.id = ts.target_id
WHERE t.retired_at IS NULL AND ts.pkgs_status = 'indexed' AND ts.pkgs_sha <> '';

INSERT OR IGNORE INTO sbom_packages(sha256, seq, name, version, type, purl, location)
SELECT ts.pkgs_sha, tp.seq, tp.name, tp.version, tp.type, tp.purl, tp.location
FROM target_packages tp
JOIN target_sboms ts ON ts.target_id = tp.target_id
JOIN targets t ON t.id = ts.target_id
WHERE t.retired_at IS NULL AND ts.pkgs_status = 'indexed' AND ts.pkgs_sha <> '';

UPDATE target_sboms
SET pkgs_sha = '', pkgs_status = 'pending', pkgs_error = ''
WHERE target_id IN (SELECT id FROM targets WHERE retired_at IS NOT NULL);

DROP TABLE target_packages;
ANALYZE;
`,
	// 16: track live current-scan findings with is_current, prune retired-target
	// findings, add partial indexes for default sorting and covering vulnerability
	// aggregation, and provide a triage-free raw view for the zero-rule fast path.
	`
ALTER TABLE findings ADD COLUMN is_current INTEGER NOT NULL DEFAULT 0;

DELETE FROM findings
WHERE scan_id IN (
  SELECT s.id FROM scans s JOIN targets t ON t.id = s.target_id WHERE t.retired_at IS NOT NULL
);

UPDATE findings
SET is_current = 1
WHERE scan_id IN (
  SELECT latest_scan_id FROM targets WHERE retired_at IS NULL AND latest_scan_id IS NOT NULL
);

CREATE TRIGGER targets_retire_findings AFTER UPDATE OF retired_at ON targets
WHEN NEW.retired_at IS NOT NULL AND OLD.retired_at IS NULL
BEGIN
  UPDATE findings SET is_current = 0 WHERE scan_id = NEW.latest_scan_id AND is_current = 1;
END;

CREATE TRIGGER targets_revive_findings AFTER UPDATE OF retired_at ON targets
WHEN NEW.retired_at IS NULL AND OLD.retired_at IS NOT NULL
BEGIN
  UPDATE findings SET is_current = 1 WHERE scan_id = NEW.latest_scan_id AND is_current = 0;
END;

DROP VIEW IF EXISTS current_findings;
CREATE VIEW current_findings AS
SELECT f.id, f.scan_id, f.vuln_id, f.severity, f.sev_rank, f.pkg_name, f.pkg_version, f.pkg_type, f.purl, f.location,
       f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen,
       t.id AS target_id, t.name AS target_name, t.type AS target_type,
       h.id AS host_id, h.name AS host_name, h.grp, h.kind AS host_kind,
       COALESCE(tt.status, th.status, tg.status, tgl.status, 'open') AS status
FROM findings f
JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
JOIN hosts h ON h.id = t.host_id
LEFT JOIN triage_rules tt  ON tt.vuln_id  = f.vuln_id AND tt.scope  = 'target' AND tt.target_id = t.id AND tt.host_id = 0    AND tt.grp = ''    AND (tt.expires_at  IS NULL OR tt.expires_at  > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules th  ON th.vuln_id  = f.vuln_id AND th.scope  = 'host'   AND th.target_id = 0    AND th.host_id = h.id AND th.grp = ''    AND (th.expires_at  IS NULL OR th.expires_at  > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules tg  ON tg.vuln_id  = f.vuln_id AND tg.scope  = 'group'  AND tg.target_id = 0    AND tg.host_id = 0    AND tg.grp = h.grp AND (tg.expires_at  IS NULL OR tg.expires_at  > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
LEFT JOIN triage_rules tgl ON tgl.vuln_id = f.vuln_id AND tgl.scope = 'global' AND tgl.target_id = 0   AND tgl.host_id = 0   AND tgl.grp = ''   AND (tgl.expires_at IS NULL OR tgl.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
WHERE f.is_current = 1;

CREATE VIEW current_findings_raw AS
SELECT f.id, f.scan_id, f.vuln_id, f.severity, f.sev_rank, f.pkg_name, f.pkg_version, f.pkg_type, f.purl, f.location,
       f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen,
       t.id AS target_id, t.name AS target_name, t.type AS target_type,
       h.id AS host_id, h.name AS host_name, h.grp, h.kind AS host_kind,
       'open' AS status
FROM findings f
JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
JOIN hosts h ON h.id = t.host_id
WHERE f.is_current = 1;

CREATE INDEX findings_current_sort ON findings(kev DESC, sev_rank DESC, epss DESC, risk DESC, id ASC) WHERE is_current = 1;
CREATE INDEX findings_current_vuln ON findings(vuln_id, sev_rank DESC, fix_state, kev, first_seen, pkg_name, scan_id) WHERE is_current = 1;
ANALYZE;
`,
	// 17: look up triage only for findings of vulnerabilities that have an active
	// rule, instead of joining triage_rules four times for every finding.
	// INDEXED BY keeps that lookup off a full scan when the planner's statistics
	// are older than the rules; triage_rules_vuln must therefore stay.
	`
DROP VIEW current_findings;
CREATE VIEW current_findings AS
SELECT f.id, f.scan_id, f.vuln_id, f.severity, f.sev_rank, f.pkg_name, f.pkg_version, f.pkg_type, f.purl, f.location,
       f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen,
       t.id AS target_id, t.name AS target_name, t.type AS target_type,
       h.id AS host_id, h.name AS host_name, h.grp, h.kind AS host_kind,
       CASE WHEN f.vuln_id IN (SELECT a.vuln_id FROM triage_rules a WHERE (a.expires_at IS NULL OR a.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')))
       THEN COALESCE((
         SELECT r.status FROM triage_rules r INDEXED BY triage_rules_vuln
         WHERE r.vuln_id = f.vuln_id AND (r.expires_at IS NULL OR r.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')) AND (
              (r.scope = 'target' AND r.target_id = t.id AND r.host_id = 0    AND r.grp = '')
           OR (r.scope = 'host'   AND r.target_id = 0    AND r.host_id = h.id AND r.grp = '')
           OR (r.scope = 'group'  AND r.target_id = 0    AND r.host_id = 0    AND r.grp = h.grp)
           OR (r.scope = 'global' AND r.target_id = 0    AND r.host_id = 0    AND r.grp = ''))
         ORDER BY CASE r.scope WHEN 'target' THEN 0 WHEN 'host' THEN 1 WHEN 'group' THEN 2 ELSE 3 END
         LIMIT 1), 'open')
       ELSE 'open' END AS status
FROM findings f
JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
JOIN hosts h ON h.id = t.host_id
WHERE f.is_current = 1;
`,
	// 18: store per-scan deduplicated counts (keyed by vuln_id, pkg_name,
	// pkg_type, location) and distinct vulnerability count on scans so
	// ListImages can answer single-target image groups from scans plus a small
	// triage delta, like activeTotalsSQL does for hosts.
	`
ALTER TABLE scans ADD COLUMN dedup_critical INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_high INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_medium INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_low INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_negligible INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_unknown INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_total INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_fixable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN dedup_vulns INTEGER NOT NULL DEFAULT 0;
UPDATE scans SET
  dedup_critical   = d.c,
  dedup_high       = d.h,
  dedup_medium     = d.m,
  dedup_low        = d.l,
  dedup_negligible = d.n,
  dedup_unknown    = d.u,
  dedup_total      = d.t,
  dedup_fixable    = d.f,
  dedup_vulns      = d.vulns
FROM (
  SELECT scan_id,
    SUM(sev_rank=5) c, SUM(sev_rank=4) h, SUM(sev_rank=3) m, SUM(sev_rank=2) l,
    SUM(sev_rank=1) n, SUM(sev_rank=0) u, COUNT(*) t, SUM(fixable) f,
    COUNT(DISTINCT vuln_id) vulns
  FROM (
    SELECT scan_id, vuln_id, MAX(sev_rank) sev_rank, MAX(fix_state='fixed') fixable
    FROM findings
    WHERE scan_id IN (SELECT latest_scan_id FROM targets WHERE latest_scan_id IS NOT NULL)
    GROUP BY scan_id, vuln_id, pkg_name, pkg_type, location
  )
  GROUP BY scan_id
) d
WHERE scans.id = d.scan_id;
`,
	// 19: drop packages and findings read from downloaded package files
	// (*.deb, *.rpm), which are not installed, and recount their scans.
	// Doing it here keeps the next scan from reporting them all as fixed.
	// Alerts still queued only for them go too. Change counts are corrected as
	// far as findings are kept: the latest two scans of a target.
	`
CREATE TABLE downloaded AS
  SELECT f.id, f.scan_id, s.target_id, f.vuln_id, f.pkg_name, f.pkg_version, f.pkg_type, f.location, f.first_seen
  FROM findings f JOIN scans s ON s.id = f.scan_id
  WHERE (f.pkg_type='deb' AND f.location GLOB '*.deb') OR (f.pkg_type='rpm' AND f.location GLOB '*.rpm');
CREATE TABLE recount_scans AS SELECT DISTINCT scan_id AS id FROM downloaded;
DELETE FROM notify_pending
  WHERE EXISTS (
    SELECT 1 FROM downloaded d WHERE d.target_id = notify_pending.target_id AND d.vuln_id = notify_pending.vuln_id
      AND d.pkg_name = notify_pending.pkg_name AND d.pkg_version = notify_pending.pkg_version)
  AND NOT EXISTS (
    SELECT 1 FROM findings f JOIN scans s ON s.id = f.scan_id
    WHERE s.target_id = notify_pending.target_id AND f.vuln_id = notify_pending.vuln_id
      AND f.pkg_name = notify_pending.pkg_name AND f.pkg_version = notify_pending.pkg_version
      AND f.id NOT IN (SELECT id FROM downloaded));
UPDATE scans SET new_count = MAX(0, new_count - (
    SELECT COUNT(*) FROM downloaded d WHERE d.scan_id = scans.id AND d.first_seen = scans.received_at))
  WHERE id IN (SELECT id FROM recount_scans);
UPDATE scans SET fixed_count = MAX(0, fixed_count - (
    SELECT COUNT(*) FROM (
      SELECT DISTINCT d.vuln_id, d.pkg_name, d.pkg_type, d.location FROM downloaded d
      WHERE d.scan_id = (SELECT MAX(p.id) FROM scans p WHERE p.target_id = scans.target_id AND p.id < scans.id)
        AND NOT EXISTS (
          SELECT 1 FROM findings f WHERE f.scan_id = scans.id AND f.vuln_id = d.vuln_id
            AND f.pkg_name = d.pkg_name AND f.pkg_type = d.pkg_type AND f.location = d.location))))
  WHERE id IN (SELECT latest_scan_id FROM targets WHERE id IN (SELECT target_id FROM downloaded));
DELETE FROM findings WHERE id IN (SELECT id FROM downloaded);
DELETE FROM sbom_packages
  WHERE (type='deb' AND location GLOB '*.deb') OR (type='rpm' AND location GLOB '*.rpm');
UPDATE scans SET
  critical = d.c, high = d.h, medium = d.m, low = d.l, negligible = d.n, unknown = d.u,
  total = d.t, fixable = d.f
FROM (
  SELECT r.id, COALESCE(SUM(f.sev_rank=5),0) c, COALESCE(SUM(f.sev_rank=4),0) h, COALESCE(SUM(f.sev_rank=3),0) m,
    COALESCE(SUM(f.sev_rank=2),0) l, COALESCE(SUM(f.sev_rank=1),0) n, COALESCE(SUM(f.sev_rank=0),0) u,
    COUNT(f.id) t, COALESCE(SUM(f.fix_state='fixed'),0) f
  FROM recount_scans r LEFT JOIN findings f ON f.scan_id = r.id
  GROUP BY r.id
) d
WHERE scans.id = d.id;
UPDATE scans SET
  dedup_critical = d.c, dedup_high = d.h, dedup_medium = d.m, dedup_low = d.l,
  dedup_negligible = d.n, dedup_unknown = d.u, dedup_total = d.t, dedup_fixable = d.f, dedup_vulns = d.vulns
FROM (
  SELECT id, COALESCE(SUM(sev_rank=5),0) c, COALESCE(SUM(sev_rank=4),0) h, COALESCE(SUM(sev_rank=3),0) m,
    COALESCE(SUM(sev_rank=2),0) l, COALESCE(SUM(sev_rank=1),0) n, COALESCE(SUM(sev_rank=0),0) u,
    COUNT(vuln_id) t, COALESCE(SUM(fixable),0) f, COUNT(DISTINCT vuln_id) vulns
  FROM (
    SELECT r.id, f.vuln_id, MAX(f.sev_rank) sev_rank, MAX(f.fix_state='fixed') fixable
    FROM recount_scans r LEFT JOIN findings f ON f.scan_id = r.id
    GROUP BY r.id, f.vuln_id, f.pkg_name, f.pkg_type, f.location
  )
  GROUP BY id
) d
WHERE scans.id = d.id;
DROP TABLE recount_scans;
DROP TABLE downloaded;
`,
	// 20: record which OS package installed an indexed package's files. Sets
	// from before are stale: they stay in use until the package backfill has
	// read their SBOM again.
	`
ALTER TABLE sbom_packages ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE sbom_packages ADD COLUMN owner_version TEXT NOT NULL DEFAULT '';
CREATE INDEX sbom_packages_owned ON sbom_packages(sha256) WHERE owner <> '';
ALTER TABLE sbom_package_sets ADD COLUMN stale INTEGER NOT NULL DEFAULT 0;
UPDATE sbom_package_sets SET stale = 1;
`,
	// 21: each digest of a tag with those of its platforms ('' = not read), to
	// tell a pin to one platform from a pin to an older build.
	`
ALTER TABLE image_upstream_digests ADD COLUMN platforms TEXT NOT NULL DEFAULT '';
`,
	// 22: what each host's package manager would install (HostRepos as JSON).
	`
CREATE TABLE host_repos (
  host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  data    TEXT NOT NULL,
  received_at INTEGER NOT NULL -- unix seconds; the lists age from here on
);
`,
	// 23: alerts and operational alert state per notification channel, so one
	// failing channel neither blocks the others nor repeats messages on them.
	// Channel 0 is the one from LABWARDEN_NOTIFY_*; it takes over what was
	// already sent. notify_op_state is unused from here on.
	`
CREATE TABLE notify_chan_pending (
  id           INTEGER PRIMARY KEY,
  channel_id   INTEGER NOT NULL,
  host_id      INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  host         TEXT NOT NULL,
  target_id    INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  target       TEXT NOT NULL,
  kind         TEXT NOT NULL,
  vuln_id      TEXT NOT NULL,
  severity     TEXT NOT NULL,
  kev          INTEGER NOT NULL DEFAULT 0,
  pkg_name     TEXT NOT NULL,
  pkg_version  TEXT NOT NULL,
  fix_state    TEXT NOT NULL DEFAULT '',
  fix_versions TEXT NOT NULL DEFAULT '',
  attempts     INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL
);
CREATE INDEX notify_chan_pending_channel ON notify_chan_pending(channel_id, id);
CREATE INDEX notify_chan_pending_host ON notify_chan_pending(host_id);
CREATE INDEX notify_chan_pending_target ON notify_chan_pending(target_id);

CREATE TABLE notify_chan_op_state (
  channel_id INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  subject    TEXT NOT NULL,
  state      TEXT NOT NULL,
  alerted_at TEXT NOT NULL,
  PRIMARY KEY(channel_id, kind, subject)
) WITHOUT ROWID;
INSERT INTO notify_chan_op_state(channel_id, kind, subject, state, alerted_at)
  SELECT 0, kind, subject, state, alerted_at FROM notify_op_state;
`,
	// 24: notification channels managed in the dashboard. Ids are never reused
	// (and never 0, the .env channel): queued alerts and sealed URLs refer to them.
	`
CREATE TABLE notify_channels (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL COLLATE NOCASE UNIQUE,
  enabled      INTEGER NOT NULL DEFAULT 1,
  format       TEXT NOT NULL,
  min_severity TEXT NOT NULL,
  kev          INTEGER NOT NULL,
  fixable_only INTEGER NOT NULL,
  groups       TEXT NOT NULL, -- JSON list; empty = every group
  events       TEXT NOT NULL, -- JSON list of scan, rematch, op, digest
  target       TEXT NOT NULL, -- scheme and host only, safe to show
  sealed_url   BLOB NOT NULL, -- encrypted with notify.key
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
`,
	// 25: when a queued alert may be tried again (Unix seconds, 0 = now).
	`ALTER TABLE notify_chan_pending ADD COLUMN next_at INTEGER NOT NULL DEFAULT 0;`,
	// 26: scans of the newer images on offer, kept apart from the fleet's own
	// hosts, scans and findings (all of it can be made again).
	`CREATE TABLE image_candidates (
  repository TEXT NOT NULL,
  tag        TEXT NOT NULL,             -- the tag to update to: a newer one, or the running one
  digest     TEXT NOT NULL DEFAULT '',  -- what it pointed at when last looked up
  error      TEXT NOT NULL DEFAULT '',  -- why the last attempt did not finish
  checked_at TEXT NOT NULL,
  PRIMARY KEY (repository, tag)
) WITHOUT ROWID;
CREATE TABLE image_candidate_scans (
  digest        TEXT PRIMARY KEY,
  sbom_sha      TEXT NOT NULL,
  grype_version TEXT NOT NULL,
  db_built      TEXT NOT NULL,
  scanned_at    TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE image_candidate_vulns (
  digest   TEXT NOT NULL REFERENCES image_candidate_scans(digest) ON DELETE CASCADE,
  vuln_id  TEXT NOT NULL,
  sev_rank INTEGER NOT NULL,
  kev      INTEGER NOT NULL,
  aliases  TEXT NOT NULL,
  PRIMARY KEY (digest, vuln_id)
) WITHOUT ROWID;
`,
	// 27: when a target that came back had not run, for the history of a host.
	// retired_at only says it for targets that are still gone. A stop within one
	// day changes no daily count and is not kept.
	`CREATE TABLE target_stops (
  id         INTEGER PRIMARY KEY,
  target_id  INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  stopped_at TEXT NOT NULL,
  resumed_at TEXT NOT NULL
);
CREATE INDEX target_stops_target ON target_stops(target_id);
CREATE TRIGGER targets_revive_stops AFTER UPDATE OF retired_at ON targets
WHEN NEW.retired_at IS NULL AND substr(OLD.retired_at,1,10) < substr(NEW.last_scanned,1,10)
BEGIN
  INSERT INTO target_stops(target_id, stopped_at, resumed_at) VALUES (NEW.id, OLD.retired_at, NEW.last_scanned);
END;
`,
	// 28: sign-in through an identity provider (OIDC). pw_fp then fingerprints
	// the provider and its allowlists, so changing those ends its sessions.
	// oidc_states holds the logins under way, each usable once.
	`ALTER TABLE sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'; -- password | oidc
ALTER TABLE sessions ADD COLUMN issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN subject_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN display TEXT NOT NULL DEFAULT '';
CREATE TABLE oidc_states (
  id         INTEGER PRIMARY KEY,
  state_hash TEXT NOT NULL UNIQUE,
  nonce      TEXT NOT NULL,
  verifier   TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
`,
	// 29: which image a scan is of (Syft's ID), so that an image is known again
	// under another target name; and the "<ref>@<image ID>" target of a container
	// whose image shares its ref, also while that target has no result. An alert
	// keeps the image too, to find it under that name; with resolved_at it only
	// waits for the image to show up again.
	`ALTER TABLE scans ADD COLUMN image_id TEXT NOT NULL DEFAULT '';
CREATE INDEX scans_image ON scans(host_id, image_id) WHERE image_id <> '';
ALTER TABLE container_images ADD COLUMN own_target TEXT NOT NULL DEFAULT '';
ALTER TABLE notify_pending ADD COLUMN image_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notify_chan_pending ADD COLUMN image_id TEXT NOT NULL DEFAULT '';
ALTER TABLE notify_chan_pending ADD COLUMN resolved_at TEXT NOT NULL DEFAULT '';
DROP INDEX notify_chan_pending_target;
CREATE INDEX notify_chan_pending_target ON notify_chan_pending(target_id, vuln_id);
`,
}
