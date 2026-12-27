package store

import (
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
)

// The advice for an OS package follows what its host can really install.
func TestPatchFollowsHostRepos(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	ts := time.Now().UTC().Format(time.RFC3339)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'vm-1','vm','g',?,?)`, ts, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,distro,first_seen,last_scanned,latest_scan_id) VALUES
		(10,1,'/','directory','debian 12',?,?,100), (11,1,'/srv/chroot','directory','debian 12',?,?,110)`, ts, ts, ts, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES
		(100,1,10,'r','agent',?,?), (110,1,11,'r','agent',?,?)`, ts, ts, ts, ts)
	for _, f := range []struct {
		scan                            int
		pkg, version, typ, state, fixed string
	}{
		{100, "openssl", "3.0.11-1", "deb", "fixed", "3.0.15-1"},
		{100, "curl", "7.88.1-10", "deb", "fixed", "7.88.1-12"},
		{100, "corosync", "3.1.9-pve1", "deb", "not-fixed", ""},
		{100, "frr", "8.4.4-pve1", "deb", "fixed", "8.4.4-1.1"},
		{100, "ceph", "17.2.7-pve1", "deb", "fixed", "17.2.7-pve2"},
		{100, "docker", "1.0-1", "deb", "fixed", "2.0-1"},
		{100, "late", "2.0", "deb", "fixed", "2.1"},
		{100, "kernel", "5.14.0-1.el9", "rpm", "fixed", "0:5.14.0-3.el9"},
		{100, "bash", "5.2-1", "deb", "not-fixed", ""},
		{110, "openssl", "3.0.11-1", "deb", "fixed", "3.0.15-1"},
	} {
		exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,purl,location,fix_state,fix_versions,first_seen,is_current)
			VALUES (?,?,'High',4,?,?,?,'','',?,?,?,1)`, f.scan, "CVE-2026-"+f.pkg, f.pkg, f.version, f.typ, f.state, f.fixed, ts)
	}
	report := func(r *HostRepos) {
		t.Helper()
		if _, err := st.CompleteRunWithImages(ctx, IngestMeta{Host: "vm-1", Kind: "vm"}, "ok", nil, nil, r); err != nil {
			t.Fatal(err)
		}
	}
	// advice maps each package to its fix ("fix <version>", "?" when not
	// confirmed) or to the reason it has none.
	advice := func() (map[string]string, *PatchResponse) {
		t.Helper()
		p, err := st.Patch(ctx, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, x := range p.Fixes {
			for _, it := range x.Items {
				if it.TargetID == 10 {
					got[x.Name] = "fix " + it.Pieces[0].To
					if x.Unconfirmed {
						got[x.Name] += "?"
					}
				}
			}
		}
		for _, b := range p.Blocks {
			got[b.Name] = b.Reason
		}
		return got, p
	}
	check := func(when string, want map[string]string) *PatchResponse {
		t.Helper()
		got, p := advice()
		for name, w := range want {
			if got[name] != w {
				t.Errorf("%s: %s = %q, want %q", when, name, got[name], w)
			}
		}
		return p
	}

	check("no answer", map[string]string{"openssl": "fix 3.0.15-1?", "curl": "fix 7.88.1-12?", "corosync": "waiting", "frr": "fix 8.4.4-1.1?"})

	repos := &HostRepos{Age: 3600, Packages: []RepoPackage{
		{Name: "openssl", Version: "3.0.11-1", Candidate: "3.0.17-1", Held: true},
		{Name: "curl", Version: "7.88.1-10", Candidate: "7.88.1-11"},
		{Name: "corosync", Version: "3.1.9-pve1", Origin: "Proxmox"},
		{Name: "frr", Version: "8.4.4-pve1", Origin: "Proxmox"},
		{Name: "ceph", Version: "17.2.7-pve1", Candidate: "17.2.8-pve1", Origin: "Proxmox"},
		// Below the distribution's fix, by a number that means nothing here.
		{Name: "docker", Version: "1.0-1", Candidate: "1.1-1", Origin: "Docker"},
		{Name: "late", Version: "1.9"},
		// Two kernels installed: the newer one has the fix.
		{Name: "kernel", Version: "0:5.14.0-1.el9"},
		{Name: "kernel", Version: "0:5.14.0-3.el9"},
		{Name: "bash", Version: "5.2-1"},
	}}
	report(repos)
	recent := map[string]string{
		"curl":     "unavailable",
		"corosync": "vendor",
		"frr":      "vendor",
		"ceph":     "fix 17.2.8-pve1?",
		"docker":   "fix 1.1-1?",
		"late":     "fix 2.1?", // the answer is about another version
		"kernel":   "fix 0:5.14.0-3.el9",
		"bash":     "waiting",
		// The copy under /srv/chroot is not covered by the answer.
		"openssl": "fix 3.0.17-1?",
	}
	p := check("recent lists", recent)
	for _, b := range p.Blocks {
		if want := map[bool]string{true: "Proxmox"}[b.Reason == "vendor"]; b.Origin != want {
			t.Errorf("%s: origin %q, want %q", b.ID, b.Origin, want)
		}
	}
	for _, x := range p.Fixes {
		for _, it := range x.Items {
			if held := it.Pieces[0].Held; held != (x.Name == "openssl" && it.TargetID == 10) {
				t.Errorf("%s on target %d: held = %v", x.Name, it.TargetID, held)
			}
		}
	}
	if info, err := st.PatchVulnInfo(ctx, "CVE-2026-curl"); err != nil || info.StuckCount != 1 || len(info.FixIDs) != 0 {
		t.Errorf("vulnerability details disagree with the Patch page: %+v, %v", info, err)
	}

	exec(`UPDATE targets SET retired_at = ? WHERE id = 11`, ts)
	recent["openssl"] = "fix 3.0.17-1"
	report(repos)
	check("only the host's own system", recent)

	// Old lists can offer a fix, but not rule one out.
	repos.Age = maxListAge + 1
	report(repos)
	check("old lists", map[string]string{"openssl": "fix 3.0.17-1", "curl": "fix 7.88.1-12?", "corosync": "vendor"})

	// So do lists that were recent when the host last reported.
	repos.Age = maxListAge - 3600
	report(repos)
	check("almost old lists", map[string]string{"curl": "unavailable"})
	exec(`UPDATE host_repos SET received_at = received_at - 7200`)
	st.bumpGen()
	check("a host gone silent", map[string]string{"curl": "fix 7.88.1-12?"})

	isEOL := true
	if err := st.UpsertEOLCycles(ctx, []eol.Cycle{{Product: "debian", Cycle: "12", IsEOL: &isEOL, EOLFrom: "2024-06-30", FetchedAt: ts}}); err != nil {
		t.Fatal(err)
	}
	repos.Age = 0
	report(repos)
	check("ended system", map[string]string{"openssl": "fix 3.0.17-1", "corosync": "vendor"})
	if _, p := advice(); !hasReason(p, "eol") || hasReason(p, "unavailable") {
		t.Error("ended system: curl's fix should count as end of life")
	}

	report(nil)
	check("a run without an answer forgets the last", map[string]string{"openssl": "fix 3.0.15-1?", "curl": "fix 7.88.1-12?"})
}

func hasReason(p *PatchResponse, reason string) bool {
	for _, b := range p.Blocks {
		if b.Reason == reason {
			return true
		}
	}
	return false
}
