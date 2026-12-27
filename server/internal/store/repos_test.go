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

// Fixes name versions of the source package. A binary package with a number of
// its own must be judged by the source its candidate was built from.
func TestOfferUsesSourceVersion(t *testing.T) {
	const (
		ldb    = "pkg:deb/debian/libldb2@2.11.0?arch=amd64&distro=debian-13&upstream=samba%402%3A4.22.11-0u1"
		fcntl  = "pkg:rpm/rocky/perl-Fcntl@1.13-470.el9?arch=x86_64&upstream=perl-5.32.1-470.el9.src.rpm"
		kernel = "pkg:rpm/rocky/kernel@5.14.0-1.el9?arch=x86_64&upstream=kernel-5.14.0-1.el9.src.rpm"
	)
	for _, tc := range []struct {
		name, typ, purl, installed, fix string
		candidate, source               string
		want                            offerState
	}{
		{"own number, fixed source", "deb", ldb, "2:2.11.0-u1", "2:4.22.11-0u3", "2:2.11.0-u3", "2:4.22.11-0u3", offerReady},
		{"own number, old source", "deb", ldb, "2:2.11.0-u1", "2:4.22.11-0u3", "2:2.11.0-u2", "2:4.22.11-0u2", offerMissing},
		{"own number above the fix, old source", "deb", "pkg:deb/debian/x@9?upstream=y%401.0-1", "9.0-1", "1.0-3", "9.0-2", "1.0-2", offerMissing},
		{"only the own number has an epoch", "deb", "pkg:deb/debian/x@1?upstream=y%401.0-1", "1:1.0-1", "1.0-3", "1:1.0-2", "1.0-2", offerMissing},
		{"own number, older agent", "deb", ldb, "2:2.11.0-u1", "2:4.22.11-0u3", "2:2.11.0-u3", "", offerUnknown},
		{"own number, nothing newer", "deb", ldb, "2:2.11.0-u1", "2:4.22.11-0u3", "", "", offerMissing},
		{"same number, older agent", "deb", "pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl", "3.0.11-1", "3.0.15-1", "3.0.15-1", "", offerReady},
		{"rebuilt binary", "deb", "pkg:deb/debian/x@1?upstream=y%401.0-1", "1.0-1+b2", "1.0-1+deb13u1", "1.0-1+deb13u1", "1.0-1+deb13u1", offerReady},
		{"rpm, own number", "rpm", fcntl, "0:1.13-470.el9", "4:5.32.1-484.el9_8", "0:1.13-484.el9_8", "5.32.1-484.el9_8", offerReady},
		{"rpm, own number, old source", "rpm", fcntl, "0:1.13-470.el9", "4:5.32.1-484.el9_8", "0:1.13-481.el9", "5.32.1-481.el9", offerMissing},
		{"rpm, own number, older agent", "rpm", fcntl, "0:1.13-470.el9", "4:5.32.1-484.el9_8", "0:1.13-484.el9_8", "", offerUnknown},
		{"rpm, same number", "rpm", kernel, "5.14.0-1.el9", "0:5.14.0-3.el9", "0:5.14.0-3.el9", "5.14.0-3.el9", offerReady},
	} {
		c := &patchContext{offers: map[int64]*hostOffers{1: {recent: true, packages: map[string][]RepoPackage{
			"p": {{Name: "p", Version: tc.installed, Candidate: tc.candidate, Source: tc.source}},
		}}}}
		f := &patchRawFinding{hostID: 1, targetName: "/", pkgName: "p", pkgType: tc.typ, purl: tc.purl,
			pkgVersion: tc.installed, fixState: "fixed", fixVersions: tc.fix}
		o := c.offer(f)
		if o.state != tc.want {
			t.Errorf("%s: state %d, want %d", tc.name, o.state, tc.want)
		}
		if want := map[bool]string{true: tc.candidate}[tc.want == offerReady]; o.to != want {
			t.Errorf("%s: offers %q, want %q", tc.name, o.to, want)
		}
	}
}

// The samba upgrade includes its libraries, and is still called by samba's
// version, also when a library is all there is to upgrade.
func TestPatchKeepsSourceVersionInTitle(t *testing.T) {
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
	exec(`INSERT INTO targets(id,host_id,name,type,distro,first_seen,last_scanned,latest_scan_id) VALUES (10,1,'/','directory','debian 13',?,?,100)`, ts, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES (100,1,10,'r','agent',?,?)`, ts, ts)
	for _, p := range [][3]string{
		{"libldb2", "2:2.11.0-u1", "pkg:deb/debian/libldb2@2.11.0-u1?upstream=samba%402%3A4.22.11-0u1"},
		{"samba-libs", "2:4.22.11-0u1", "pkg:deb/debian/samba-libs@4.22.11-0u1?upstream=samba"},
	} {
		exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,purl,location,fix_state,fix_versions,first_seen,is_current)
			VALUES (100,'CVE-2026-1','High',4,?,?,'deb',?,'','fixed','2:4.22.11-0u3',?,1)`, p[0], p[1], p[2], ts)
	}
	if _, err := st.CompleteRunWithImages(ctx, IngestMeta{Host: "vm-1", Kind: "vm"}, "ok", nil, nil, &HostRepos{Packages: []RepoPackage{
		{Name: "libldb2", Version: "2:2.11.0-u1", Candidate: "2:2.11.0-u3", Source: "2:4.22.11-0u3"},
		{Name: "samba-libs", Version: "2:4.22.11-0u1", Candidate: "2:4.22.11-0u3", Source: "2:4.22.11-0u3"},
	}}); err != nil {
		t.Fatal(err)
	}
	p, err := st.Patch(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Fixes) != 1 || len(p.Blocks) != 0 {
		t.Fatalf("%d fixes and %d blocks, want one fix", len(p.Fixes), len(p.Blocks))
	}
	x := p.Fixes[0]
	if x.Name != "samba" || x.From != "4.22.11-0u1" || x.To != "4.22.11-0u3" || x.Unconfirmed {
		t.Errorf("fix %s %s > %s, unconfirmed %v", x.Name, x.From, x.To, x.Unconfirmed)
	}
	to := map[string]string{}
	for _, pc := range x.Items[0].Pieces {
		to[pc.Name] = pc.To
	}
	if to["libldb2"] != "2:2.11.0-u3" || to["samba-libs"] != "2:4.22.11-0u3" {
		t.Errorf("pieces upgrade to %v, want the versions apt installs", to)
	}

	exec(`DELETE FROM findings WHERE pkg_name = 'samba-libs'`)
	st.bumpGen()
	if p, err = st.Patch(ctx, 0, ""); err != nil || len(p.Fixes) != 1 {
		t.Fatalf("only libldb2: %v, %v", p, err)
	}
	if x := p.Fixes[0]; x.From != "4.22.11-0u1" || x.To != "4.22.11-0u3" {
		t.Errorf("only libldb2: %s > %s, want samba's versions", x.From, x.To)
	}
}
