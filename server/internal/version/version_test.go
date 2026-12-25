package version

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompareDebian(t *testing.T) {
	cases := []struct {
		a, b string
		want int // -1, 0, +1
	}{
		{"1.0~beta1", "1.0", -1},
		{"3.0.15-1~deb12u1", "3.0.15-1", -1},
		{"3.0.15-1~deb12u1", "3.0.17-1~deb12u2", -1},
		{"1:1.0-1", "99.0-1", 1},
		{"2.36-9+deb12u10", "2.36-9+deb12u9", 1},
	}
	for _, tc := range cases {
		got := Compare(tc.a, tc.b, "deb")
		if (tc.want < 0 && got >= 0) || (tc.want > 0 && got <= 0) || (tc.want == 0 && got != 0) {
			t.Errorf("Compare(%q, %q, deb) = %d, want sign %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareEcosystems(t *testing.T) {
	cases := []struct {
		a, b, typ string
		want      int
	}{
		{"1.36.1-r29", "1.36.1-r30", "apk", -1},
		{"2.2.28", "5.2.19", "python", -1},
		{"1.0.0-alpha.1", "1.0.0", "npm", -1},
		{"1.0.0-beta10", "1.0.0-beta2", "npm", -1},
		{"1.0.0-beta.2", "1.0.0-beta.10", "npm", -1},
		{"v1.18.0", "v1.24.3", "go-module", -1},
		{"1.2.3.post1", "1.2.3", "python", 1},
	}
	for _, tc := range cases {
		got := Compare(tc.a, tc.b, tc.typ)
		if (tc.want < 0 && got >= 0) || (tc.want > 0 && got <= 0) || (tc.want == 0 && got != 0) {
			t.Errorf("Compare(%q, %q, %q) = %d, want sign %d", tc.a, tc.b, tc.typ, got, tc.want)
		}
	}
}

func TestClears(t *testing.T) {
	const fixes = "2.2.28, 3.2.25, 4.2.11"
	cases := []struct {
		ver  string
		want bool
	}{
		{"5.2.19", true},
		{"2.2.28", true},
		{"2.2.20", false},
		{"3.1.0", false},
	}
	for _, tc := range cases {
		if got := Clears(tc.ver, fixes, "python"); got != tc.want {
			t.Errorf("Clears(%q, %q, python) = %v, want %v", tc.ver, fixes, got, tc.want)
		}
	}
}

func TestResolveUpgrade(t *testing.T) {
	up := ResolveUpgrade("2.2.10", []string{"2.2.28, 3.2.25, 4.2.11", "4.2.17, 5.1.5, 5.2.19", "2.2.24, 3.2.18"}, "python")
	if up == nil || up.Full != "4.2.17" || up.Stay != "2.2.28" {
		t.Fatalf("python multi-branch = %+v, want {Full:4.2.17 Stay:2.2.28}", up)
	}
	up = ResolveUpgrade("3.0.11-1~deb12u2", []string{"3.0.15-1~deb12u1", "3.0.17-1~deb12u2"}, "deb")
	if up == nil || up.Full != "3.0.17-1~deb12u2" || up.Stay != "" {
		t.Fatalf("deb = %+v, want {Full:3.0.17-1~deb12u2}", up)
	}
	// Never recommend downgrading to an older release branch.
	up = ResolveUpgrade("4.2.1", []string{"2.2.28, 3.2.25, 4.2.11"}, "python")
	if up == nil || up.Full != "4.2.11" || up.Stay != "" {
		t.Fatalf("no downgrade 4.2.1 = %+v, want {Full:4.2.11}", up)
	}
	up = ResolveUpgrade("3.2.10", []string{"2.2.28, 3.2.25, 4.2.11", "4.2.17, 5.1.5"}, "python")
	if up == nil || up.Full != "4.2.17" || up.Stay != "3.2.25" {
		t.Fatalf("no downgrade 3.2.10 = %+v, want {Full:4.2.17 Stay:3.2.25}", up)
	}
}

func TestIsOSPackage(t *testing.T) {
	for _, typ := range []string{"deb", "apk", "rpm", "alpm"} {
		if !IsOSPackage(typ) {
			t.Errorf("IsOSPackage(%q) = false, want true", typ)
		}
	}
	for _, typ := range []string{"npm", "python", "go-module"} {
		if IsOSPackage(typ) {
			t.Errorf("IsOSPackage(%q) = true, want false", typ)
		}
	}
}

// randomVersion covers the shapes Compare treats differently: two to four
// parts, pre-releases, builds, epochs, revisions and v/go prefixes.
func randomVersion(r *rand.Rand) string {
	v := fmt.Sprintf("%d.%d", r.IntN(3), r.IntN(3))
	for range r.IntN(3) {
		v += fmt.Sprintf(".%d", r.IntN(4))
	}
	v += []string{"", "", "", "", "-rc1", "-rc.2", "-alpha", "-alpha.1", "-beta", "rc1", ".post1", "+build.1",
		"-1", "-2", "-1~deb12u1", "+deb12u2", "~beta1", "a", "-r3", "_p1"}[r.IntN(20)]
	return []string{"", "", "", "", "", "v", "go", "1:"}[r.IntN(8)] + v
}

// clearCounts is a shortcut for calling Clears on every pair; it must agree.
func TestClearCountsMatchesClears(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, typ := range []string{"deb", "apk", "rpm", "linux-kernel", "python", "npm", "go-module"} {
		for range 600 {
			findings := map[string]int{}
			var candidates []string
			for range 1 + r.IntN(8) {
				alts := []string{randomVersion(r)}
				for r.IntN(2) == 0 {
					alts = append(alts, randomVersion(r))
				}
				findings[strings.Join(alts, ", ")] += 1 + r.IntN(3)
				candidates = append(candidates, alts...)
			}
			slices.SortStableFunc(candidates, func(a, b string) int { return Compare(a, b, typ) })
			got := clearCounts(candidates, findings, typ)
			for i, c := range candidates {
				want := 0
				for f, n := range findings {
					if Clears(c, f, typ) {
						want += n
					}
				}
				if got[i] != want {
					t.Fatalf("%s: %q clears %d of %v, want %d", typ, c, got[i], findings, want)
				}
			}
		}
	}
}

// A kernel image carries thousands of findings with mostly different fix lists.
// Testing every candidate against every finding took minutes and left the Patch
// page loading; the bound is far above what the current code needs.
func TestResolveUpgradeKernelSizedPackage(t *testing.T) {
	branches := []string{"5.10", "5.15", "6.1", "6.6", "6.12", "6.18"}
	fixes := make([]string, 12000)
	for i := range fixes {
		var alts []string
		for j, b := range branches {
			alts = append(alts, fmt.Sprintf("%s.%d", b, 1+(i%3000)/(j+1)))
		}
		fixes[i] = strings.Join(alts, ", ")
	}
	start := time.Now()
	up := ResolveUpgrade("6.8.0-generic", fixes, "linux-kernel")
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("resolving %d findings took %v", len(fixes), took)
	}
	if up == nil || up.Full != "6.12.600" || up.Stay != "" {
		t.Errorf("ResolveUpgrade = %+v", up)
	}
}
