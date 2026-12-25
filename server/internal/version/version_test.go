package version

import "testing"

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
