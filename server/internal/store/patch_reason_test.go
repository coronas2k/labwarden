package store

import (
	"testing"
)

// A fix inside an image waits for a newer one only when a finished check says
// there is none. Everything short of that is "unchecked".
func TestClassifyImageStatus(t *testing.T) {
	fixed := &patchRawFinding{targetID: 1, hostKind: "vm", pkgName: "openssl", pkgType: "deb", fixState: "fixed", fixVersions: "3.1"}
	for _, tc := range []struct {
		statuses []string
		want     string
	}{
		{[]string{"current"}, "image"},
		{[]string{"unchecked"}, "unchecked"},
		{[]string{"error"}, "unchecked"},
		{[]string{"not_found"}, "unchecked"},
		{[]string{"pinned"}, "unchecked"},
		{[]string{"pinned", "current"}, "image"},
		{[]string{"unchecked", "outdated"}, ""},
		{[]string{"local"}, ""},
	} {
		c := &patchContext{imagesByTarget: map[int64][]*patchImageMeta{}}
		for _, st := range tc.statuses {
			c.imagesByTarget[1] = append(c.imagesByTarget[1], &patchImageMeta{status: st})
		}
		if _, got := c.classify(fixed); got != tc.want {
			t.Errorf("%v: reason %q, want %q", tc.statuses, got, tc.want)
		}
	}
	central := *fixed
	central.hostKind = "central"
	if _, got := (&patchContext{}).classify(&central); got != "image" {
		t.Errorf("central scan: reason %q, want image", got)
	}
}

func TestClassifyInexactReference(t *testing.T) {
	f := &patchRawFinding{pkgName: "actions/download-artifact", pkgVersion: "v4", pkgType: "github-action", fixState: "fixed", fixVersions: "4.1.3"}
	c := &patchContext{}
	if refs, got := c.classify(f); got != "inexact" || refs != nil {
		t.Errorf("v4 with fix 4.1.3: %v, %q; want inexact", refs, got)
	}
	f.fixVersions = "5.0.0"
	if refs, got := c.classify(f); got != "" || len(refs) != 1 {
		t.Errorf("v4 with fix 5.0.0: %v, %q; want an upgrade", refs, got)
	}
}
