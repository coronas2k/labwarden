package packages

import (
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParse(t *testing.T) {
	const doc = `{"source":{"artifacts":[{"name":"not a package"}]},"artifacts":[
		{"name":"lib","version":"1","type":"deb","purl":"pkg:deb/lib@1","locations":[{"path":"/a"},{"path":"/b"}]},
		{"name":"lib","version":"1","type":"deb","purl":"another","locations":[{"path":"/a"}]},
		{"name":"lib","version":"1","type":"deb","locations":[{"path":"/b"}]},
		{"name":"lib","version":"2","type":"deb","locations":[]},
		{"name":"lib","version":"2","type":"rpm"},
		{"name":"","version":"1"}
	],"files":[{"metadata":{"size":42}}],"schema":"syft"}`
	got, err := Parse(iotest.OneByteReader(strings.NewReader(doc)))
	want := []Package{
		{Name: "lib", Version: "1", Type: "deb", PURL: "pkg:deb/lib@1", Location: "/a"},
		{Name: "lib", Version: "1", Type: "deb", PURL: "", Location: "/b"},
		{Name: "lib", Version: "2", Type: "deb", PURL: "", Location: ""},
		{Name: "lib", Version: "2", Type: "rpm", PURL: "", Location: ""},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Parse = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseArtifactLimit(t *testing.T) {
	prefix := `{"artifacts":[` + strings.Repeat(`{},`, MaxArtifacts-1) + `{"name":"last"}`
	if got, err := Parse(strings.NewReader(prefix + `]}`)); err != nil || len(got) != 1 {
		t.Fatalf("at limit: %v, %v", got, err)
	}
	if _, err := Parse(strings.NewReader(prefix + `,{"name":"last"}]}`)); err == nil || !strings.Contains(err.Error(), "50000") {
		t.Fatalf("over limit: %v", err)
	}
}

func TestParseRejectsInvalidSBOM(t *testing.T) {
	for _, doc := range []string{`{}`, `{"artifacts":{}}`, `{"artifacts":[`, `{"artifacts":[]}[]`,
		`{"artifacts":[],"artifacts":[]}`, `{"artifacts":[],"files":[{`} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

func TestParseKeepsFirstRepresentativeLocation(t *testing.T) {
	const doc = `{"artifacts":[{"name":"openssl","version":"3.0","type":"deb","locations":[{"path":"/usr/lib/ssl"},{"path":"/etc/ssl"}]}]}`
	got, err := Parse(strings.NewReader(doc))
	want := []Package{{Name: "openssl", Version: "3.0", Type: "deb", PURL: "", Location: "/usr/lib/ssl"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Parse = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseSkipsDownloadedPackageFiles(t *testing.T) {
	const doc = `{"artifacts":[
		{"name":"tar","version":"2","type":"deb","locations":[{"path":"/var/lib/dpkg/status"}]},
		{"name":"tar","version":"1","type":"deb","locations":[{"path":"/var/cache/apt/archives/tar_1_amd64.deb"}]},
		{"name":"base-files","version":"12","type":"deb","locations":[{"path":"/var/lib/dpkg/status.d/base"}]},
		{"name":"bash","version":"5","type":"rpm","locations":[{"path":"/var/lib/rpm/rpmdb.sqlite"}]},
		{"name":"zlib","version":"1","type":"rpm","locations":[{"path":"/var/cache/dnf/zlib-1.x86_64.rpm"}]},
		{"name":"musl","version":"1","type":"apk","locations":[{"path":"/lib/apk/db/installed"}]},
		{"name":"left-pad","version":"1","type":"npm","locations":[{"path":"/srv/odd.deb"}]}
	]}`
	got, err := Parse(strings.NewReader(doc))
	want := []Package{
		{Name: "tar", Version: "2", Type: "deb", PURL: "", Location: "/var/lib/dpkg/status"},
		{Name: "base-files", Version: "12", Type: "deb", PURL: "", Location: "/var/lib/dpkg/status.d/base"},
		{Name: "bash", Version: "5", Type: "rpm", PURL: "", Location: "/var/lib/rpm/rpmdb.sqlite"},
		{Name: "musl", Version: "1", Type: "apk", PURL: "", Location: "/lib/apk/db/installed"},
		{Name: "left-pad", Version: "1", Type: "npm", PURL: "", Location: "/srv/odd.deb"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Parse = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseOwners(t *testing.T) {
	const doc = `{"artifacts":[
		{"id":"d1","name":"skopeo","version":"1.9-1","type":"deb","locations":[{"path":"/var/lib/dpkg/status"}]},
		{"id":"d2","name":"skopeo-doc","version":"1.9-1","type":"deb","locations":[{"path":"/var/lib/dpkg/status"}]},
		{"id":"g1","name":"stdlib","version":"go1.19","type":"go-module","locations":[{"path":"/usr/bin/skopeo"}]},
		{"id":"g2","name":"stdlib","version":"go1.19","type":"go-module","locations":[{"path":"/usr/bin/skopeo"}]},
		{"id":"g3","name":"stdlib","version":"go1.22","type":"go-module","locations":[{"path":"/usr/local/bin/syft"}]},
		{"id":"n1","name":"npm","version":"9","type":"npm","locations":[{"path":"/opt/a"}]},
		{"id":"n2","name":"tar","version":"6","type":"npm","locations":[{"path":"/opt/a/tar"}]}
	],"artifactRelationships":[
		{"parent":"d1","child":"file","type":"contains"},
		{"parent":"d1","child":"g2","type":"ownership-by-file-overlap","metadata":{"files":["/usr/bin/skopeo"]}},
		{"parent":"d1","child":"d2","type":"ownership-by-file-overlap"},
		{"parent":"n1","child":"n2","type":"ownership-by-file-overlap"},
		{"parent":"gone","child":"g3","type":"ownership-by-file-overlap"},
		{"parent":"d1","child":"g3","type":"dependency-of"}
	],"files":[]}`
	got, err := Parse(strings.NewReader(doc))
	if err != nil || len(got) != 6 {
		t.Fatalf("Parse = %+v, %v", got, err)
	}
	for _, p := range got {
		want, wantVersion := "", ""
		if p.Location == "/usr/bin/skopeo" { // linked through its duplicate g2
			want, wantVersion = "skopeo", "1.9-1"
		}
		if p.Owner != want || p.OwnerVersion != wantVersion {
			t.Errorf("%s %s at %s: owner %q %q, want %q %q", p.Name, p.Version, p.Location, p.Owner, p.OwnerVersion, want, wantVersion)
		}
	}
	if _, err := Parse(strings.NewReader(`{"artifacts":[],"artifactRelationships":[{"parent":1}]}`)); err == nil {
		t.Error("accepted a malformed relationship")
	}
}
