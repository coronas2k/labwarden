// Package packages reads the inventory fields from Syft JSON.
package packages

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const MaxArtifacts = 50000

type Package struct {
	Name, Version, Type, PURL, Location string
	// Owner is the OS package that installed this one's files, or empty.
	Owner, OwnerVersion string
}

func osPackage(typ string) bool {
	return typ == "deb" || typ == "rpm" || typ == "apk" || typ == "alpm"
}

// Downloaded reports whether an OS package was read from a package file, such
// as one left in /var/cache/apt/archives, and not from the package database.
// Syft catalogs *.deb and *.rpm files too, but nothing in them is installed.
func Downloaded(pkgType, path string) bool {
	return (pkgType == "deb" || pkgType == "rpm") && strings.HasSuffix(path, "."+pkgType)
}

// Parse decodes one artifact at a time. Count even unnamed and duplicate
// artifacts against the limit, before retaining any of their fields. Package
// files that are only downloaded are left out.
func Parse(r io.Reader) ([]Package, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	if err := delimiter(d, '{'); err != nil {
		return nil, err
	}
	var out []Package
	seen := make(map[[4]string]int) // index in out
	byID := make(map[string]int)
	found := false
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		if key == "artifactRelationships" && found { // Syft writes them after the artifacts
			if err := readOwners(d, out, byID); err != nil {
				return nil, err
			}
			continue
		}
		if key != "artifacts" {
			if err := skipValue(d); err != nil {
				return nil, err
			}
			continue
		}
		if found {
			return nil, errors.New("duplicate artifacts array")
		}
		found = true
		if err := delimiter(d, '['); err != nil {
			return nil, err
		}
		for n := 0; d.More(); n++ {
			if n >= MaxArtifacts {
				return nil, fmt.Errorf("SBOM exceeds %d artifacts", MaxArtifacts)
			}
			var a struct {
				ID, Name, Version, Type, PURL string
				Locations                     [1]struct{ Path string }
			}
			if err := d.Decode(&a); err != nil {
				return nil, err
			}
			path := a.Locations[0].Path
			k := [4]string{a.Name, a.Version, a.Type, path}
			if a.Name == "" || Downloaded(a.Type, path) {
				continue
			}
			at, ok := seen[k]
			if !ok {
				at = len(out)
				seen[k] = at
				out = append(out, Package{Name: a.Name, Version: a.Version, Type: a.Type, PURL: a.PURL, Location: path})
			}
			if a.ID != "" {
				byID[a.ID] = at
			}
		}
		if err := delimiter(d, ']'); err != nil {
			return nil, err
		}
	}
	if err := delimiter(d, '}'); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("missing artifacts array")
	}
	// Read through EOF to catch trailing data and decompression errors.
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected data after SBOM")
		}
		return nil, err
	}
	return out, nil
}

// readOwners notes which packages came with an OS package. An OS package can
// own another one's files too, but each of those gets its own updates.
func readOwners(d *json.Decoder, pkgs []Package, byID map[string]int) error {
	if err := delimiter(d, '['); err != nil {
		return err
	}
	for d.More() {
		var r struct{ Parent, Child, Type string }
		if err := d.Decode(&r); err != nil {
			return err
		}
		if r.Type != "ownership-by-file-overlap" {
			continue
		}
		parent, ok := byID[r.Parent]
		child, ok2 := byID[r.Child]
		if ok && ok2 && osPackage(pkgs[parent].Type) && !osPackage(pkgs[child].Type) {
			pkgs[child].Owner, pkgs[child].OwnerVersion = pkgs[parent].Name, pkgs[parent].Version
		}
	}
	return delimiter(d, ']')
}

func delimiter(d *json.Decoder, want json.Delim) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("expected %c in Syft JSON", want)
	}
	return nil
}

// Other top-level values (notably files) can be as
// large as artifacts. Walk their tokens instead of buffering a RawMessage.
func skipValue(d *json.Decoder) error {
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}
