package store

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// The regular expressions that patch.go used to read titles, source names and
// epochs with. They define what it must still return.
var (
	refUpstream     = regexp.MustCompile(`[?&]upstream=([^&]+)`)
	refUpstreamVer  = regexp.MustCompile(`(?:%40|@).*`)
	refEpochLead    = regexp.MustCompile(`^\d+:`)
	refIssueSummary = regexp.MustCompile(`(?i)^Issue summary:\s*`)
	refSpaces       = regexp.MustCompile(`\s+`)
	refTrailWord    = regexp.MustCompile(`\s+\S*$`)
)

func refTitleOf(description, fallback string) string {
	text := strings.TrimSpace(refSpaces.ReplaceAllString(refIssueSummary.ReplaceAllString(description, ""), " "))
	if text == "" {
		return fallback
	}
	for i := 11; i < len(text); i++ { // bytes, not characters
		c := text[i]
		if (c == '.' || c == '!' || c == '?') && (i+1 == len(text) || text[i+1] == ' ') {
			if c != '.' {
				i++
			}
			text = text[:i]
			break
		}
	}
	if utf8.RuneCountInString(text) <= 130 {
		return text
	}
	return refTrailWord.ReplaceAllString(string([]rune(text)[:127]), "") + "…"
}

func refSourceName(purl, pkgName string) string {
	if m := refUpstream.FindStringSubmatch(purl); m != nil {
		return refUpstreamVer.ReplaceAllString(m[1], "")
	}
	return pkgName
}

func TestPatchTextMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	join := func(n int, words ...string) string {
		var b strings.Builder
		for range r.IntN(n) {
			b.WriteString(words[r.IntN(len(words))])
		}
		return b.String()
	}
	for range 50000 {
		desc := []string{"", "Issue summary:", "ISSUE Summary: \n"}[r.IntN(3)] +
			join(60, "overflow", "é", "a", "in", " ", " ", " ", "  ", "\n", "\t\r\n", "\f", "\v", ".", ". ", "! ", "?", "1.2")
		if got, want := patchTitleOf(desc, "CVE"), refTitleOf(desc, "CVE"); got != want {
			t.Fatalf("patchTitleOf(%q) = %q, want %q", desc, got, want)
		}
		purl := "pkg:deb/debian/libssl3" + join(8, "?", "&", "upstream=", "openssl", "@3.0", "%403.0", "arch=amd64")
		if got, want := patchSourceName(purl, "libssl3"), refSourceName(purl, "libssl3"); got != want {
			t.Fatalf("patchSourceName(%q) = %q, want %q", purl, got, want)
		}
		v := join(6, "1", "20", ":", ".", "-", "a")
		if got, want := patchTrimEpoch(v), refEpochLead.ReplaceAllString(v, ""); got != want {
			t.Fatalf("patchTrimEpoch(%q) = %q, want %q", v, got, want)
		}
	}
	for _, desc := range []string{strings.Repeat("é", 131) + "\u00a0ü", "éééééé. Next sentence is long enough."} {
		if got, want := patchTitleOf(desc, ""), refTitleOf(desc, ""); got != want {
			t.Errorf("patchTitleOf(%q) = %q, want %q", desc, got, want)
		}
	}
}
