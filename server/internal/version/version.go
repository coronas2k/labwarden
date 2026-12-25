// Package version compares package versions across OS and language ecosystems
// and resolves the smallest upgrade target that clears the most findings.
package version

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// IsOSPackage reports whether pkgType uses OS distribution package versioning.
func IsOSPackage(pkgType string) bool {
	switch pkgType {
	case "deb", "apk", "rpm", "alpm":
		return true
	}
	return false
}

var (
	reLeadPrefix  = regexp.MustCompile(`^(?:v|go)(\d)`)
	rePlusBuild   = regexp.MustCompile(`\+.*$`)
	rePreRelease  = regexp.MustCompile(`(\d)\.?(a|b|rc|dev)(\d)`)
	reSemver      = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$`)
	reEpoch       = regexp.MustCompile(`^(?:(\d+):)?([\s\S]*)$`)
	reSeriesSplit = regexp.MustCompile(`[.~+-]`)
	reAllDigits   = regexp.MustCompile(`^\d+$`)
)

func normal(v, pkgType string) string {
	s := strings.TrimSpace(v)
	s = reLeadPrefix.ReplaceAllString(s, "$1")
	if !IsOSPackage(pkgType) {
		s = rePlusBuild.ReplaceAllString(s, "")
		s = strings.Replace(s, "-", "~", 1)
		s = rePreRelease.ReplaceAllString(s, "$1~$2$3")
	}
	return s
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isAlpha(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

func charRank(s string, i int) int {
	if i >= len(s) || isDigit(s[i]) {
		return 0
	}
	c := s[i]
	if c == '~' {
		return -1
	}
	if isAlpha(c) {
		return int(c)
	}
	return int(c) + 256
}

// part implements dpkg version ordering: runs of digits as numbers, the rest by rank.
func part(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if d := charRank(a, i) - charRank(b, j); d != 0 {
				return d
			}
			i++
			j++
		}
		i0 := i
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		j0 := j
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		m := strings.TrimLeft(a[i0:i], "0")
		n := strings.TrimLeft(b[j0:j], "0")
		if len(m) != len(n) {
			return len(m) - len(n)
		}
		if m != n {
			if m < n {
				return -1
			}
			return 1
		}
	}
	return 0
}

func compareSemver(a, b string) (int, bool) {
	ma := reSemver.FindStringSubmatch(strings.TrimSpace(a))
	mb := reSemver.FindStringSubmatch(strings.TrimSpace(b))
	if ma == nil || mb == nil {
		return 0, false
	}
	for i := 1; i <= 3; i++ {
		na, _ := strconv.Atoi(ma[i])
		nb, _ := strconv.Atoi(mb[i])
		if na != nb {
			return na - nb, true
		}
	}
	pa, pb := ma[4], mb[4]
	if pa == "" && pb == "" {
		return 0, true
	}
	if pa == "" {
		return 1, true
	}
	if pb == "" {
		return -1, true
	}
	ia := strings.Split(pa, ".")
	ib := strings.Split(pb, ".")
	maxLen := len(ia)
	if len(ib) > maxLen {
		maxLen = len(ib)
	}
	for i := 0; i < maxLen; i++ {
		if i >= len(ia) {
			return -1, true
		}
		if i >= len(ib) {
			return 1, true
		}
		xa, xb := ia[i], ib[i]
		if xa == xb {
			continue
		}
		na := reAllDigits.MatchString(xa)
		nb := reAllDigits.MatchString(xb)
		if na && nb {
			va, _ := strconv.Atoi(xa)
			vb, _ := strconv.Atoi(xb)
			return va - vb, true
		}
		if na != nb {
			if na {
				return -1, true
			}
			return 1, true
		}
		if xa < xb {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}

func splitVersion(v, pkgType string) (epoch, upstream, rev string) {
	m := reEpoch.FindStringSubmatch(normal(v, pkgType))
	epoch = "0"
	if m[1] != "" {
		epoch = m[1]
	}
	rest := m[2]
	cut := -1
	if IsOSPackage(pkgType) {
		cut = strings.LastIndexByte(rest, '-')
	}
	if cut < 0 {
		return epoch, rest, ""
	}
	return epoch, rest[:cut], rest[cut+1:]
}

// Compare orders two versions for pkgType (<0 if a<b, 0 if equal, >0 if a>b).
func Compare(a, b, pkgType string) int {
	if pkgType == "npm" {
		if sv, ok := compareSemver(a, b); ok {
			return sv
		}
	}
	e1, u1, r1 := splitVersion(a, pkgType)
	e2, u2, r2 := splitVersion(b, pkgType)
	if d := part(e1, e2); d != 0 {
		return d
	}
	if d := part(u1, u2); d != 0 {
		return d
	}
	return part(r1, r2)
}

func series(v, pkgType string, depth int) string {
	s := normal(v, pkgType)
	if m := reEpoch.FindStringSubmatch(s); m != nil {
		s = m[2]
	}
	parts := reSeriesSplit.Split(s, -1)
	if len(parts) > depth {
		parts = parts[:depth]
	}
	return strings.Join(parts, ".")
}

func major(v, pkgType string) string { return series(v, pkgType, 1) }

// Alternatives splits a comma-separated fix version list ("4.2.24, 5.1.12").
func Alternatives(fixVersions string) []string {
	var out []string
	for _, s := range strings.Split(fixVersions, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Clears reports whether upgrading to ver resolves a finding with fixVersions.
func Clears(ver, fixVersions, pkgType string) bool {
	alts := Alternatives(fixVersions)
	if len(alts) == 0 {
		return false
	}
	if len(alts) > 1 {
		vSeries := series(ver, pkgType, 2)
		var same []string
		for _, a := range alts {
			if series(a, pkgType, 2) == vSeries {
				same = append(same, a)
			}
		}
		if len(same) > 0 {
			for _, a := range same {
				if Compare(ver, a, pkgType) >= 0 {
					return true
				}
			}
			return false
		}
		for _, a := range alts {
			if Compare(ver, a, pkgType) < 0 {
				return false
			}
		}
		return true
	}
	return Compare(ver, alts[0], pkgType) >= 0
}

// Upgrade describes the recommended full upgrade and optional same-major stay.
type Upgrade struct {
	Full string
	Stay string
}

// ResolveUpgrade picks the smallest candidate version that clears the most
// findings, and offers a same-major Stay option for non-OS packages when Full
// crosses a major boundary.
func ResolveUpgrade(installed string, fixes []string, pkgType string) *Upgrade {
	seen := make(map[string]struct{})
	var candidates []string
	for _, f := range fixes {
		for _, c := range Alternatives(f) {
			if _, ok := seen[c]; ok {
				continue
			}
			seen[c] = struct{}{}
			if installed == "" || Compare(c, installed, pkgType) > 0 {
				candidates = append(candidates, c)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		return Compare(candidates[i], candidates[j], pkgType) < 0
	})

	best := func(from []string) (string, bool) {
		var topV string
		topN := 0
		for _, v := range from {
			n := 0
			for _, f := range fixes {
				if Clears(v, f, pkgType) {
					n++
				}
			}
			if n > topN {
				topV, topN = v, n
			}
		}
		return topV, topN > 0
	}

	full, ok := best(candidates)
	if !ok {
		return nil
	}
	if IsOSPackage(pkgType) || major(full, pkgType) == major(installed, pkgType) {
		return &Upgrade{Full: full}
	}
	instMaj := major(installed, pkgType)
	var sameMajor []string
	for _, c := range candidates {
		if major(c, pkgType) == instMaj {
			sameMajor = append(sameMajor, c)
		}
	}
	stay, _ := best(sameMajor)
	return &Upgrade{Full: full, Stay: stay}
}
