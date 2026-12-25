package version

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The regular expressions that version.go used to read versions with. They
// define what it must still return, see TestMatchesReference.

var (
	reLeadPrefix  = regexp.MustCompile(`^(?:v|go)(\d)`)
	rePlusBuild   = regexp.MustCompile(`\+.*$`)
	rePreRelease  = regexp.MustCompile(`(\d)\.?(a|b|rc|dev)(\d)`)
	reSemver      = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$`)
	reEpoch       = regexp.MustCompile(`^(?:(\d+):)?([\s\S]*)$`)
	reSeriesSplit = regexp.MustCompile(`[.~+-]`)
	reAllDigits   = regexp.MustCompile(`^\d+$`)
)

func refNormal(v, pkgType string) string {
	s := strings.TrimSpace(v)
	s = reLeadPrefix.ReplaceAllString(s, "$1")
	if !IsOSPackage(pkgType) {
		s = rePlusBuild.ReplaceAllString(s, "")
		s = strings.Replace(s, "-", "~", 1)
		s = rePreRelease.ReplaceAllString(s, "$1~$2$3")
	}
	return s
}

func refCompareSemver(a, b string) (int, bool) {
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

func refSplitVersion(v, pkgType string) (epoch, upstream, rev string) {
	m := reEpoch.FindStringSubmatch(refNormal(v, pkgType))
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

func refCompare(a, b, pkgType string) int {
	if pkgType == "npm" {
		if sv, ok := refCompareSemver(a, b); ok {
			return sv
		}
	}
	e1, u1, r1 := refSplitVersion(a, pkgType)
	e2, u2, r2 := refSplitVersion(b, pkgType)
	if d := part(e1, e2); d != 0 {
		return d
	}
	if d := part(u1, u2); d != 0 {
		return d
	}
	return part(r1, r2)
}

func refSeries(v, pkgType string, depth int) string {
	s := refNormal(v, pkgType)
	if m := reEpoch.FindStringSubmatch(s); m != nil {
		s = m[2]
	}
	parts := reSeriesSplit.Split(s, -1)
	if len(parts) > depth {
		parts = parts[:depth]
	}
	return strings.Join(parts, ".")
}

func refMajor(v, pkgType string) string { return refSeries(v, pkgType, 1) }

func refClears(ver, fixVersions, pkgType string) bool {
	alts := Alternatives(fixVersions)
	if len(alts) == 0 {
		return false
	}
	if len(alts) > 1 {
		vSeries := refSeries(ver, pkgType, 2)
		var same []string
		for _, a := range alts {
			if refSeries(a, pkgType, 2) == vSeries {
				same = append(same, a)
			}
		}
		if len(same) > 0 {
			for _, a := range same {
				if refCompare(ver, a, pkgType) >= 0 {
					return true
				}
			}
			return false
		}
		for _, a := range alts {
			if refCompare(ver, a, pkgType) < 0 {
				return false
			}
		}
		return true
	}
	return refCompare(ver, alts[0], pkgType) >= 0
}

// refResolveUpgrade tests every candidate against every finding.
func refResolveUpgrade(installed string, fixes []string, pkgType string) *Upgrade {
	seen := map[string]bool{}
	var candidates []string
	for _, f := range fixes {
		for _, c := range Alternatives(f) {
			if !seen[c] && (installed == "" || refCompare(c, installed, pkgType) > 0) {
				candidates = append(candidates, c)
			}
			seen[c] = true
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return refCompare(candidates[i], candidates[j], pkgType) < 0 })
	best := func(keep func(string) bool) string {
		top, topN := "", 0
		for _, c := range candidates {
			n := 0
			for _, f := range fixes {
				if refClears(c, f, pkgType) {
					n++
				}
			}
			if n > topN && keep(c) {
				top, topN = c, n
			}
		}
		return top
	}
	full := best(func(string) bool { return true })
	if full == "" {
		return nil
	}
	major := refMajor(installed, pkgType)
	if IsOSPackage(pkgType) || refMajor(full, pkgType) == major {
		return &Upgrade{Full: full}
	}
	return &Upgrade{Full: full, Stay: best(func(v string) bool { return refMajor(v, pkgType) == major })}
}
