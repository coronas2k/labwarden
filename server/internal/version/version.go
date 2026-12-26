// Package version compares package versions across OS and language ecosystems
// and resolves the smallest upgrade target that clears the most findings.
package version

import (
	"slices"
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

// normal strips a v or go prefix, and outside OS packages also the build
// metadata, and marks a pre-release with "~" so that it sorts first.
func normal(v string, osPkg bool) string {
	s := strings.TrimSpace(v)
	for _, prefix := range []string{"v", "go"} {
		if rest, ok := strings.CutPrefix(s, prefix); ok && rest != "" && isDigit(rest[0]) {
			s = rest
			break
		}
	}
	if osPkg {
		return s
	}
	line := strings.LastIndexByte(s, '\n') + 1
	if i := strings.IndexByte(s[line:], '+'); i >= 0 {
		s = s[:line+i]
	}
	return markPreReleases(strings.Replace(s, "-", "~", 1))
}

// markPreReleases rewrites a, b, rc or dev between two digits, with an optional
// dot before it, to "~" and the word: "1.0rc1" and "1.0.rc1" become "1.0~rc1".
func markPreReleases(s string) string {
	var out strings.Builder
	done := 0 // s[:done] is in out
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			continue
		}
		word := i + 1
		if word < len(s) && s[word] == '.' {
			word++
		}
		end := word + preReleaseWord(s[word:])
		if end == word || end == len(s) || !isDigit(s[end]) {
			continue
		}
		out.WriteString(s[done : i+1])
		out.WriteByte('~')
		out.WriteString(s[word : end+1])
		done = end + 1
		i = end // the digit after the word does not start another one
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

// preReleaseWord returns the length of the pre-release word s starts with.
func preReleaseWord(s string) int {
	for _, w := range []string{"a", "b", "rc", "dev"} {
		if strings.HasPrefix(s, w) {
			return len(w)
		}
	}
	return 0
}

// SplitEpoch splits "2:1.0" into "2" and "1.0". The epoch is "" if v has none.
func SplitEpoch(v string) (epoch, rest string) {
	if n := digits(v); n > 0 && n < len(v) && v[n] == ':' {
		return v[:n], v[n+1:]
	}
	return "", v
}

// digits returns the length of the run of digits s starts with.
func digits(s string) int {
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	return n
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
	if a == b {
		return 0
	}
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

// semver is a semantic version; ok is false if the text is not one.
type semver struct {
	num [3]int
	pre string
	ok  bool
}

func parseSemver(v string) semver {
	var sv semver
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	for i := range sv.num {
		if i > 0 {
			var dot bool
			if s, dot = strings.CutPrefix(s, "."); !dot {
				return semver{}
			}
		}
		n := digits(s)
		if n == 0 {
			return semver{}
		}
		sv.num[i], _ = strconv.Atoi(s[:n]) // too large a number becomes the largest int
		s = s[n:]
	}
	if rest, ok := strings.CutPrefix(s, "-"); ok {
		n := 0
		for n < len(rest) && (isDigit(rest[n]) || isAlpha(rest[n]) || rest[n] == '.' || rest[n] == '-') {
			n++
		}
		if n == 0 {
			return semver{}
		}
		sv.pre, s = rest[:n], rest[n:]
	}
	sv.ok = s == "" || s[0] == '+' && !strings.Contains(s, "\n")
	return sv
}

func compareSemver(a, b semver) int {
	for i := range a.num {
		if a.num[i] != b.num[i] {
			return a.num[i] - b.num[i]
		}
	}
	pa, pb := a.pre, b.pre
	if pa == "" && pb == "" {
		return 0
	}
	if pa == "" {
		return 1
	}
	if pb == "" {
		return -1
	}
	ia := strings.Split(pa, ".")
	ib := strings.Split(pb, ".")
	for i := range max(len(ia), len(ib)) {
		if i >= len(ia) {
			return -1
		}
		if i >= len(ib) {
			return 1
		}
		xa, xb := ia[i], ib[i]
		if xa == xb {
			continue
		}
		na := xa != "" && digits(xa) == len(xa)
		nb := xb != "" && digits(xb) == len(xb)
		if na && nb {
			va, _ := strconv.Atoi(xa)
			vb, _ := strconv.Atoi(xb)
			return va - vb
		}
		if na != nb {
			if na {
				return -1
			}
			return 1
		}
		if xa < xb {
			return -1
		}
		return 1
	}
	return 0
}

// parsed is a version read once, so that comparing it many times is cheap.
type parsed struct {
	raw      string
	body     string // normalised, without the epoch
	epoch    string
	upstream string
	rev      string // OS packages only
	branch   string // the first two parts, see series
	semver   semver // npm only
}

func parse(v, pkgType string) *parsed {
	osPkg := IsOSPackage(pkgType)
	p := &parsed{raw: v}
	p.epoch, p.body = SplitEpoch(normal(v, osPkg))
	if p.epoch == "" {
		p.epoch = "0"
	}
	p.upstream = p.body
	if osPkg {
		if cut := strings.LastIndexByte(p.body, '-'); cut >= 0 {
			p.upstream, p.rev = p.body[:cut], p.body[cut+1:]
		}
	}
	p.branch = p.series(2)
	if pkgType == "npm" {
		p.semver = parseSemver(v)
	}
	return p
}

// compare orders two versions parsed for the same package type.
func (p *parsed) compare(q *parsed) int {
	if p.semver.ok && q.semver.ok {
		return compareSemver(p.semver, q.semver)
	}
	if d := part(p.epoch, q.epoch); d != 0 {
		return d
	}
	if d := part(p.upstream, q.upstream); d != 0 {
		return d
	}
	return part(p.rev, q.rev)
}

// series returns the first depth parts of the version, joined with dots.
func (p *parsed) series(depth int) string {
	var out strings.Builder
	rest := p.body
	for i := range depth {
		n := strings.IndexAny(rest, ".~+-")
		if n < 0 {
			if i == 0 {
				return rest
			}
			out.WriteString(rest)
			break
		}
		if i == depth-1 {
			out.WriteString(rest[:n])
			break
		}
		out.WriteString(rest[:n])
		out.WriteByte('.')
		rest = rest[n+1:]
	}
	return out.String()
}

func (p *parsed) major() string { return p.series(1) }

// Compare orders two versions for pkgType (<0 if a<b, 0 if equal, >0 if a>b).
func Compare(a, b, pkgType string) int {
	return parse(a, pkgType).compare(parse(b, pkgType))
}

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
	v := parse(ver, pkgType)
	sameBranch, newerThanAll := false, true
	for _, alt := range alts {
		a := parse(alt, pkgType)
		reached := v.compare(a) >= 0
		if a.branch == v.branch {
			if reached {
				return true
			}
			sameBranch = true
		}
		newerThanAll = newerThanAll && reached
	}
	return !sameBranch && newerThanAll
}

// Inexact reports whether installed is a moving reference that may already
// include one of the fix versions. A workflow pins an action as "v4", which
// stands for the newest 4.x, so nobody can tell from it whether 4.1.3 is in use.
func Inexact(installed, fixVersions, pkgType string) bool {
	if pkgType != "github-action" && pkgType != "github-action-workflow" {
		return false
	}
	ref := strings.TrimPrefix(installed, "v")
	if ref == "" || !isDigit(ref[0]) || strings.Count(ref, ".") > 1 {
		return false
	}
	return slices.ContainsFunc(Alternatives(fixVersions), func(alt string) bool {
		return strings.HasPrefix(strings.TrimPrefix(alt, "v"), ref+".")
	})
}

// Upgrade describes the recommended full upgrade and optional same-major stay.
type Upgrade struct {
	Full string
	Stay string
}

// fixList is a distinct list of fix versions and how many findings carry it.
type fixList struct {
	alts     []*parsed
	findings int
}

// clearCounts returns, for each of the ascending candidates, how many findings
// it clears as Clears defines it.
//
// Testing every candidate against every finding takes minutes for a kernel.
// Instead, note that a finding is cleared by a candidate from the lowest fix on
// the candidate's own series onwards, or, if it has no fix there, from its
// highest fix onwards. Binary searching for those two starting points and
// summing along the candidates gives every count at once.
func clearCounts(candidates []*parsed, lists []*fixList) []int {
	all := make([]int, len(candidates))
	bySeries := make(map[string][]int)
	for i, c := range candidates {
		all[i] = i
		bySeries[c.branch] = append(bySeries[c.branch], i)
	}

	// add changes delta by n at the first of the candidates at idx (ascending)
	// that is not older than from.
	add := func(delta, idx []int, from *parsed, n int) {
		at := sort.Search(len(idx), func(i int) bool { return candidates[idx[i]].compare(from) >= 0 })
		if at < len(idx) {
			delta[idx[at]] += n
		}
	}

	byHighest := make([]int, len(candidates))    // counted along all candidates
	bySameSeries := make([]int, len(candidates)) // correction, counted along one series
	lowest := make(map[string]*parsed)
	for _, list := range lists {
		var highest *parsed
		clear(lowest)
		for _, a := range list.alts {
			if highest == nil || a.compare(highest) > 0 {
				highest = a
			}
			if l, ok := lowest[a.branch]; !ok || a.compare(l) < 0 {
				lowest[a.branch] = a
			}
		}
		if highest == nil {
			continue
		}
		add(byHighest, all, highest, list.findings)
		for branch, l := range lowest {
			if l == highest {
				continue // nothing to correct
			}
			add(bySameSeries, bySeries[branch], l, list.findings)
			add(bySameSeries, bySeries[branch], highest, -list.findings)
		}
	}

	counts := make([]int, len(candidates))
	sum := 0
	for i := range counts {
		sum += byHighest[i]
		counts[i] = sum
	}
	for _, idx := range bySeries {
		sum = 0
		for _, i := range idx {
			sum += bySameSeries[i]
			counts[i] += sum
		}
	}
	return counts
}

// ResolveUpgrade picks the smallest candidate version that clears the most
// findings, and offers a same-major Stay option for non-OS packages when Full
// crosses a major boundary.
func ResolveUpgrade(installed string, fixes []string, pkgType string) *Upgrade {
	inst := parse(installed, pkgType)
	// Many findings share one fix list (a kernel has thousands), so each distinct
	// list, and each distinct version in them, is read once.
	byText := make(map[string]*fixList)
	versions := make(map[string]*parsed)
	var lists []*fixList
	var candidates []*parsed
	for _, f := range fixes {
		if list, ok := byText[f]; ok {
			list.findings++
			continue
		}
		list := &fixList{findings: 1}
		byText[f] = list
		lists = append(lists, list)
		for _, alt := range Alternatives(f) {
			v, ok := versions[alt]
			if !ok {
				v = parse(alt, pkgType)
				versions[alt] = v
				if installed == "" || v.compare(inst) > 0 {
					candidates = append(candidates, v)
				}
			}
			list.alts = append(list.alts, v)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].compare(candidates[j]) < 0 })

	counts := clearCounts(candidates, lists)

	// best returns the first of the candidates accepted by keep that clears the
	// most findings, or nil.
	best := func(keep func(*parsed) bool) *parsed {
		var top *parsed
		topN := 0
		for i, v := range candidates {
			if counts[i] > topN && keep(v) {
				top, topN = v, counts[i]
			}
		}
		return top
	}

	full := best(func(*parsed) bool { return true })
	if full == nil {
		return nil
	}
	up := &Upgrade{Full: full.raw}
	if IsOSPackage(pkgType) || full.major() == inst.major() {
		return up
	}
	if stay := best(func(v *parsed) bool {
		return v.major() == inst.major() && !Inexact(installed, v.raw, pkgType)
	}); stay != nil {
		up.Stay = stay.raw
	}
	return up
}
