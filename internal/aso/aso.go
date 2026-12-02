// Package aso checks the quality of an app's own store listing metadata.
//
// It is pure: no I/O, no store calls. Input is the listing as it is live in
// the store; output is a 0–100 score per locale plus findings that explain
// what to change. Rules encode the stores' documented limits and policies
// and widely used ASO practice for the fields each store indexes:
//
//   - App Store indexes the app name, subtitle and keyword field. The
//     description is not used for search ranking, so it is judged on
//     conversion only.
//   - Google Play indexes the title, short description and full description.
package aso

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Platform values.
const (
	IOS     = "ios"
	Android = "android"
)

// Field names, used in findings and the UI.
const (
	FieldTitle       = "title"
	FieldSubtitle    = "subtitle" // iOS subtitle / Play short description
	FieldKeywords    = "keywords" // iOS only
	FieldPromo       = "promo"    // iOS promotional text
	FieldDescription = "description"
	FieldWhatsNew    = "whats_new"
	FieldLocales     = "locales"
)

// Listing is one locale of an app's store listing.
type Listing struct {
	Platform    string
	Locale      string
	Title       string
	Subtitle    string
	Description string
	Keywords    string
	PromoText   string
	WhatsNew    string
}

// Severity of a finding.
type Severity int

const (
	Tip Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Error:
		return "error"
	case Warning:
		return "warning"
	}
	return "tip"
}

// penalty is the score deduction per severity.
func (s Severity) penalty() int {
	switch s {
	case Error:
		return 25
	case Warning:
		return 10
	}
	return 3
}

// Finding is one actionable observation.
type Finding struct {
	Rule     string
	Field    string
	Severity Severity
	Message  string
}

// FieldSpec describes a metadata field's label and character limit.
type FieldSpec struct {
	Field string
	Label string
	Limit int
}

// Fields returns the fields a platform's listing has, in display order.
func Fields(platform string) []FieldSpec {
	if platform == Android {
		return []FieldSpec{
			{FieldTitle, "Title", 30},
			{FieldSubtitle, "Short description", 80},
			{FieldDescription, "Full description", 4000},
		}
	}
	return []FieldSpec{
		{FieldTitle, "App name", 30},
		{FieldSubtitle, "Subtitle", 30},
		{FieldKeywords, "Keywords", 100},
		{FieldPromo, "Promotional text", 170},
		{FieldDescription, "Description", 4000},
		{FieldWhatsNew, "What's new", 4000},
	}
}

// Value returns a field's text.
func (l Listing) Value(field string) string {
	switch field {
	case FieldTitle:
		return l.Title
	case FieldSubtitle:
		return l.Subtitle
	case FieldKeywords:
		return l.Keywords
	case FieldPromo:
		return l.PromoText
	case FieldDescription:
		return l.Description
	case FieldWhatsNew:
		return l.WhatsNew
	}
	return ""
}

// Len counts characters the way the stores do (Unicode code points).
func Len(s string) int { return utf8.RuneCountInString(s) }

// Report is the result of checking one locale.
type Report struct {
	Locale   string
	Score    int
	Findings []Finding
	Keywords []KeywordInfo // iOS keyword field analysis, in field order
}

// Counts returns the number of findings per severity.
func (r Report) Counts() (errors, warnings, tips int) {
	for _, f := range r.Findings {
		switch f.Severity {
		case Error:
			errors++
		case Warning:
			warnings++
		default:
			tips++
		}
	}
	return
}

// KeywordInfo explains one entry of the iOS keyword field.
type KeywordInfo struct {
	Term   string
	Issue  string // "", "duplicate", "in_name" (already indexed from name/subtitle), "generic"
	Detail string
}

// Check evaluates one locale of a listing.
func Check(l Listing) Report {
	r := Report{Locale: l.Locale}
	add := func(rule, field string, sev Severity, format string, a ...any) {
		r.Findings = append(r.Findings, Finding{Rule: rule, Field: field, Severity: sev, Message: fmt.Sprintf(format, a...)})
	}
	english := strings.HasPrefix(strings.ToLower(l.Locale), "en")

	// Hard limits: the store would reject these.
	for _, f := range Fields(l.Platform) {
		if n := Len(l.Value(f.Field)); n > f.Limit {
			add("over_limit", f.Field, Error, "%s is %d characters; the limit is %d.", f.Label, n, f.Limit)
		}
	}

	checkTitle(l, add)
	if l.Platform == Android {
		checkPlay(l, english, add)
	} else {
		r.Keywords = checkIOS(l, english, add)
	}
	checkCommon(l, add)

	score := 100
	for _, f := range r.Findings {
		score -= f.Severity.penalty()
	}
	r.Score = max(score, 0)
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return r
}

type addFunc func(rule, field string, sev Severity, format string, a ...any)

// usage flags a searchable field that leaves characters unused.
func usage(add addFunc, field, label string, n, limit int) {
	switch {
	case n == 0:
		add("empty", field, Warning, "%s is empty. It's indexed for search, so you're leaving %d characters of keywords unused.", label, limit)
	case n*10 < limit*6:
		add("underused", field, Warning, "%s uses %d of %d characters. Add relevant keywords to the remaining %d.", label, n, limit, limit-n)
	case n*100 < limit*85:
		add("underused", field, Tip, "%s uses %d of %d characters. There's room for another keyword.", label, n, limit)
	}
}

var bannedTitleTerms = []string{"free", "best", "#1", "no.1", "top", "new", "sale", "discount", "download now", "update"}

func checkTitle(l Listing, add addFunc) {
	t := strings.TrimSpace(l.Title)
	if t == "" {
		add("missing_title", FieldTitle, Error, "The title is empty.")
		return
	}
	usage(add, FieldTitle, Fields(l.Platform)[0].Label, Len(t), 30)

	lower := " " + strings.ToLower(t) + " "
	for _, term := range bannedTitleTerms {
		if strings.Contains(lower, " "+term+" ") {
			add("promo_term_in_title", FieldTitle, Warning,
				"The title contains %q. Both stores reject or demote titles with promotional or ranking claims.", term)
			break
		}
	}
	if hasEmoji(t) {
		add("emoji_in_title", FieldTitle, Warning, "The title contains emoji or symbols. Google Play forbids them in titles and Apple discourages them.")
	}
	if shouting(t) {
		add("all_caps_title", FieldTitle, Warning, "The title is mostly capital letters. Stores treat ALL CAPS as a policy violation unless it's your brand name.")
	}
}

func checkIOS(l Listing, english bool, add addFunc) []KeywordInfo {
	usage(add, FieldSubtitle, "Subtitle", Len(strings.TrimSpace(l.Subtitle)), 30)

	nameWords := wordSet(l.Title + " " + l.Subtitle)
	if l.Subtitle != "" {
		titleWords, subWords := wordSet(l.Title), words(l.Subtitle)
		var dup []string
		for _, w := range subWords {
			if titleWords[w] && !slices.Contains(dup, w) && !stopword(w, english) {
				dup = append(dup, w)
			}
		}
		if len(dup) > 0 {
			add("subtitle_repeats_name", FieldSubtitle, Tip,
				"The subtitle repeats %s from the app name. Words count once, so use different keywords.", quoteList(dup))
		}
	}

	kw := l.Keywords
	if strings.TrimSpace(kw) == "" {
		add("keywords_empty", FieldKeywords, Error, "The keyword field is empty. It's one of only three fields the App Store searches.")
		return nil
	}
	n := Len(kw)
	switch {
	case n < 80:
		add("keywords_underused", FieldKeywords, Warning, "The keyword field uses %d of 100 characters. Fill it: every character is search reach.", n)
	case n < 95:
		add("keywords_underused", FieldKeywords, Tip, "The keyword field uses %d of 100 characters.", n)
	}
	if spaces := strings.Count(kw, ", ") + strings.Count(kw, " ,"); spaces > 0 {
		add("keyword_spaces", FieldKeywords, Warning,
			"%d %s spent on spaces around commas. Separate keywords with commas only.", spaces, plural(spaces, "character is", "characters are"))
	}

	var infos []KeywordInfo
	seen := map[string]bool{}
	var dups, inName, generic []string
	for raw := range strings.SplitSeq(kw, ",") {
		term := strings.ToLower(strings.TrimSpace(raw))
		if term == "" {
			continue
		}
		info := KeywordInfo{Term: term}
		switch {
		case seen[term]:
			info.Issue, info.Detail = "duplicate", "listed more than once"
			dups = append(dups, term)
		case allIn(words(term), nameWords):
			info.Issue, info.Detail = "in_name", "already indexed from the app name or subtitle"
			inName = append(inName, term)
		case english && genericKeyword[term]:
			info.Issue, info.Detail = "generic", "the store matches this already"
			generic = append(generic, term)
		}
		seen[term] = true
		infos = append(infos, info)
	}
	if len(dups) > 0 {
		add("keyword_duplicates", FieldKeywords, Warning, "Duplicate keywords: %s. Each word only needs to appear once.", quoteList(dups))
	}
	if len(inName) > 0 {
		add("keyword_in_name", FieldKeywords, Warning,
			"%s %s already in the app name or subtitle, which Apple indexes too. Use that space for new terms.",
			quoteList(inName), isAre(len(inName)))
	}
	if len(generic) > 0 {
		add("keyword_generic", FieldKeywords, Tip,
			"%s %s generic. Apple already matches words like \"app\" and category names, so these waste characters.",
			quoteList(generic), isAre(len(generic)))
	}
	if strings.TrimSpace(l.PromoText) == "" {
		add("promo_empty", FieldPromo, Tip, "Promotional text is empty. It sits above the description and can be changed at any time without app review.")
	}
	if d := Len(strings.TrimSpace(l.Description)); d > 0 && d < 500 {
		add("description_short", FieldDescription, Tip,
			"The description is %d characters. It doesn't affect App Store search, but a fuller one helps visitors decide to install.", d)
	} else if d == 0 {
		add("description_empty", FieldDescription, Error, "The description is empty.")
	}
	return infos
}

func checkPlay(l Listing, english bool, add addFunc) {
	usage(add, FieldSubtitle, "Short description", Len(strings.TrimSpace(l.Subtitle)), 80)

	desc := strings.TrimSpace(l.Description)
	d := Len(desc)
	switch {
	case d == 0:
		add("description_empty", FieldDescription, Error, "The full description is empty. Google Play searches it.")
		return
	case d < 1000:
		add("description_short", FieldDescription, Warning,
			"The full description is %d characters. Google Play indexes it, so a longer description with your main keywords helps search.", d)
	case d < 2500:
		add("description_short", FieldDescription, Tip, "The full description uses %d of 4,000 characters.", d)
	}

	// Main keywords from the title should appear in the descriptions.
	body := wordSet(l.Subtitle + " " + desc)
	var missing []string
	for _, w := range words(l.Title) {
		if len([]rune(w)) > 2 && !stopword(w, english) && !body[w] && !slices.Contains(missing, w) {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		add("title_terms_missing", FieldDescription, Tip,
			"%s from the title %s not appear in the descriptions. Repeating your main keywords there helps Play relevance.",
			quoteList(missing), doesDo(len(missing)))
	}

	// Keyword stuffing: Play's metadata policy penalizes repetition.
	all := words(desc)
	if len(all) >= 100 {
		counts := map[string]int{}
		for _, w := range all {
			if len([]rune(w)) > 2 && !stopword(w, english) {
				counts[w]++
			}
		}
		var stuffed []string
		for w, c := range counts {
			if c*100 > len(all)*3 && c >= 8 {
				stuffed = append(stuffed, fmt.Sprintf("%s (%d×)", w, c))
			}
		}
		slices.Sort(stuffed)
		if len(stuffed) > 0 {
			add("keyword_stuffing", FieldDescription, Warning,
				"Possible keyword stuffing: %s. Google Play's policy penalizes excessive repetition; aim for natural use.", strings.Join(stuffed, ", "))
		}
	}
}

var genericWhatsNew = []string{"bug fixes", "performance improvements", "minor improvements", "stability improvements"}

func checkCommon(l Listing, add addFunc) {
	if l.Platform != IOS {
		return
	}
	wn := strings.ToLower(strings.TrimSpace(l.WhatsNew))
	if wn == "" {
		return
	}
	if Len(wn) < 80 {
		for _, g := range genericWhatsNew {
			if strings.Contains(wn, g) {
				add("whats_new_generic", FieldWhatsNew, Tip,
					"\"What's new\" is generic. Name a concrete improvement; returning users read it before updating.")
				return
			}
		}
	}
}

// CheckApp evaluates every locale plus app-level rules (locale coverage).
func CheckApp(listings []Listing, defaultLocale string) (reports []Report, appFindings []Finding) {
	for _, l := range listings {
		reports = append(reports, Check(l))
	}
	if len(listings) == 0 {
		return nil, []Finding{{Rule: "no_listing", Field: FieldLocales, Severity: Error, Message: "No store listing was found."}}
	}
	if defaultLocale != "" && !slices.ContainsFunc(listings, func(l Listing) bool { return strings.EqualFold(l.Locale, defaultLocale) }) {
		appFindings = append(appFindings, Finding{Rule: "default_locale_missing", Field: FieldLocales, Severity: Warning,
			Message: fmt.Sprintf("There's no listing for the default locale %s.", defaultLocale)})
	}
	if len(listings) == 1 {
		appFindings = append(appFindings, Finding{Rule: "single_locale", Field: FieldLocales, Severity: Tip,
			Message: "The listing has one locale. Localizing title, subtitle and keywords for your biggest markets adds search reach there."})
	}
	return reports, appFindings
}

// AppScore combines locale scores: the default locale counts double, and
// app-level findings are deducted once.
func AppScore(reports []Report, appFindings []Finding, defaultLocale string) int {
	if len(reports) == 0 {
		return 0
	}
	total, weight := 0, 0
	for _, r := range reports {
		w := 1
		if strings.EqualFold(r.Locale, defaultLocale) {
			w = 2
		}
		total += r.Score * w
		weight += w
	}
	score := total / weight
	for _, f := range appFindings {
		score -= f.Severity.penalty()
	}
	return max(score, 0)
}

// ---------------------------------------------------------------- text helpers

func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '#'
	})
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words(s) {
		m[w] = true
	}
	return m
}

func allIn(ws []string, set map[string]bool) bool {
	if len(ws) == 0 {
		return false
	}
	for _, w := range ws {
		if !set[w] {
			return false
		}
	}
	return true
}

func hasEmoji(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.So, r) || (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) {
			return true
		}
	}
	return false
}

func shouting(s string) bool {
	upper, letters := 0, 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			letters++
			if unicode.IsUpper(r) {
				upper++
			}
		}
	}
	return letters >= 8 && upper*10 >= letters*8
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = "\"" + x + "\""
	}
	return strings.Join(q, ", ")
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func doesDo(n int) string {
	if n == 1 {
		return "does"
	}
	return "do"
}

var englishStopwords = map[string]bool{}

func init() {
	for w := range strings.FieldsSeq(`a an and are as at be by for from has have in into is it its of on or
		that the this to was were will with you your our we us all any can more most so than then their them
		they not no yes do does just also get one`) {
		englishStopwords[w] = true
	}
}

func stopword(w string, english bool) bool { return english && englishStopwords[w] }

var genericKeyword = map[string]bool{
	"app": true, "apps": true, "free": true, "iphone": true, "ipad": true, "ios": true,
	"game": true, "games": true, "application": true, "best": true, "new": true,
}
