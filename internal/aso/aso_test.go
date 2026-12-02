package aso

import (
	"slices"
	"strings"
	"testing"
)

func rules(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Rule)
	}
	return out
}

func has(t *testing.T, r Report, rule string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule {
			return f
		}
	}
	t.Fatalf("expected rule %q, got %v", rule, rules(r))
	return Finding{}
}

func hasNot(t *testing.T, r Report, rule string) {
	t.Helper()
	if slices.Contains(rules(r), rule) {
		t.Fatalf("unexpected rule %q in %v", rule, rules(r))
	}
}

var longDesc = strings.Repeat("Plan meals, track groceries and cook with step-by-step recipes for every diet. ", 40)

func goodIOS() Listing {
	return Listing{
		Platform:    IOS,
		Locale:      "en-US",
		Title:       "Mealwise: Recipe Planner Pro", // 28
		Subtitle:    "Weekly menus & grocery lists", // 28
		Keywords:    "cooking,dinner,healthy,vegan,keto,shopping,food,diet,kitchen,lunch,breakfast,budget,family,easy",
		PromoText:   "New: smart pantry suggestions.",
		Description: longDesc,
		WhatsNew:    "Pantry sync now works offline and imports receipts in seconds.",
	}
}

func TestGoodIOSListingScoresHigh(t *testing.T) {
	l := goodIOS()
	r := Check(l)
	if r.Score < 90 {
		t.Fatalf("score %d, findings %v", r.Score, rules(r))
	}
}

func TestIOSKeywordField(t *testing.T) {
	l := goodIOS()
	l.Keywords = "recipe, planner,cooking,cooking,app,vegan"
	r := Check(l)
	has(t, r, "keywords_underused")
	if f := has(t, r, "keyword_spaces"); !strings.Contains(f.Message, "1 character is spent") {
		t.Errorf("spaces message: %s", f.Message)
	}
	if f := has(t, r, "keyword_in_name"); !strings.Contains(f.Message, `"recipe", "planner"`) {
		t.Errorf("in-name message: %s", f.Message)
	}
	has(t, r, "keyword_duplicates")
	has(t, r, "keyword_generic")

	issues := map[string]string{}
	for _, k := range r.Keywords {
		if k.Issue != "" {
			issues[k.Term] = k.Issue
		}
	}
	if issues["recipe"] != "in_name" || issues["cooking"] != "duplicate" || issues["app"] != "generic" || issues["vegan"] != "" {
		t.Fatalf("keyword issues = %v", issues)
	}
}

func TestIOSEmptyKeywordsIsError(t *testing.T) {
	l := goodIOS()
	l.Keywords = ""
	if f := has(t, Check(l), "keywords_empty"); f.Severity != Error {
		t.Fatal("empty keywords should be an error")
	}
}

func TestTitleRules(t *testing.T) {
	l := goodIOS()
	l.Title = "Best Recipes"
	r := Check(l)
	has(t, r, "promo_term_in_title")
	has(t, r, "underused")

	l.Title = "MEALWISE RECIPE PLANNER"
	has(t, Check(l), "all_caps_title")

	l.Title = "Mealwise 🍳 Recipes"
	has(t, Check(l), "emoji_in_title")

	l.Title = strings.Repeat("x", 31)
	if f := has(t, Check(l), "over_limit"); f.Severity != Error || f.Field != FieldTitle {
		t.Fatalf("over limit: %+v", f)
	}
	// "Topaz" contains "top" but is not the word "top".
	l.Title = "Topaz Photo Editor & Filters"
	hasNot(t, Check(l), "promo_term_in_title")
}

func TestLengthsCountCharactersNotBytes(t *testing.T) {
	l := goodIOS()
	l.Title = "レシピ・献立プランナー：毎日の料理を簡単に作れるアプリです"
	if Len(l.Title) != 29 {
		t.Fatalf("len = %d", Len(l.Title))
	}
	hasNot(t, Check(l), "over_limit")
}

func TestSubtitleRepeatsName(t *testing.T) {
	l := goodIOS()
	l.Subtitle = "Recipe planner for families"
	has(t, Check(l), "subtitle_repeats_name")
}

func TestPlayRules(t *testing.T) {
	l := Listing{
		Platform: Android, Locale: "en-US",
		Title:       "Mealwise: Recipe Planner",
		Subtitle:    "Plan meals",
		Description: "Plan your week.",
	}
	r := Check(l)
	has(t, r, "description_short")
	if f := has(t, r, "underused"); f.Field != FieldTitle && f.Field != FieldSubtitle {
		t.Fatalf("underused field %s", f.Field)
	}
	has(t, r, "title_terms_missing")
	hasNot(t, r, "keywords_empty") // no keyword field on Play

	stuffed := strings.Repeat("recipe recipes cooking recipe planner recipe ", 30) + longDesc
	l.Description = stuffed
	has(t, Check(l), "keyword_stuffing")
}

func TestGenericWhatsNew(t *testing.T) {
	l := goodIOS()
	l.WhatsNew = "Bug fixes and performance improvements."
	has(t, Check(l), "whats_new_generic")
}

func TestScoreAndOrdering(t *testing.T) {
	l := goodIOS()
	l.Keywords = ""
	l.Title = "Best"
	r := Check(l)
	if r.Findings[0].Severity != Error {
		t.Fatalf("findings not sorted by severity: %v", rules(r))
	}
	if r.Score >= 70 {
		t.Fatalf("score %d too high for a broken listing", r.Score)
	}
	e, w, tp := r.Counts()
	if e == 0 || w == 0 || e+w+tp != len(r.Findings) {
		t.Fatalf("counts %d %d %d", e, w, tp)
	}
}

func TestCheckAppAndScore(t *testing.T) {
	a, b := goodIOS(), goodIOS()
	b.Locale, b.Keywords = "de-DE", ""
	reports, appF := CheckApp([]Listing{a, b}, "en-US")
	if len(reports) != 2 || len(appF) != 0 {
		t.Fatalf("reports %d appFindings %v", len(reports), appF)
	}
	s := AppScore(reports, appF, "en-US")
	want := (reports[0].Score*2 + reports[1].Score) / 3
	if s != want {
		t.Fatalf("app score %d, want %d", s, want)
	}

	reports, appF = CheckApp([]Listing{b}, "en-US")
	if len(appF) != 2 {
		t.Fatalf("want default-missing + single-locale, got %v", appF)
	}
	if _, appF := CheckApp(nil, "en-US"); appF[0].Rule != "no_listing" {
		t.Fatal("missing no_listing")
	}
}
