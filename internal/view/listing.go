package view

import (
	"fmt"
	"math"
	"strings"

	"github.com/tabhishekpaul/storeboard/internal/aso"
	"github.com/tabhishekpaul/storeboard/internal/service"
)

// ListingPageData is the per-app listing page model.
type ListingPageData struct {
	service.ListingView
	Selected int  // index into Listings/Reports
	CanSync  bool // apps:update on this app
}

// Current returns the selected locale's listing and report.
func (d ListingPageData) Current() (aso.Listing, aso.Report) {
	if d.Selected < 0 || d.Selected >= len(d.Listings) {
		return aso.Listing{}, aso.Report{}
	}
	return d.Listings[d.Selected], d.Reports[d.Selected]
}

// GaugeBar is one segment of the semicircular score gauge.
type GaugeBar struct {
	Transform string
	On        bool
}

const gaugeBars = 16

// Gauge lays out the score gauge's segments from left (0) to right (100).
func Gauge(score int) []GaugeBar {
	bars := make([]GaugeBar, gaugeBars)
	on := int(math.Round(float64(score) / 100 * gaugeBars))
	for i := range bars {
		angle := -90 + float64(i)*180/float64(gaugeBars-1)
		bars[i] = GaugeBar{Transform: fmt.Sprintf("translate(130 136) rotate(%.2f)", angle), On: i < on}
	}
	return bars
}

// ScoreClass buckets a score for colouring.
func ScoreClass(score int) string {
	switch {
	case score >= 80:
		return "good"
	case score >= 60:
		return "ok"
	}
	return "bad"
}

// ScoreWord describes a score.
func ScoreWord(score int) string {
	switch {
	case score >= 90:
		return "Excellent"
	case score >= 80:
		return "Good"
	case score >= 60:
		return "Needs work"
	}
	return "Poor"
}

// FieldUse is a field's length against its limit.
type FieldUse struct {
	aso.FieldSpec
	Value string
	Len   int
	Pct   int
}

// Over reports whether the field exceeds its limit.
func (f FieldUse) Over() bool { return f.Len > f.Limit }

// FieldUses returns every field of the listing with its usage.
func FieldUses(l aso.Listing) []FieldUse {
	var out []FieldUse
	for _, spec := range aso.Fields(l.Platform) {
		v := l.Value(spec.Field)
		n := aso.Len(v)
		out = append(out, FieldUse{FieldSpec: spec, Value: v, Len: n, Pct: min(100, n*100/spec.Limit)})
	}
	return out
}

func fieldLabel(platform, field string) string {
	for _, f := range aso.Fields(platform) {
		if f.Field == field {
			return f.Label
		}
	}
	if field == aso.FieldLocales {
		return "Locales"
	}
	return field
}

func keywordClass(k aso.KeywordInfo) string {
	if k.Issue == "" {
		return "chip mono"
	}
	return "chip mono kw-" + k.Issue
}

func localeTabClass(active bool) string {
	if active {
		return "subtab active"
	}
	return "subtab"
}

func pctString(n int) string { return fmt.Sprint(n) }

func longText(s string) bool { return aso.Len(s) > 320 || strings.Count(s, "\n") > 5 }

func severityClass(s aso.Severity) string { return "sev " + s.String() }
