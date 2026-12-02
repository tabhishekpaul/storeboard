package service

import (
	"context"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/store"
)

// HeatRows is the number of 3-hour buckets in the activity heatmap.
const HeatRows = 8

// Dashboard is the overview page's data. All times are UTC.
type Dashboard struct {
	AppsIOS, AppsAndroid int64
	Users                int64
	ActivePolicies       int64

	Events7d, EventsPrev7d int64

	// Daily event counts for the last DailyDays days, oldest first, zero-filled.
	Daily []DayCount

	// Heat[row][dow]: events in 3-hour bucket row (0 = 00:00–02:59) on
	// weekday dow (0 = Sunday), over the last 28 days.
	Heat    [HeatRows][7]int64
	HeatMax int64

	// Share of heatmap events by part of day, in whole percent.
	NightPct, DayPct, EveningPct int

	Recent []store.AuditLog
}

// DayCount is one point of the daily series.
type DayCount struct {
	Day time.Time
	N   int64
}

// DailyDays is the length of the daily activity series.
const DailyDays = 30

// TotalApps is iOS + Android.
func (d *Dashboard) TotalApps() int64 { return d.AppsIOS + d.AppsAndroid }

// EventsDeltaPct is the week-over-week change in percent and whether a
// comparison is meaningful (previous week non-zero).
func (d *Dashboard) EventsDeltaPct() (int, bool) {
	if d.EventsPrev7d == 0 {
		return 0, false
	}
	return int((float64(d.Events7d-d.EventsPrev7d) / float64(d.EventsPrev7d)) * 100), true
}

// HeatLevel maps a cell to 0 (none) … 3 (high) relative to the busiest cell.
func (d *Dashboard) HeatLevel(row, dow int) int {
	n := d.Heat[row][dow]
	switch {
	case n == 0 || d.HeatMax == 0:
		return 0
	case n*3 <= d.HeatMax:
		return 1
	case n*3 <= d.HeatMax*2:
		return 2
	}
	return 3
}

// LoadDashboard gathers the overview data.
func (s *Service) LoadDashboard(ctx context.Context) (*Dashboard, error) {
	d := &Dashboard{}
	now := s.Now().UTC()

	byPlatform, err := s.DB.CountAppsByPlatform(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range byPlatform {
		switch r.Platform {
		case "ios":
			d.AppsIOS = r.N
		case "android":
			d.AppsAndroid = r.N
		}
	}
	if d.Users, err = s.DB.CountUsers(ctx); err != nil {
		return nil, err
	}
	if d.ActivePolicies, err = s.DB.CountEnabledPolicies(ctx); err != nil {
		return nil, err
	}

	week := int64(7 * 24 * 3600)
	t := now.Unix()
	if d.Events7d, err = s.DB.CountAuditSince(ctx, store.CountAuditSinceParams{Since: t - week, Until: t + 1}); err != nil {
		return nil, err
	}
	if d.EventsPrev7d, err = s.DB.CountAuditSince(ctx, store.CountAuditSinceParams{Since: t - 2*week, Until: t - week}); err != nil {
		return nil, err
	}

	today := now.Truncate(24 * time.Hour)
	start := today.AddDate(0, 0, -(DailyDays - 1))
	daily, err := s.DB.AuditDaily(ctx, start.Unix())
	if err != nil {
		return nil, err
	}
	counts := make(map[int64]int64, len(daily))
	for _, r := range daily {
		counts[r.Day] = r.N
	}
	d.Daily = make([]DayCount, DailyDays)
	for i := range DailyDays {
		day := start.AddDate(0, 0, i)
		d.Daily[i] = DayCount{Day: day, N: counts[day.Unix()/86400]}
	}

	heat, err := s.DB.AuditHeatmap(ctx, today.AddDate(0, 0, -27).Unix())
	if err != nil {
		return nil, err
	}
	var night, daytime, evening, total int64
	for _, r := range heat {
		if r.Dow < 0 || r.Dow > 6 || r.Hour < 0 || r.Hour > 23 {
			continue
		}
		row := r.Hour / 3
		d.Heat[row][r.Dow] += r.N
		total += r.N
		switch {
		case r.Hour < 8:
			night += r.N
		case r.Hour < 16:
			daytime += r.N
		default:
			evening += r.N
		}
	}
	for _, row := range d.Heat {
		for _, n := range row {
			d.HeatMax = max(d.HeatMax, n)
		}
	}
	if total > 0 {
		d.NightPct = int(night * 100 / total)
		d.DayPct = int(daytime * 100 / total)
		d.EveningPct = 100 - d.NightPct - d.DayPct
	}

	if d.Recent, err = s.ListAudit(ctx, 5, 0); err != nil {
		return nil, err
	}
	return d, nil
}
