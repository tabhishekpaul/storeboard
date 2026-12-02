// Package jobs schedules background work with gocron. Store sync jobs
// discover apps from connected store accounts; listing, funnel-metric and
// review pulls for those apps will be registered here too.
package jobs

import (
	"context"
	"log/slog"
	"time"

	"github.com/go-co-op/gocron/v2"

	"github.com/tabhishekpaul/storeboard/internal/service"
)

// Start registers jobs and starts the scheduler. Call Shutdown on exit.
func Start(ctx context.Context, svc *service.Service, log *slog.Logger, syncEvery time.Duration) (gocron.Scheduler, error) {
	s, err := gocron.NewScheduler(gocron.WithLocation(time.UTC))
	if err != nil {
		return nil, err
	}
	_, err = s.NewJob(
		gocron.DurationJob(15*time.Minute),
		gocron.NewTask(func() {
			n, err := svc.PurgeExpiredSessions(ctx)
			if err != nil {
				log.Error("purge sessions", "err", err)
				return
			}
			if n > 0 {
				log.Info("purged expired sessions", "count", n)
			}
		}),
		gocron.WithName("purge-sessions"),
		gocron.WithSingletonMode(gocron.LimitModeReschedule),
		gocron.WithStartAt(gocron.WithStartImmediately()),
	)
	if err != nil {
		return nil, err
	}
	_, err = s.NewJob(
		gocron.DurationJob(syncEvery),
		gocron.NewTask(func() {
			results, err := svc.SyncAll(ctx, service.Actor{Email: "scheduler", System: true})
			for _, r := range results {
				log.Info("store sync", "provider", r.Provider, "seen", r.Seen, "added", r.Added, "removed", r.Removed)
			}
			if err != nil {
				log.Warn("store sync", "err", err)
			}
			n, err := svc.SyncAllListings(ctx, service.Actor{Email: "scheduler", System: true})
			if err != nil {
				log.Warn("listing sync", "synced", n, "err", err)
			} else if n > 0 {
				log.Info("listing sync", "synced", n)
			}
		}),
		gocron.WithName("sync-apps-and-listings"),
		gocron.WithSingletonMode(gocron.LimitModeReschedule),
		gocron.WithStartAt(gocron.WithStartImmediately()),
	)
	if err != nil {
		return nil, err
	}
	s.Start()
	return s, nil
}
