// Package jobs schedules background work with gocron. Store sync jobs
// (rank, review and report pulls) will be registered here.
package jobs

import (
	"context"
	"log/slog"
	"time"

	"github.com/go-co-op/gocron/v2"

	"github.com/tabhishekpaul/storeboard/internal/service"
)

// Start registers jobs and starts the scheduler. Call Shutdown on exit.
func Start(ctx context.Context, svc *service.Service, log *slog.Logger) (gocron.Scheduler, error) {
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
	s.Start()
	return s, nil
}
