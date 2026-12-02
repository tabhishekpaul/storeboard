// Command storeboard runs the Storeboard server and admin CLI.
//
//	storeboard serve   [-config data/config.json]
//	storeboard migrate [-config data/config.json]
//	storeboard user create -email a@b.c -name "A B" [-role admin] [-role viewer]  (password on stdin)
//	storeboard sync    [-config data/config.json]   (sync apps and listings from connected stores now)
//	storeboard version
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/config"
	"github.com/tabhishekpaul/storeboard/internal/jobs"
	"github.com/tabhishekpaul/storeboard/internal/secrets"
	"github.com/tabhishekpaul/storeboard/internal/server"
	"github.com/tabhishekpaul/storeboard/internal/service"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "storeboard:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New(`usage:
  storeboard serve   [-config path]
  storeboard migrate [-config path]
  storeboard user create -email EMAIL -name NAME [-role ROLE]...   (password read from stdin)
  storeboard sync    [-config path]   (sync apps from connected stores now)
  storeboard version`)
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "serve":
		return cmdServe(args[1:])
	case "migrate":
		return cmdMigrate(args[1:])
	case "sync":
		return cmdSync(args[1:])
	case "user":
		if len(args) < 2 || args[1] != "create" {
			return usage()
		}
		return cmdUserCreate(args[2:])
	case "version", "-v", "--version":
		fmt.Println("storeboard", version)
		return nil
	}
	return usage()
}

type env struct {
	cfg config.Config
	log *slog.Logger
	db  *store.DB
	svc *service.Service
}

func open(ctx context.Context, fs *flag.FlagSet, args []string) (*env, error) {
	cfgPath := fs.String("config", "data/config.json", "path to config.json (optional)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, err
	}
	log := newLogger(cfg.Log)
	db, err := store.Open(cfg.Database.Path)
	if err != nil {
		return nil, err
	}
	res, err := db.Migrate(ctx)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	for _, r := range res {
		log.Info("applied migration", "version", r.Source.Version, "file", r.Source.Path)
	}
	svc, err := service.New(ctx, db, log, cfg.Auth.SessionTTL.Std())
	if err != nil {
		db.Close()
		return nil, err
	}
	if svc.Secrets, err = secrets.Load(os.Getenv("STOREBOARD_SECRET_KEY"), cfg.SecretKeyFile()); err != nil {
		db.Close()
		return nil, err
	}
	return &env{cfg: cfg, log: log, db: db, svc: svc}, nil
}

func newLogger(c config.Log) *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(c.Level))
	opts := &slog.HandlerOptions{Level: lvl}
	if c.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func cmdServe(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	e, err := open(ctx, flag.NewFlagSet("serve", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	defer e.db.Close()

	sched, err := jobs.Start(ctx, e.svc, e.log, e.cfg.Sync.Interval.Std())
	if err != nil {
		return err
	}
	defer sched.Shutdown() //nolint:errcheck

	app := server.New(e.cfg, e.svc, e.log)
	errc := make(chan error, 1)
	go func() {
		e.log.Info("listening", "addr", e.cfg.Server.Addr, "version", version)
		errc <- app.Listen(e.cfg.Server.Addr)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	e.log.Info("shutting down")
	return app.ShutdownWithTimeout(10 * time.Second)
}

func cmdMigrate(args []string) error {
	e, err := open(context.Background(), flag.NewFlagSet("migrate", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	defer e.db.Close()
	e.log.Info("database is up to date", "path", e.cfg.Database.Path)
	return nil
}

func cmdSync(args []string) error {
	ctx := context.Background()
	e, err := open(ctx, flag.NewFlagSet("sync", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	defer e.db.Close()
	results, err := e.svc.SyncAll(ctx, service.Actor{Email: "cli", System: true})
	for _, r := range results {
		fmt.Println(r.Summary())
	}
	if len(results) == 0 && err == nil {
		fmt.Println("No stores are connected. Connect them in Admin → Integrations.")
		return nil
	}
	n, lerr := e.svc.SyncAllListings(ctx, service.Actor{Email: "cli", System: true})
	fmt.Printf("Listings checked: %d\n", n)
	return errors.Join(err, lerr)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdUserCreate(args []string) error {
	fs := flag.NewFlagSet("user create", flag.ExitOnError)
	email := fs.String("email", "", "email address")
	name := fs.String("name", "", "display name")
	var roles multiFlag
	fs.Var(&roles, "role", "role name (repeatable, default viewer)")
	ctx := context.Background()
	e, err := open(ctx, fs, args)
	if err != nil {
		return err
	}
	defer e.db.Close()
	if len(roles) == 0 {
		roles = multiFlag{"viewer"}
	}
	fmt.Fprint(os.Stderr, "Password (min 12 chars), then Enter: ")
	pw, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	in := service.UserInput{Email: *email, Name: *name, Password: strings.TrimRight(pw, "\r\n"), Roles: roles}
	u, err := e.svc.CreateUser(ctx, service.Actor{Email: "cli", System: true}, in)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\ncreated user %d <%s> with roles %s\n", u.ID, u.Email, roles.String())
	return nil
}
