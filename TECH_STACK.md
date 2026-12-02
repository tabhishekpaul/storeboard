# Storeboard: Tech Stack

Storeboard is a self-hosted, open-source dashboard for mobile app analytics and App Store Optimization (ASO). It is inspired by [AppRankly](https://github.com/zmsp/AppRankly) but written from scratch in Go, and it ships as one static binary.

**Scope: your own apps only.** Storeboard shows how *your* store listings perform: impressions, page views, conversion, search terms, installs, ratings, reviews and metadata quality. It does **not** track chart ranks, keyword rankings against other apps, or competitors.

AppRankly runs Node/Express on the backend and a React/Vite/Tailwind SPA on the frontend. Storeboard replaces both with **Go + Fiber + server-rendered HTML + htmx + Alpine.js**. There is no Node toolchain, no SPA, and no CGO.

> Status: scaffold built (auth, multi-admin RBAC + ABAC, apps, dashboard). Versions checked on 2026-12-02. License: **AGPL-3.0**.

---

## 1. Guiding principles

1. **Pure Go, single binary.** `CGO_ENABLED=0 go build` produces the whole app, with templates, migrations, CSS, and JS embedded through `go:embed`.
2. **The server renders HTML.** htmx swaps HTML fragments. Alpine.js handles only small client-side state such as dropdowns, tabs, and modals. JSON is used for the public API and for talking to external services, not for driving the UI.
3. **Few, small dependencies.** Prefer the standard library. Each third-party module has to earn its place, and the frontend has no npm and no bundler.
4. **`encoding/json/v2` everywhere.** No `encoding/json` (v1), no `goccy/go-json`, no `sonic`.
5. **Self-host friendly.** It runs on SQLite, needs zero external services, and works offline apart from the store APIs. Its runtime config is a single JSON file plus env vars.

---

## 2. Stack at a glance

| Layer | Choice | Version | Why |
|---|---|---|---|
| Language | Go | **1.27** | `encoding/json/v2` is GA (no `GOEXPERIMENT`), `testing/synctest`, `log/slog`, `os.Root` |
| HTTP framework | [Fiber](https://github.com/gofiber/fiber) | **v3.7.x** (`github.com/gofiber/fiber/v3`) | Fast, Express-like routing, and built-in middleware for sessions, CSRF, limiter, static, compress, and helmet |
| JSON | `encoding/json/v2` + `encoding/json/jsontext` | stdlib | Correct-by-default semantics, `omitzero`, `format:` tags, streaming tokens, and it is fast |
| Templates | [templ](https://github.com/a-h/templ) | v0.3.x | Type-safe components compiled to Go, which suits htmx fragment rendering |
| Interactivity | [htmx](https://htmx.org) | **2.0.x** | Partial page updates, polling, SSE, and boosted navigation |
| Client state | [Alpine.js](https://alpinejs.dev) | **3.17.x** (CSP build) | Small reactive sprinkles; components are registered in `app.js` so the CSP can stay strict |
| Charts | [uPlot](https://github.com/leeoniya/uPlot) | 1.6.x | About 50 KB and very fast for time series (conversion, installs, ratings) |
| Font | Poppins (self-hosted woff2, weights 300–600) | 5.3.x | Served from the binary; no Google Fonts request |
| CSS | Hand-written modern CSS | n/a | Custom properties, native nesting, container queries, and dark mode, with no build step |
| Database | SQLite via [`modernc.org/sqlite`](https://gitlab.com/cznic/sqlite) | v1.64.x | Pure-Go driver, so the build needs no CGO. Runs in WAL mode |
| SQL codegen | [sqlc](https://sqlc.dev) | v1.31.x (dev tool only) | Type-safe query code generated from plain `.sql` files, with no ORM |
| Migrations | [goose](https://github.com/pressly/goose) | v3.30.x | Embedded SQL migrations that run at startup |
| Scheduler | [gocron](https://github.com/go-co-op/gocron) | v2.23.x | Cron and interval jobs, singleton mode, and job events |
| Auth | DB-backed sessions + argon2id (`golang.org/x/crypto`) | n/a | Opaque cookie token, only its SHA-256 stored, so admins can revoke a user's sessions instantly. No JWTs in the browser |
| Authorization | `internal/authz` (own code) | n/a | RBAC roles + ABAC JSON policies, deny-overrides, policy simulator |
| Store API auth | stdlib `crypto/ecdsa`, `crypto/rsa` | n/a | ES256 JWTs for App Store Connect and the RS256 OAuth JWT-bearer flow for Google service accounts, signed in-house; no SDKs |
| Credential storage | `internal/secrets` (AES-256-GCM) | stdlib | Store keys encrypted at rest; key from `STOREBOARD_SECRET_KEY` or a 0600 key file |
| Logging | `log/slog` | stdlib | Structured JSON logs (through a json/v2-backed handler) |
| Notifications | ntfy, generic webhooks, SMTP (`net/smtp`) | stdlib | Rating, review, conversion and install alerts |
| LLM (optional) | Raw `net/http` + json/v2 against Anthropic / OpenAI / Gemini APIs | n/a | AI-assisted ASO with no heavy SDKs. Provider and model are set in config |

---

## 3. JSON v2 strategy

In Go 1.27, `encoding/json/v2` and `encoding/json/jsontext` are standard packages and need no experiment flag. (We verified this with `go1.27.1`.)

### 3.1 Wiring into Fiber

Fiber v3 expects `func(any) ([]byte, error)` and `func([]byte, any) error`. The v2 functions take variadic options, so they need thin wrappers:

```go
import (
    "encoding/json/v2"
    "github.com/gofiber/fiber/v3"
)

app := fiber.New(fiber.Config{
    AppName: "storeboard",
    JSONEncoder: func(v any) ([]byte, error) {
        return json.Marshal(v)
    },
    JSONDecoder: func(b []byte, v any) error {
        // Strict API input: reject unknown fields.
        return json.Unmarshal(b, v, json.RejectUnknownMembers(true))
    },
})
```

### 3.2 Conventions

- **Struct tags:** use `omitzero` instead of `omitempty`. `time.Time` encodes as RFC 3339 by default.
- **No `format:` tags (gotcha).** In Go 1.27 the `format` struct-tag option is still experimental: using it fails at runtime with "unsupported `format` tag option", and `time.Duration` has no default JSON form at all. Use `jsonx.Duration` (encodes as `"168h"` via `MarshalJSONTo`/`UnmarshalJSONFrom`).
- **Strict config:** `config.json` is decoded with `json.RejectUnknownMembers(true)`, so a typo in a key fails at startup instead of being silently ignored.
- **Lenient upstream:** store API responses are decoded without strictness. When a payload changes shape, the job logs the error and keeps going.
- **Streaming:** large payloads (Apple RSS feeds, bulk exports) go through `jsontext.Decoder` token reading, so the whole document never has to be in memory.
- **Custom types:** types such as `jsonx.Duration` implement `MarshalJSONTo(*jsontext.Encoder) error` / `UnmarshalJSONFrom(*jsontext.Decoder) error` so they validate themselves during decoding.
- **Shared options:** `jsonx.Strict` (rejects unknown members) and `jsonx.Lenient`; `jsontext.Value.Compact/Indent` canonicalize stored policy conditions.
- **Lint rule:** CI fails if any file imports `"encoding/json"` (v1), checked with `depguard` in golangci-lint.

---

## 4. What Storeboard does (scope that drives the stack)

| Feature | Data source | Stack pieces |
|---|---|---|
| **App discovery** ✅ built | App Store Connect API `GET /v1/apps`; Play Developer Reporting API `apps:search` | stdlib ES256/RS256 signing, json/v2 |
| **Store listing metadata per locale** ✅ built (title, subtitle/short description, description, keywords, promo text, what's new) | App Store Connect API (live app info + version localizations); Google Play Developer API (`edits.details` / `edits.listings` in a temporary edit that is deleted, never committed) | json/v2 |
| **Listing quality check** ✅ built: 0–100 score per locale and per app, with errors, warnings and tips (limits, unused indexed space, keyword-field waste, promo terms/emoji/caps in titles, Play keyword stuffing, missing locales) | Derived from the metadata above | `internal/aso` (pure Go rules); optional LLM suggestions later |
| Store funnel: impressions, product page views, conversion, downloads by source (search, browse, referrer) | App Store Connect Analytics Reports API; Play Console store performance reports (GCS) | `compress/gzip`, `encoding/csv`, SQLite time series |
| Search terms that bring visitors and installs | App Store Connect analytics (source/search breakdowns); Play store performance by search term | SQLite time series |
| Installs, uninstalls, active devices (Android) | Play Console reports in GCS (`gs://pubsite_prod_…/stats/…`) | GCS JSON API over `net/http`, `encoding/csv` |
| Units, sales and proceeds (iOS) | App Store Connect Sales & Trends reports | `compress/gzip`, `encoding/csv` |
| Ratings and reviews, with replies | App Store Connect `customerReviews`; Google Play Developer API `reviews` | json/v2 |
| Review insights (themes, sentiment) | Synced reviews + optional LLM | `net/http`, json/v2 |
| Retention and cohorts | Derived from synced daily stats | SQL window functions in SQLite |
| Alerts | Rules on any metric | gocron, ntfy/webhook/SMTP |
| Notes and release markers | Local | SQLite, Markdown rendered with [goldmark](https://github.com/yuin/goldmark) |
| Reports and export | Local | CSV, JSON (v2), and a full SQLite backup through `VACUUM INTO` |

> Everything comes from your own developer accounts through official APIs; no scraping of public store pages.
>
> **Out of scope:** top-chart rank tracking, keyword rank tracking, competitor apps and benchmarks.

---

## 5. Architecture

```
            ┌──────────── browser ────────────┐
            │  HTML + htmx 2 + Alpine 3 + uPlot│
            └───────────────┬─────────────────┘
                            │ HTML fragments / SSE
┌───────────────────────────▼──────────────────────────────┐
│ storeboard (single Go binary)                            │
│                                                          │
│  Fiber v3 ── middleware: helmet, csrf, session, limiter, │
│     │        compress, etag, static(embed FS)            │
│     ├── web handlers  → templ components (full / partial)│
│     └── /api/v1       → JSON (encoding/json/v2)          │
│                                                          │
│  service layer (apps, listings, funnel, reviews, alerts) │
│     │                                                    │
│  store (sqlc-generated) ── SQLite (modernc, WAL)         │
│                                                          │
│  jobs (gocron) ── sync/apps · listings · funnel metrics · │
│                   reviews · alerts · backup              │
│     │                                                    │
│  providers ── appstore (ASC API) · googleplay (Play     │
│               Developer + Reporting APIs) · llm · notify │
└──────────────────────────────────────────────────────────┘
```

- **Request flow:** a handler checks the `HX-Request` header. If it is set, the handler renders only the fragment component. Otherwise it renders the full layout. The routes and templ components are the same in both cases.
- **Live updates:** job progress and new alerts go out over SSE (htmx `sse` extension) from a Fiber streaming handler.
- **Concurrency:** each provider has its own `golang.org/x/time/rate` limiter. Jobs run as gocron singletons, so the same job never overlaps itself. SQLite takes a single writer connection and a pool of readers.

---

## 6. Project layout

```
storeboard/
├── cmd/storeboard/          # main: serve, sync, backfill, migrate, user add
├── internal/
│   ├── config/              # config.json + env, decoded with json/v2 (strict)
│   ├── server/              # Fiber app, middleware, HTML + JSON handlers
│   ├── auth/                # argon2id passwords, session tokens
│   ├── authz/               # RBAC + ABAC engine and condition language
│   ├── view/                # *.templ components and layouts
│   ├── service/             # business logic
│   ├── store/               # sqlc output + db.go (WAL, pragmas)
│   │   ├── migrations/      # goose *.sql (embedded)
│   │   └── queries/         # *.sql for sqlc
│   ├── jobs/                # gocron job definitions
│   ├── provider/            # (next) appstoreconnect, playconsole, itunes, playscrape, llm
│   ├── notify/              # (next) ntfy, webhook, smtp
│   └── jsonx/               # shared json/v2 options, custom types
├── web/
│   ├── static/
│   │   ├── css/app.css
│   │   ├── js/app.js        # tiny glue: uPlot init, htmx config
│   │   └── vendor/          # htmx, alpine (csp), uplot, poppins font: pinned + checksummed
│   └── embed.go             # //go:embed static
├── config/example.config.json
├── Dockerfile
├── compose.yaml
├── Makefile                 # or Taskfile
├── sqlc.yaml
└── TECH_STACK.md
```

---

## 7. Frontend details

- **No npm.** `scripts/vendor.sh` downloads exact versions of the vendored JS files and checks them against a committed `SHA256SUMS`. Updating a library is a one-line change plus a re-run of the script.
- **Library versions:** htmx `2.0.11`, Alpine.js `3.17.6` (CSP build), uPlot `1.6.32`, Poppins `5.3.0` (@fontsource).
- **No CDN at runtime.** Everything is served from the embedded FS with `Cache-Control: immutable` and content-hashed filenames, so self-hosted installs make no third-party requests.
- **CSS:** one hand-written stylesheet, using design tokens as custom properties, `prefers-color-scheme` dark mode, and native nesting. Tailwind can be added later through its standalone binary, but it is not part of the plan.
- **Charts:** a handler encodes the series with json/v2 into a `data-series` attribute and an Alpine component hands it to uPlot. No extra round trip, and no inline script for the CSP to allow.
- **Visual style:** dark card dashboard: near-black canvas, 24px-radius cards, pill tab bar (active tab white), large light numerals with lime/red delta pills, violet accents and gradient CTA, purple heatmap. Tokens live at the top of `web/static/css/app.css`.
- **CSP-safe styling:** no `style=""` attributes. Proportions (e.g. the day-part bar) are set from `data-*` attributes through the CSSOM in `app.js`.
- **Progressive enhancement:** forms and links work without JS. htmx adds `hx-boost` and partial swaps on top.

---

## 8. Data and storage

- **SQLite pragmas:** `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`.
- **Time series:** narrow tables such as `metric_daily(app_id, metric, country, source, day, value)` for funnel and install metrics, indexed on `(app_id, metric, day)`. Rollups are computed in SQL.
- **Migrations:** goose with an embedded FS, run automatically on `storeboard serve` or explicitly with `storeboard migrate`.
- **Backups:** a scheduled `VACUUM INTO 'data/backups/…'` job keeps N snapshots.
- **Secrets:** API keys (`.p8`, service-account JSON, LLM keys) live in `data/keys/`, and `config.json` refers to them by path. Docker secrets are supported through `*_FILE` env vars. All file access uses `os.Root` so paths cannot escape `data/`.
- **Postgres** stays out of scope until it is needed. sqlc supports it, so the store layer could switch to `pgx/v5` later.

---

## 9. Security

- Fiber `helmet` sets security headers, including a strict CSP. This works because Alpine runs as its CSP build and there are no inline scripts apart from the hashed JSON data blocks.
- `csrf` middleware protects every state-changing request. htmx sends the token through `hx-headers` on `<body>`.
- Cross-origin protection like Go's `http.CrossOriginProtection`: unsafe requests with `Sec-Fetch-Site: cross-site` (or a mismatched `Origin`) are rejected before any handler runs.
- Sessions use `HttpOnly`, `Secure`, and `SameSite=Lax` cookies. Passwords are hashed with argon2id; unknown-user logins burn the same time as real ones.
- `limiter` middleware protects the login and API routes.
- The API takes personal access tokens, stored hashed, through `Authorization: Bearer`.
- `govulncheck` runs in CI.

---

## 10. Tooling, testing, and CI

| Concern | Tool |
|---|---|
| Codegen | `templ generate`, `sqlc generate` (both installed with `go tool`, Go 1.24+ `tool` directive in `go.mod`) |
| Live reload (dev) | [air](https://github.com/air-verse/air) or `templ generate --watch --proxy` |
| Lint | golangci-lint (with `depguard` banning `encoding/json` v1), `gofumpt` |
| Tests | stdlib `testing`, `app.Test()` for Fiber handlers, `testing/synctest` for scheduler and rate-limit timing, golden files for templ output, recorded HTTP fixtures for store providers |
| Security | `govulncheck` |
| CI | GitHub Actions: lint, test (`-race`), build, Docker image to GHCR |
| Releases | [GoReleaser](https://goreleaser.com): linux/darwin/windows × amd64/arm64 binaries and multi-arch images |

---

## 11. Build and deploy

```bash
go tool templ generate && go tool sqlc generate
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/storeboard ./cmd/storeboard
./bin/storeboard serve --config data/config.json
```

- **Docker:** a multi-stage build, from `golang:1.27` into `gcr.io/distroless/static-debian12:nonroot`. The final image should be about 20–30 MB, with one volume at `/data` and a default port of `3000`.
- **Compose:** a single service with a `./data:/data` mount.
- **Unraid / Home-lab:** a template XML can come later.

---

## 12. Open decisions

- ~~License~~ decided: **AGPL-3.0**.
- ~~Multi-user~~ decided: **multiple admins + roles + ABAC** (see §13).
- ~~Competitor and rank tracking~~ decided: **out of scope**; Storeboard covers only the user's own apps.

---

## 13. Access control (RBAC + ABAC)

- **Roles** grant permissions (`apps:read`, `apps:*`, `*`). Users may hold several roles; permissions add up. Built-in: `admin` (`*`, cannot be edited or deleted), `manager`, `analyst`, `viewer`. Custom roles can be created.
- **Policies** are stored as JSON and compiled at save time (invalid ones are rejected with a path-specific error). Each has an effect, action patterns, resource types, a priority and a condition over `$subject.*`, `$resource.*` and `$env.*` (`ip`, `hour`, `weekday`, `now`).
- **Decision order:** disabled/anonymous → deny; admin → allow; matching deny policy → deny; role grants it → allow; matching allow policy → allow; else deny.
- **List filtering:** collection pages check each item with its attributes, so ABAC hides rows a user may not see (also in `/api/v1/apps`). Creating an app is authorized against the attributes it *would* have.
- **Invariants (service layer, inside transactions):** at least one enabled admin always remains; no privilege escalation (grant only what you hold, manage only users you cover); password change or disable revokes sessions.
- **Tooling:** the policy simulator evaluates any user/action/resource/IP against the live policy set; every admin change and sign-in is written to the audit log.
