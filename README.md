# Storeboard

Self-hosted, open-source ASO dashboard for **your own apps**: connect Google Play and App Store Connect, and see how your store listings perform. One Go binary, SQLite, server-rendered HTML.

Storeboard does not track chart ranks, keyword rankings against other apps, or competitors.

- **Stack:** Go 1.27 · Fiber v3 · templ · htmx 2 · Alpine.js (CSP build) · uPlot · SQLite (pure Go) · `encoding/json/v2`. See [TECH_STACK.md](TECH_STACK.md).
- **Access control:** multiple admins, roles (RBAC) and attribute-based policies (ABAC), with a policy simulator and an audit log.
- **License:** [AGPL-3.0](LICENSE).

> Status: early. Working: auth, users, roles, policies, the dashboard, automatic app discovery from Google Play and App Store Connect, and live listing metadata with a quality score and fix list per locale. Next: store funnel metrics (impressions, page views, conversion, search terms), then ratings and reviews.

## Quick start

```bash
make run                      # builds bin/storeboard and serves on :3000
open http://localhost:3000    # first visit asks you to create the first admin
```

Or with Docker:

```bash
docker compose up -d
```

Other commands:

```bash
storeboard migrate                                   # apply migrations only
storeboard user create -email a@b.c -name "A B" -role admin   # password on stdin
storeboard sync                                      # sync apps from connected stores now
storeboard version
```

Configuration is optional: copy `config/example.config.json` to `data/config.json`. Unknown keys are rejected. Environment overrides: `STOREBOARD_ADDR`, `STOREBOARD_DB`, `STOREBOARD_SECURE_COOKIES`, `STOREBOARD_LOG_LEVEL`, `STOREBOARD_LOG_FORMAT`.

## Connecting your stores

Apps are never typed in. An admin opens **Admin → Integrations** and connects:

| Store | What you need |
|---|---|
| **Google Play** | A Google Cloud service-account JSON key. Enable the *Google Play Developer Reporting API* and the *Google Play Android Developer API* in its project, and invite the service account in Play Console → Users and permissions. |
| **App Store Connect** | An API key from Users and Access → Integrations → App Store Connect API (role Developer or higher): Issuer ID, Key ID and the `.p8` file. |

Storeboard lists the apps each account can see, fetches each app's live listing in every locale and scores it, and re-syncs every 6 hours (`sync.interval`), or on demand with **Sync now** or `storeboard sync`. Apps that disappear from an account are flagged, not deleted. Keys are encrypted at rest with AES-256-GCM. The encryption key comes from `STOREBOARD_SECRET_KEY` (base64, 32 bytes) or `data/secret.key`, which is created on first start; back it up together with the database.

## Access control

| Layer | What it does |
|---|---|
| **Roles (RBAC)** | Users hold one or more roles. Roles grant permissions such as `apps:read`, `apps:*` or `*`. Built-in roles: `admin` (`*`, fixed), `manager`, `analyst`, `viewer`. Custom roles can be added. |
| **Policies (ABAC)** | JSON rules matched on action + resource type, with a condition over `$subject.*`, `$resource.*` and `$env.*` attributes. |
| **Decision** | Admin → allow. Any matching **deny** policy → deny. Role grants it → allow. Matching **allow** policy → allow. Otherwise deny. |

Example: non-admins see only apps owned by their own team.

```json
{
  "name": "team-scoped-apps",
  "effect": "deny",
  "actions": ["apps:*"],
  "resources": ["app"],
  "condition": {
    "all": [
      {"exists": "$resource.team"},
      {"not": {"eq": ["$subject.team", "$resource.team"]}}
    ]
  }
}
```

Operators: `all`, `any`, `not`, `eq`, `ne`, `lt`, `lte`, `gt`, `gte`, `in`, `contains`, `prefix`, `cidr`, `exists`. Full reference: [`internal/authz/condition.go`](internal/authz/condition.go).

Safety rules enforced in the service layer:

- At least one enabled admin must always remain. Demoting, disabling or deleting the last admin is refused.
- No privilege escalation: you can only grant roles whose permissions you hold, and only manage users whose permissions you cover.
- Admins are exempt from policies, so a bad policy can't lock everyone out.
- Every sign-in and administrative change is written to the audit log.

## Development

```bash
make gen     # templ + sqlc codegen (generated files are committed)
make test    # go test -race ./...
make dev     # templ watch + live reload on :7331
make vendor  # re-download and verify pinned JS/CSS/font files
```

Layout: `cmd/storeboard` (CLI) · `internal/authz` (RBAC + ABAC engine) · `internal/service` (business rules) · `internal/server` (Fiber routes, middleware) · `internal/view` (templ) · `internal/store` (migrations, sqlc) · `web/static` (CSS, JS, vendored libraries).
