-- Sessions ------------------------------------------------------------------

-- name: CreateSession :exec
INSERT INTO sessions (id_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetSession :one
SELECT * FROM sessions WHERE id_hash = ?;

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id_hash = ?;

-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = ?;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at < ?;

-- Policies ------------------------------------------------------------------

-- name: ListPolicies :many
SELECT * FROM policies ORDER BY priority DESC, name;

-- name: ListEnabledPolicies :many
SELECT * FROM policies WHERE enabled = 1 ORDER BY priority DESC, id;

-- name: GetPolicy :one
SELECT * FROM policies WHERE id = ?;

-- name: CreatePolicy :one
INSERT INTO policies (name, description, effect, actions, resources, condition, priority, enabled, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: SetPolicyEnabled :exec
UPDATE policies SET enabled = ?, updated_at = ? WHERE id = ?;

-- name: DeletePolicy :exec
DELETE FROM policies WHERE id = ?;

-- Apps ----------------------------------------------------------------------

-- name: ListApps :many
SELECT * FROM apps ORDER BY removed_at IS NOT NULL, name COLLATE NOCASE;

-- name: GetApp :one
SELECT * FROM apps WHERE id = ?;

-- name: UpsertSyncedApp :one
INSERT INTO apps (platform, store_id, name, bundle_id, external_id, source, attributes, created_at, synced_at)
VALUES (sqlc.arg(platform), sqlc.arg(store_id), sqlc.arg(name), sqlc.arg(bundle_id), sqlc.arg(external_id),
        sqlc.arg(source), '{}', sqlc.arg(now), sqlc.arg(now))
ON CONFLICT (platform, store_id) DO UPDATE SET
    name        = excluded.name,
    bundle_id   = excluded.bundle_id,
    external_id = excluded.external_id,
    source      = excluded.source,
    synced_at   = excluded.synced_at,
    removed_at  = NULL
RETURNING *;

-- name: MarkMissingAppsRemoved :execrows
-- Apps from a source that were not seen in the sync that ran at sync_time.
UPDATE apps SET removed_at = sqlc.arg(sync_time)
WHERE source = sqlc.arg(source) AND removed_at IS NULL
  AND (synced_at IS NULL OR synced_at < sqlc.arg(sync_time));

-- name: UpdateAppAttributes :exec
UPDATE apps SET attributes = ? WHERE id = ?;

-- name: SetAppHidden :exec
UPDATE apps SET hidden = ? WHERE id = ?;

-- Store connections ----------------------------------------------------------

-- name: ListStoreConnections :many
SELECT * FROM store_connections ORDER BY provider;

-- name: GetStoreConnection :one
SELECT * FROM store_connections WHERE provider = ?;

-- name: UpsertStoreConnection :exec
INSERT INTO store_connections (provider, config, secret, status, last_error, created_by, created_at, updated_at)
VALUES (sqlc.arg(provider), sqlc.arg(config), sqlc.arg(secret), 'pending', '', sqlc.arg(created_by), sqlc.arg(now), sqlc.arg(now))
ON CONFLICT (provider) DO UPDATE SET
    config = excluded.config, secret = excluded.secret, status = 'pending',
    last_error = '', created_by = excluded.created_by, updated_at = excluded.updated_at;

-- name: SetStoreConnectionResult :exec
UPDATE store_connections
SET status = sqlc.arg(status), last_error = sqlc.arg(last_error),
    last_sync_at = sqlc.arg(last_sync_at), app_count = sqlc.arg(app_count), updated_at = sqlc.arg(last_sync_at)
WHERE provider = sqlc.arg(provider);

-- name: DeleteStoreConnection :exec
DELETE FROM store_connections WHERE provider = ?;

-- Audit ---------------------------------------------------------------------

-- name: InsertAudit :exec
INSERT INTO audit_log (at, actor_id, actor_email, action, resource_type, resource_id, ip, details)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListAudit :many
SELECT * FROM audit_log ORDER BY at DESC, id DESC LIMIT ? OFFSET ?;

-- Dashboard -----------------------------------------------------------------

-- name: CountAppsByPlatform :many
SELECT platform, count(*) AS n FROM apps WHERE hidden = 0 AND removed_at IS NULL GROUP BY platform;

-- name: CountEnabledPolicies :one
SELECT count(*) FROM policies WHERE enabled = 1;

-- name: CountAuditSince :one
SELECT count(*) FROM audit_log WHERE at >= sqlc.arg(since) AND at < sqlc.arg(until);

-- name: AuditDaily :many
-- Events per UTC day since a timestamp.
SELECT CAST(at / 86400 AS INTEGER) AS day, count(*) AS n
FROM audit_log WHERE at >= ?
GROUP BY day ORDER BY day;

-- name: AuditHeatmap :many
-- Events per (weekday 0=Sun, hour) since a timestamp, UTC.
SELECT CAST(strftime('%w', at, 'unixepoch') AS INTEGER) AS dow,
       CAST(strftime('%H', at, 'unixepoch') AS INTEGER) AS hour,
       count(*) AS n
FROM audit_log WHERE at >= ?
GROUP BY dow, hour;
