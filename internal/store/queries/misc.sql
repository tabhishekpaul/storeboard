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
SELECT * FROM apps ORDER BY name;

-- name: GetApp :one
SELECT * FROM apps WHERE id = ?;

-- name: CreateApp :one
INSERT INTO apps (platform, store_id, name, attributes, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: DeleteApp :exec
DELETE FROM apps WHERE id = ?;

-- Audit ---------------------------------------------------------------------

-- name: InsertAudit :exec
INSERT INTO audit_log (at, actor_id, actor_email, action, resource_type, resource_id, ip, details)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListAudit :many
SELECT * FROM audit_log ORDER BY at DESC, id DESC LIMIT ? OFFSET ?;

-- Dashboard -----------------------------------------------------------------

-- name: CountAppsByPlatform :many
SELECT platform, count(*) AS n FROM apps GROUP BY platform;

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
