-- +goose Up
-- All timestamps are Unix seconds (UTC). JSON columns hold objects/arrays
-- encoded with encoding/json/v2 and are validated in Go before writing.

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    name          TEXT    NOT NULL,
    password_hash TEXT    NOT NULL,
    -- ABAC subject attributes, e.g. {"team":"growth","region":"eu"}
    attributes    TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(attributes) AND json_type(attributes) = 'object'),
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    last_login_at INTEGER
);

CREATE TABLE roles (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    builtin     INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
    created_at  INTEGER NOT NULL
);

CREATE TABLE role_permissions (
    role_id    INTEGER NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission TEXT    NOT NULL,
    PRIMARY KEY (role_id, permission)
) WITHOUT ROWID;

CREATE TABLE user_roles (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
) WITHOUT ROWID;

CREATE INDEX user_roles_role ON user_roles (role_id);

-- ABAC policies. See internal/authz for the condition language.
CREATE TABLE policies (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT    NOT NULL DEFAULT '',
    effect      TEXT    NOT NULL CHECK (effect IN ('allow', 'deny')),
    actions     TEXT    NOT NULL CHECK (json_valid(actions) AND json_type(actions) = 'array'),
    resources   TEXT    NOT NULL CHECK (json_valid(resources) AND json_type(resources) = 'array'),
    condition   TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(condition)),
    priority    INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE sessions (
    id_hash      TEXT    PRIMARY KEY, -- hex(sha256(cookie token)); the raw token is never stored
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token   TEXT    NOT NULL,
    ip           TEXT    NOT NULL DEFAULT '',
    user_agent   TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE apps (
    id         INTEGER PRIMARY KEY,
    platform   TEXT    NOT NULL CHECK (platform IN ('ios', 'android')),
    store_id   TEXT    NOT NULL, -- numeric Apple ID or Android package name
    name       TEXT    NOT NULL,
    -- ABAC resource attributes, e.g. {"team":"growth","tags":["games"]}
    attributes TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(attributes) AND json_type(attributes) = 'object'),
    created_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (platform, store_id)
);

CREATE TABLE audit_log (
    id            INTEGER PRIMARY KEY,
    at            INTEGER NOT NULL,
    actor_id      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    actor_email   TEXT    NOT NULL DEFAULT '',
    action        TEXT    NOT NULL,
    resource_type TEXT    NOT NULL DEFAULT '',
    resource_id   TEXT    NOT NULL DEFAULT '',
    ip            TEXT    NOT NULL DEFAULT '',
    details       TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(details))
);

CREATE INDEX audit_log_at ON audit_log (at DESC);

-- Built-in roles. "admin" holds the wildcard permission and cannot be edited
-- or deleted; the others can have their permissions changed.
INSERT INTO roles (name, description, builtin, created_at) VALUES
    ('admin',   'Full access to everything, including users, roles and policies', 1, unixepoch()),
    ('manager', 'Manage apps, reports and alerts; view users',                  1, unixepoch()),
    ('analyst', 'Read and export app data',                                     1, unixepoch()),
    ('viewer',  'Read-only access to app data',                                 1, unixepoch());

INSERT INTO role_permissions (role_id, permission)
SELECT r.id, p.permission
FROM roles r
JOIN (
    SELECT 'admin' AS role, '*' AS permission
    UNION ALL SELECT 'manager', 'apps:*'
    UNION ALL SELECT 'manager', 'reports:*'
    UNION ALL SELECT 'manager', 'alerts:*'
    UNION ALL SELECT 'manager', 'users:read'
    UNION ALL SELECT 'analyst', 'apps:read'
    UNION ALL SELECT 'analyst', 'reports:read'
    UNION ALL SELECT 'analyst', 'reports:export'
    UNION ALL SELECT 'viewer',  'apps:read'
    UNION ALL SELECT 'viewer',  'reports:read'
) p ON p.role = r.name;

-- +goose Down
DROP TABLE audit_log;
DROP TABLE apps;
DROP TABLE sessions;
DROP TABLE policies;
DROP TABLE user_roles;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE users;
