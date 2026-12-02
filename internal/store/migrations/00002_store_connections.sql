-- +goose Up
-- Apps are discovered from store accounts instead of being added by hand.

CREATE TABLE store_connections (
    id           INTEGER PRIMARY KEY,
    provider     TEXT    NOT NULL UNIQUE CHECK (provider IN ('google_play', 'app_store')),
    -- Non-secret settings shown in the UI, e.g. {"issuer_id":…,"key_id":…}.
    config       TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(config)),
    -- AES-256-GCM sealed credentials (see internal/secrets). Never displayed.
    secret       BLOB    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ok', 'error')),
    last_error   TEXT    NOT NULL DEFAULT '',
    last_sync_at INTEGER,
    app_count    INTEGER NOT NULL DEFAULT 0,
    created_by   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

ALTER TABLE apps ADD COLUMN source      TEXT    NOT NULL DEFAULT 'manual';
ALTER TABLE apps ADD COLUMN bundle_id   TEXT    NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN external_id TEXT    NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN hidden      INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1));
ALTER TABLE apps ADD COLUMN synced_at   INTEGER;
ALTER TABLE apps ADD COLUMN removed_at  INTEGER; -- set when the store account no longer lists the app

-- Manual add/delete is gone: apps:create and apps:delete no longer exist.
DELETE FROM role_permissions WHERE permission IN ('apps:create', 'apps:delete');

-- +goose Down
DELETE FROM apps WHERE source <> 'manual';
ALTER TABLE apps DROP COLUMN removed_at;
ALTER TABLE apps DROP COLUMN synced_at;
ALTER TABLE apps DROP COLUMN hidden;
ALTER TABLE apps DROP COLUMN external_id;
ALTER TABLE apps DROP COLUMN bundle_id;
ALTER TABLE apps DROP COLUMN source;
DROP TABLE store_connections;
