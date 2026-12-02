-- +goose Up
-- Live store listing metadata per app and locale, plus the cached result of
-- the latest quality check (internal/aso).

CREATE TABLE listings (
    app_id      INTEGER NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    locale      TEXT    NOT NULL,
    title       TEXT    NOT NULL DEFAULT '',
    subtitle    TEXT    NOT NULL DEFAULT '', -- iOS subtitle / Play short description
    description TEXT    NOT NULL DEFAULT '',
    keywords    TEXT    NOT NULL DEFAULT '', -- iOS only
    promo_text  TEXT    NOT NULL DEFAULT '', -- iOS only
    whats_new   TEXT    NOT NULL DEFAULT '', -- iOS only
    synced_at   INTEGER NOT NULL,
    PRIMARY KEY (app_id, locale)
) WITHOUT ROWID;

ALTER TABLE apps ADD COLUMN default_locale    TEXT    NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN live_version      TEXT    NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN listing_synced_at INTEGER;
ALTER TABLE apps ADD COLUMN listing_error     TEXT    NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN listing_score     INTEGER; -- NULL until the first successful listing sync

-- +goose Down
ALTER TABLE apps DROP COLUMN listing_score;
ALTER TABLE apps DROP COLUMN listing_error;
ALTER TABLE apps DROP COLUMN listing_synced_at;
ALTER TABLE apps DROP COLUMN live_version;
ALTER TABLE apps DROP COLUMN default_locale;
DROP TABLE listings;
