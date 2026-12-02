-- name: ListListings :many
SELECT * FROM listings WHERE app_id = ? ORDER BY locale;

-- name: DeleteListings :exec
DELETE FROM listings WHERE app_id = ?;

-- name: InsertListing :exec
INSERT INTO listings (app_id, locale, title, subtitle, description, keywords, promo_text, whats_new, synced_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: SetAppListingResult :exec
UPDATE apps
SET default_locale = sqlc.arg(default_locale), live_version = sqlc.arg(live_version),
    listing_synced_at = sqlc.arg(synced_at), listing_error = '', listing_score = sqlc.arg(score)
WHERE id = sqlc.arg(id);

-- name: SetAppListingError :exec
UPDATE apps SET listing_error = sqlc.arg(error), listing_synced_at = sqlc.arg(synced_at) WHERE id = sqlc.arg(id);
