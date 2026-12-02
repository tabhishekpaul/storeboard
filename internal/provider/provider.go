// Package provider defines what Storeboard needs from a store account and
// shared helpers for the store API clients in its subpackages.
package provider

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"time"
)

// App is an app discovered in a store account.
type App struct {
	Platform   string // "ios" or "android"
	StoreID    string // Apple ID (numeric) or Android package name
	BundleID   string // iOS bundle identifier; equals StoreID on Android
	Name       string
	ExternalID string // provider's own ID for the app
}

// AppLister lists the apps a store account can access.
type AppLister interface {
	ListApps(ctx context.Context) ([]App, error)
}

// Localization is one locale of an app's live store listing.
type Localization struct {
	Locale      string
	Title       string
	Subtitle    string // iOS subtitle / Play short description
	Description string
	Keywords    string // iOS only
	PromoText   string // iOS only
	WhatsNew    string // iOS only
}

// AppListing is an app's live listing in every locale.
type AppListing struct {
	DefaultLocale string
	Version       string // iOS version string the localizations belong to
	VersionState  string // iOS version state, e.g. READY_FOR_DISTRIBUTION
	Localizations []Localization
}

// ListingFetcher reads an app's own store listing.
type ListingFetcher interface {
	FetchListing(ctx context.Context, app App) (AppListing, error)
}

// Store is everything Storeboard reads from a store account.
type Store interface {
	AppLister
	ListingFetcher
}

// DefaultHTTPClient is used when a client has no HTTP client set.
var DefaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

// UserAgent identifies Storeboard to store APIs.
const UserAgent = "storeboard (+https://github.com/tabhishekpaul/storeboard)"

// APIError is a non-2xx response from a store API.
type APIError struct {
	Provider string
	Status   int
	Message  string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Provider, e.Status, e.Message)
}

// B64URL is unpadded base64url, as used by JWTs.
var B64URL = base64.RawURLEncoding

// SignedJWT assembles header.payload.signature, with header and claims
// encoded by json/v2 and sign producing the raw signature bytes.
func SignedJWT(header, claims any, sign func(signingInput []byte) ([]byte, error)) (string, error) {
	h, err := json.Marshal(header, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	input := B64URL.EncodeToString(h) + "." + B64URL.EncodeToString(c)
	sig, err := sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + B64URL.EncodeToString(sig), nil
}

// ReadBody reads at most 8 MiB of a response body.
func ReadBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, 8<<20))
}
