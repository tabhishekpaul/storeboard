// Package appstore is a minimal App Store Connect API client.
//
// Authentication: an API key (Users and Access → Integrations → App Store
// Connect API) gives an issuer ID, a key ID and a .p8 private key. Each
// request carries a short-lived ES256 JWT signed with that key.
// https://developer.apple.com/documentation/appstoreconnectapi
package appstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/provider"
)

// DefaultBaseURL is the App Store Connect API root.
const DefaultBaseURL = "https://api.appstoreconnect.apple.com"

// tokenTTL must be at most 20 minutes per Apple's rules.
const tokenTTL = 15 * time.Minute

// Credentials identify an App Store Connect API key.
type Credentials struct {
	IssuerID   string `json:"issuer_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"` // contents of the .p8 file (PEM)
}

// Client talks to the App Store Connect API.
type Client struct {
	issuerID string
	keyID    string
	key      *ecdsa.PrivateKey

	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

// ParsePrivateKey parses a .p8 (PKCS#8 PEM) P-256 key.
func ParsePrivateKey(p8 string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(p8)))
	if block == nil {
		return nil, errors.New("private key: not PEM (paste the whole .p8 file, including the BEGIN/END lines)")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key: not an ECDSA key; App Store Connect keys are P-256")
	}
	return ek, nil
}

// New validates credentials and returns a client.
func New(c Credentials) (*Client, error) {
	c.IssuerID, c.KeyID = strings.TrimSpace(c.IssuerID), strings.TrimSpace(c.KeyID)
	if c.IssuerID == "" || c.KeyID == "" {
		return nil, errors.New("issuer ID and key ID are required")
	}
	key, err := ParsePrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &Client{issuerID: c.IssuerID, keyID: c.KeyID, key: key, BaseURL: DefaultBaseURL, HTTP: provider.DefaultHTTPClient, Now: time.Now}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss string `json:"iss"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Aud string `json:"aud"`
}

// Token returns a cached or fresh ES256 bearer token.
func (c *Client) Token() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	if c.token != "" && now.Add(time.Minute).Before(c.tokenExp) {
		return c.token, nil
	}
	exp := now.Add(tokenTTL)
	tok, err := provider.SignedJWT(
		jwtHeader{Alg: "ES256", Kid: c.keyID, Typ: "JWT"},
		jwtClaims{Iss: c.issuerID, Iat: now.Unix(), Exp: exp.Unix(), Aud: "appstoreconnect-v1"},
		func(in []byte) ([]byte, error) {
			sum := sha256.Sum256(in)
			r, s, err := ecdsa.Sign(rand.Reader, c.key, sum[:])
			if err != nil {
				return nil, err
			}
			// JWS ES256 signatures are r||s, each left-padded to 32 bytes.
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			return sig, nil
		})
	if err != nil {
		return "", err
	}
	c.token, c.tokenExp = tok, exp
	return tok, nil
}

type appsPage struct {
	Data []struct {
		ID         string `json:"id"`
		Attributes struct {
			Name     string `json:"name"`
			BundleID string `json:"bundleId"`
		} `json:"attributes"`
	} `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

type errorBody struct {
	Errors []struct {
		Status string `json:"status"`
		Code   string `json:"code"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	} `json:"errors"`
}

// ListApps returns every app the key can see, following pagination.
func (c *Client) ListApps(ctx context.Context) ([]provider.App, error) {
	q := url.Values{}
	q.Set("fields[apps]", "name,bundleId")
	q.Set("limit", "200")
	next := c.BaseURL + "/v1/apps?" + q.Encode()

	var out []provider.App
	for page := 0; next != "" && page < 100; page++ {
		var p appsPage
		if err := c.get(ctx, next, &p); err != nil {
			return nil, err
		}
		for _, d := range p.Data {
			out = append(out, provider.App{
				Platform: "ios", StoreID: d.ID, ExternalID: d.ID,
				BundleID: d.Attributes.BundleID, Name: d.Attributes.Name,
			})
		}
		next = p.Links.Next
		if next != "" && !strings.HasPrefix(next, c.BaseURL+"/") {
			return nil, fmt.Errorf("app store connect: unexpected pagination host in %q", next)
		}
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, u string, v any) error {
	tok, err := c.Token()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", provider.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("app store connect: %w", err)
	}
	defer resp.Body.Close()
	body, err := provider.ReadBody(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := http.StatusText(resp.StatusCode)
		var eb errorBody
		if json.Unmarshal(body, &eb, jsonx.Lenient) == nil && len(eb.Errors) > 0 {
			msg = eb.Errors[0].Title
			if eb.Errors[0].Detail != "" {
				msg += ": " + eb.Errors[0].Detail
			}
		}
		if resp.StatusCode == http.StatusUnauthorized {
			msg += " (check the issuer ID, key ID and .p8 key; the key needs at least the Developer or Sales role)"
		}
		return &provider.APIError{Provider: "App Store Connect", Status: resp.StatusCode, Message: msg}
	}
	return json.Unmarshal(body, v, jsonx.Lenient)
}

// ---------------------------------------------------------------- listings

type resource[A any] struct {
	ID         string `json:"id"`
	Attributes A      `json:"attributes"`
}

type page[A any] struct {
	Data  []resource[A] `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

type appAttrs struct {
	PrimaryLocale string `json:"primaryLocale"`
}

type appInfoAttrs struct {
	State         string `json:"state"`
	AppStoreState string `json:"appStoreState"`
}

type appInfoLocAttrs struct {
	Locale   string `json:"locale"`
	Name     string `json:"name"`
	Subtitle string `json:"subtitle"`
}

type versionAttrs struct {
	Platform        string `json:"platform"`
	VersionString   string `json:"versionString"`
	AppStoreState   string `json:"appStoreState"`
	AppVersionState string `json:"appVersionState"`
}

type versionLocAttrs struct {
	Locale          string `json:"locale"`
	Description     string `json:"description"`
	Keywords        string `json:"keywords"`
	PromotionalText string `json:"promotionalText"`
	WhatsNew        string `json:"whatsNew"`
}

// getAll follows links.next and collects every resource.
func getAll[A any](ctx context.Context, c *Client, u string) ([]resource[A], error) {
	var out []resource[A]
	for i := 0; u != "" && i < 50; i++ {
		var p page[A]
		if err := c.get(ctx, u, &p); err != nil {
			return nil, err
		}
		out = append(out, p.Data...)
		u = p.Links.Next
		if u != "" && !strings.HasPrefix(u, c.BaseURL+"/") {
			return nil, fmt.Errorf("app store connect: unexpected pagination host in %q", u)
		}
	}
	return out, nil
}

// live picks the resource that is on the store, or else the first (newest).
func live[A any](rs []resource[A], isLive func(A) bool) (resource[A], bool) {
	for _, r := range rs {
		if isLive(r.Attributes) {
			return r, true
		}
	}
	if len(rs) > 0 {
		return rs[0], true
	}
	return resource[A]{}, false
}

// FetchListing reads the live App Store listing in every locale: the app
// name and subtitle come from the app info, the rest from the app version.
func (c *Client) FetchListing(ctx context.Context, app provider.App) (provider.AppListing, error) {
	var out provider.AppListing
	id := url.PathEscape(app.StoreID)
	base := c.BaseURL + "/v1"

	var a struct {
		Data resource[appAttrs] `json:"data"`
	}
	if err := c.get(ctx, base+"/apps/"+id+"?fields[apps]=primaryLocale", &a); err != nil {
		return out, err
	}
	out.DefaultLocale = a.Data.Attributes.PrimaryLocale

	locs := map[string]*provider.Localization{}
	loc := func(l string) *provider.Localization {
		if locs[l] == nil {
			locs[l] = &provider.Localization{Locale: l}
		}
		return locs[l]
	}

	infos, err := getAll[appInfoAttrs](ctx, c, base+"/apps/"+id+"/appInfos?limit=20")
	if err != nil {
		return out, err
	}
	if info, ok := live(infos, func(a appInfoAttrs) bool {
		return a.State == "READY_FOR_DISTRIBUTION" || a.AppStoreState == "READY_FOR_SALE"
	}); ok {
		ls, err := getAll[appInfoLocAttrs](ctx, c, base+"/appInfos/"+url.PathEscape(info.ID)+"/appInfoLocalizations?limit=200")
		if err != nil {
			return out, err
		}
		for _, l := range ls {
			x := loc(l.Attributes.Locale)
			x.Title, x.Subtitle = l.Attributes.Name, l.Attributes.Subtitle
		}
	}

	versions, err := getAll[versionAttrs](ctx, c, base+"/apps/"+id+"/appStoreVersions?filter[platform]=IOS&limit=20")
	if err != nil {
		return out, err
	}
	if v, ok := live(versions, func(a versionAttrs) bool {
		return a.AppVersionState == "READY_FOR_DISTRIBUTION" || a.AppStoreState == "READY_FOR_SALE"
	}); ok {
		out.Version = v.Attributes.VersionString
		out.VersionState = cmpOr(v.Attributes.AppVersionState, v.Attributes.AppStoreState)
		ls, err := getAll[versionLocAttrs](ctx, c, base+"/appStoreVersions/"+url.PathEscape(v.ID)+"/appStoreVersionLocalizations?limit=200")
		if err != nil {
			return out, err
		}
		for _, l := range ls {
			x := loc(l.Attributes.Locale)
			x.Description, x.Keywords = l.Attributes.Description, l.Attributes.Keywords
			x.PromoText, x.WhatsNew = l.Attributes.PromotionalText, l.Attributes.WhatsNew
		}
	}

	for _, l := range locs {
		out.Localizations = append(out.Localizations, *l)
	}
	slices.SortFunc(out.Localizations, func(a, b provider.Localization) int { return strings.Compare(a.Locale, b.Locale) })
	return out, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
