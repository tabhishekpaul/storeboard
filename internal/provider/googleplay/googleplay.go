// Package googleplay is a minimal Google Play client.
//
// Authentication: a Google Cloud service account (JSON key) that has been
// invited in Play Console → Users and permissions, with the Google Play
// Developer Reporting API enabled in its Cloud project. Access tokens come
// from Google's OAuth 2.0 JWT-bearer flow, signed RS256 with the key.
//
// App discovery uses the Play Developer Reporting API:
// GET https://playdeveloperreporting.googleapis.com/v1beta1/apps:search
package googleplay

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/provider"
)

const (
	DefaultReportingURL = "https://playdeveloperreporting.googleapis.com"
	DefaultPublisherURL = "https://androidpublisher.googleapis.com"
	DefaultTokenURL     = "https://oauth2.googleapis.com/token"
	ScopeReporting      = "https://www.googleapis.com/auth/playdeveloperreporting"
	ScopePublisher      = "https://www.googleapis.com/auth/androidpublisher"
)

// scopes requested for every token (space-separated).
const scopes = ScopeReporting + " " + ScopePublisher

// ServiceAccount is the subset of a Google service-account JSON key we use.
type ServiceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// ParseServiceAccount validates a service-account JSON key.
func ParseServiceAccount(data []byte) (ServiceAccount, *rsa.PrivateKey, error) {
	var sa ServiceAccount
	if err := json.Unmarshal(data, &sa, jsonx.Lenient); err != nil {
		return sa, nil, fmt.Errorf("service account JSON: %w", err)
	}
	if sa.Type != "service_account" {
		return sa, nil, fmt.Errorf("service account JSON: type is %q, want \"service_account\"", sa.Type)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return sa, nil, errors.New("service account JSON: client_email and private_key are required")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return sa, nil, errors.New("service account JSON: private_key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return sa, nil, fmt.Errorf("service account JSON: private_key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return sa, nil, errors.New("service account JSON: private_key is not RSA")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = DefaultTokenURL
	}
	return sa, rk, nil
}

// Client talks to Google Play APIs as a service account.
type Client struct {
	sa  ServiceAccount
	key *rsa.PrivateKey

	ReportingURL string
	PublisherURL string
	TokenURL     string
	HTTP         *http.Client
	Now          func() time.Time

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

// New returns a client for a service-account JSON key.
func New(serviceAccountJSON []byte) (*Client, error) {
	sa, key, err := ParseServiceAccount(serviceAccountJSON)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(sa.TokenURI, "https://") {
		return nil, fmt.Errorf("service account JSON: token_uri %q must be https", sa.TokenURI)
	}
	return &Client{
		sa: sa, key: key,
		ReportingURL: DefaultReportingURL, PublisherURL: DefaultPublisherURL, TokenURL: sa.TokenURI,
		HTTP: provider.DefaultHTTPClient, Now: time.Now,
	}, nil
}

// ClientEmail returns the service account's email, for display.
func (c *Client) ClientEmail() string { return c.sa.ClientEmail }

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitzero"`
}

type jwtClaims struct {
	Iss   string `json:"iss"`
	Scope string `json:"scope"`
	Aud   string `json:"aud"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// Token returns a cached or fresh OAuth access token.
func (c *Client) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	if c.token != "" && now.Add(time.Minute).Before(c.tokenExp) {
		return c.token, nil
	}
	assertion, err := provider.SignedJWT(
		jwtHeader{Alg: "RS256", Typ: "JWT", Kid: c.sa.PrivateKeyID},
		jwtClaims{Iss: c.sa.ClientEmail, Scope: scopes, Aud: c.TokenURL, Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()},
		func(in []byte) ([]byte, error) {
			sum := sha256.Sum256(in)
			return rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
		})
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", provider.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("google oauth: %w", err)
	}
	defer resp.Body.Close()
	body, err := provider.ReadBody(resp.Body)
	if err != nil {
		return "", err
	}
	var tr tokenResponse
	_ = json.Unmarshal(body, &tr, jsonx.Lenient)
	if resp.StatusCode/100 != 2 || tr.AccessToken == "" {
		msg := tr.ErrorDesc
		if msg == "" {
			msg = tr.Error
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return "", &provider.APIError{Provider: "Google OAuth", Status: resp.StatusCode, Message: msg}
	}
	c.token = tr.AccessToken
	c.tokenExp = now.Add(time.Duration(tr.ExpiresIn) * time.Second)
	return c.token, nil
}

type searchResponse struct {
	Apps []struct {
		Name        string `json:"name"`
		PackageName string `json:"packageName"`
		DisplayName string `json:"displayName"`
	} `json:"apps"`
	NextPageToken string `json:"nextPageToken"`
}

type googleError struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

// ListApps returns every app the service account can access in Play Console.
func (c *Client) ListApps(ctx context.Context) ([]provider.App, error) {
	var out []provider.App
	pageToken := ""
	for page := 0; page < 100; page++ {
		q := url.Values{"pageSize": {"1000"}}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var r searchResponse
		if err := c.do(ctx, http.MethodGet, c.ReportingURL+"/v1beta1/apps:search?"+q.Encode(), &r); err != nil {
			return nil, err
		}
		for _, a := range r.Apps {
			name := a.DisplayName
			if name == "" {
				name = a.PackageName
			}
			out = append(out, provider.App{
				Platform: "android", StoreID: a.PackageName, BundleID: a.PackageName,
				Name: name, ExternalID: a.Name,
			})
		}
		if r.NextPageToken == "" {
			return out, nil
		}
		pageToken = r.NextPageToken
	}
	return out, nil
}

// do sends an authenticated request. POST requests carry an empty JSON
// object; v may be nil when the response body is not needed.
func (c *Client) do(ctx context.Context, method, u string, v any) error {
	tok, err := c.Token(ctx)
	if err != nil {
		return err
	}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", provider.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("google play: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := provider.ReadBody(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := http.StatusText(resp.StatusCode)
		var ge googleError
		if json.Unmarshal(respBody, &ge, jsonx.Lenient) == nil && ge.Error.Message != "" {
			msg = ge.Error.Message
		}
		switch resp.StatusCode {
		case http.StatusForbidden:
			msg += " (enable the Google Play Developer Reporting API and the Google Play Android Developer API in the service account's Cloud project, and invite the account in Play Console → Users and permissions)"
		}
		return &provider.APIError{Provider: "Google Play", Status: resp.StatusCode, Message: msg}
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(respBody, v, jsonx.Lenient)
}

type editResponse struct {
	ID string `json:"id"`
}

type detailsResponse struct {
	DefaultLanguage string `json:"defaultLanguage"`
}

type listingsResponse struct {
	Listings []struct {
		Language         string `json:"language"`
		Title            string `json:"title"`
		ShortDescription string `json:"shortDescription"`
		FullDescription  string `json:"fullDescription"`
	} `json:"listings"`
}

// FetchListing reads the store listing in every language. Google Play only
// exposes listings inside an edit, so this opens a temporary edit, reads it
// and deletes it without committing; nothing changes on the store.
func (c *Client) FetchListing(ctx context.Context, app provider.App) (provider.AppListing, error) {
	var out provider.AppListing
	base := c.PublisherURL + "/androidpublisher/v3/applications/" + url.PathEscape(app.StoreID) + "/edits"
	var edit editResponse
	if err := c.do(ctx, http.MethodPost, base, &edit); err != nil {
		return out, err
	}
	if edit.ID == "" {
		return out, errors.New("google play: edit was not created")
	}
	editURL := base + "/" + url.PathEscape(edit.ID)
	defer func() {
		// Always discard the edit, even if the caller's context is done.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = c.do(dctx, http.MethodDelete, editURL, nil)
	}()

	var d detailsResponse
	if err := c.do(ctx, http.MethodGet, editURL+"/details", &d); err != nil {
		return out, err
	}
	out.DefaultLocale = d.DefaultLanguage

	var l listingsResponse
	if err := c.do(ctx, http.MethodGet, editURL+"/listings", &l); err != nil {
		return out, err
	}
	for _, x := range l.Listings {
		out.Localizations = append(out.Localizations, provider.Localization{
			Locale: x.Language, Title: x.Title, Subtitle: x.ShortDescription, Description: x.FullDescription,
		})
	}
	return out, nil
}
