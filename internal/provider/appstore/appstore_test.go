package appstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/provider"
)

func testKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// verifyJWT checks an ES256 token's signature and returns its claims.
func verifyJWT(t *testing.T, pub *ecdsa.PublicKey, tok string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("bad jwt %q", tok)
	}
	sig, _ := provider.B64URL.DecodeString(parts[2])
	if len(sig) != 64 {
		t.Fatalf("signature length %d", len(sig))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, sum[:], r, s) {
		t.Fatal("ES256 signature does not verify")
	}
	var h, c map[string]any
	hb, _ := provider.B64URL.DecodeString(parts[0])
	cb, _ := provider.B64URL.DecodeString(parts[1])
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		t.Fatal(err)
	}
	return h, c
}

func TestListAppsPaginatesAndSigns(t *testing.T) {
	key, p8 := testKey(t)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, c := verifyJWT(t, &key.PublicKey, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if h["alg"] != "ES256" || h["kid"] != "KEY123" || c["iss"] != "issuer-1" || c["aud"] != "appstoreconnect-v1" {
			t.Errorf("bad token header=%v claims=%v", h, c)
		}
		if exp, iat := c["exp"].(float64), c["iat"].(float64); exp-iat > 20*60 {
			t.Errorf("token lifetime %vs exceeds 20 minutes", exp-iat)
		}
		if r.URL.Path != "/v1/apps" {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			w.Write([]byte(`{"data":[{"type":"apps","id":"111","attributes":{"name":"One","bundleId":"com.ex.one","sku":"s1"}}],
				"links":{"self":"x","next":"` + srv.URL + `/v1/apps?cursor=2"}}`))
			return
		}
		w.Write([]byte(`{"data":[{"type":"apps","id":"222","attributes":{"name":"Two","bundleId":"com.ex.two"}}],"links":{"self":"y"},"meta":{"paging":{"total":2}}}`))
	}))
	defer srv.Close()

	c, err := New(Credentials{IssuerID: "issuer-1", KeyID: "KEY123", PrivateKey: p8})
	if err != nil {
		t.Fatal(err)
	}
	c.BaseURL, c.HTTP = srv.URL, srv.Client()
	apps, err := c.ListApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].StoreID != "111" || apps[1].BundleID != "com.ex.two" || apps[1].Platform != "ios" {
		t.Fatalf("apps = %+v", apps)
	}
}

func TestListAppsErrors(t *testing.T) {
	_, p8 := testKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"errors":[{"status":"401","code":"NOT_AUTHORIZED","title":"Authentication credentials are missing or invalid.","detail":"Provide a properly configured and signed bearer token."}]}`))
	}))
	defer srv.Close()
	c, _ := New(Credentials{IssuerID: "i", KeyID: "k", PrivateKey: p8})
	c.BaseURL, c.HTTP = srv.URL, srv.Client()
	_, err := c.ListApps(t.Context())
	var ae *provider.APIError
	if !errors.As(err, &ae) || ae.Status != 401 || !strings.Contains(ae.Message, "credentials are missing") {
		t.Fatalf("err = %v", err)
	}
}

func TestTokenIsCached(t *testing.T) {
	_, p8 := testKey(t)
	c, _ := New(Credentials{IssuerID: "i", KeyID: "k", PrivateKey: p8})
	now := time.Unix(1_800_000_000, 0)
	c.Now = func() time.Time { return now }
	a, _ := c.Token()
	b, _ := c.Token()
	if a != b {
		t.Fatal("token not cached")
	}
	now = now.Add(15 * time.Minute)
	if d, _ := c.Token(); d == a {
		t.Fatal("expired token reused")
	}
}

func TestNewValidates(t *testing.T) {
	_, p8 := testKey(t)
	cases := []Credentials{
		{IssuerID: "", KeyID: "k", PrivateKey: p8},
		{IssuerID: "i", KeyID: "k", PrivateKey: "not a key"},
	}
	for _, c := range cases {
		if _, err := New(c); err == nil {
			t.Errorf("New(%+v) succeeded", c.IssuerID)
		}
	}
}

func TestFetchListingPrefersLiveAndMerges(t *testing.T) {
	_, p8 := testKey(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/apps/123", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"type":"apps","id":"123","attributes":{"primaryLocale":"en-US"}}}`))
	})
	mux.HandleFunc("GET /v1/apps/123/appInfos", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"type":"appInfos","id":"info-draft","attributes":{"state":"PREPARE_FOR_SUBMISSION"}},
			{"type":"appInfos","id":"info-live","attributes":{"state":"READY_FOR_DISTRIBUTION","appStoreState":"READY_FOR_SALE"}}],"links":{}}`))
	})
	mux.HandleFunc("GET /v1/appInfos/info-live/appInfoLocalizations", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"type":"appInfoLocalizations","id":"a","attributes":{"locale":"en-US","name":"Mealwise","subtitle":"Plan meals"}},
			{"type":"appInfoLocalizations","id":"b","attributes":{"locale":"de-DE","name":"Mealwise DE","subtitle":"Essen planen"}}],"links":{}}`))
	})
	mux.HandleFunc("GET /v1/appInfos/info-draft/appInfoLocalizations", func(w http.ResponseWriter, r *http.Request) {
		t.Error("draft app info should not be read")
	})
	mux.HandleFunc("GET /v1/apps/123/appStoreVersions", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("filter[platform]") != "IOS" {
			t.Errorf("platform filter missing: %s", r.URL.RawQuery)
		}
		w.Write([]byte(`{"data":[
			{"type":"appStoreVersions","id":"v2","attributes":{"versionString":"2.0","appVersionState":"PREPARE_FOR_SUBMISSION"}},
			{"type":"appStoreVersions","id":"v1","attributes":{"versionString":"1.9","appVersionState":"READY_FOR_DISTRIBUTION"}}],"links":{}}`))
	})
	mux.HandleFunc("GET /v1/appStoreVersions/v1/appStoreVersionLocalizations", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"type":"appStoreVersionLocalizations","id":"x","attributes":{
			"locale":"en-US","description":"Desc","keywords":"a,b","promotionalText":"Promo","whatsNew":"New"}}],"links":{}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, _ := New(Credentials{IssuerID: "i", KeyID: "k", PrivateKey: p8})
	c.BaseURL, c.HTTP = srv.URL, srv.Client()
	l, err := c.FetchListing(t.Context(), provider.App{StoreID: "123"})
	if err != nil {
		t.Fatal(err)
	}
	if l.DefaultLocale != "en-US" || l.Version != "1.9" || l.VersionState != "READY_FOR_DISTRIBUTION" {
		t.Fatalf("listing meta %+v", l)
	}
	if len(l.Localizations) != 2 {
		t.Fatalf("locales %+v", l.Localizations)
	}
	de, en := l.Localizations[0], l.Localizations[1]
	if en.Title != "Mealwise" || en.Keywords != "a,b" || en.PromoText != "Promo" || de.Subtitle != "Essen planen" || de.Description != "" {
		t.Fatalf("merge wrong: en=%+v de=%+v", en, de)
	}
}
