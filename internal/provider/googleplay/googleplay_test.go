package googleplay

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tabhishekpaul/storeboard/internal/provider"
)

func serviceAccountJSON(t *testing.T, tokenURI string) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	sa := map[string]string{
		"type": "service_account", "project_id": "proj", "private_key_id": "kid1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "sb@proj.iam.gserviceaccount.com", "token_uri": tokenURI,
	}
	b, _ := json.Marshal(sa)
	return b, k
}

func TestListAppsFlow(t *testing.T) {
	var key *rsa.PrivateKey
	tokenCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("grant_type %q", r.Form.Get("grant_type"))
		}
		parts := strings.Split(r.Form.Get("assertion"), ".")
		sig, _ := provider.B64URL.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
			t.Errorf("RS256 signature: %v", err)
		}
		cb, _ := provider.B64URL.DecodeString(parts[1])
		var claims map[string]any
		_ = json.Unmarshal(cb, &claims)
		if claims["scope"] != scopes || claims["iss"] != "sb@proj.iam.gserviceaccount.com" {
			t.Errorf("claims %v", claims)
		}
		w.Write([]byte(`{"access_token":"ya29.test","expires_in":3599,"token_type":"Bearer"}`))
	})
	mux.HandleFunc("GET /v1beta1/apps:search", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ya29.test" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("pageToken") == "" {
			w.Write([]byte(`{"apps":[{"name":"apps/com.ex.a","packageName":"com.ex.a","displayName":"A"}],"nextPageToken":"p2"}`))
			return
		}
		w.Write([]byte(`{"apps":[{"name":"apps/com.ex.b","packageName":"com.ex.b"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	saJSON, k := serviceAccountJSON(t, "https://oauth2.googleapis.com/token")
	key = k
	c, err := New(saJSON)
	if err != nil {
		t.Fatal(err)
	}
	c.ReportingURL, c.TokenURL, c.HTTP = srv.URL, srv.URL+"/token", srv.Client()
	apps, err := c.ListApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].Name != "A" || apps[1].Name != "com.ex.b" || apps[1].Platform != "android" {
		t.Fatalf("apps = %+v", apps)
	}
	if tokenCalls != 1 {
		t.Fatalf("token fetched %d times, want 1 (cached)", tokenCalls)
	}
}

func TestPermissionError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	})
	mux.HandleFunc("GET /v1beta1/apps:search", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":{"code":403,"message":"Google Play Developer Reporting API has not been used in project 1 before or it is disabled.","status":"PERMISSION_DENIED"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	saJSON, _ := serviceAccountJSON(t, "https://oauth2.googleapis.com/token")
	c, _ := New(saJSON)
	c.ReportingURL, c.TokenURL, c.HTTP = srv.URL, srv.URL+"/token", srv.Client()
	_, err := c.ListApps(t.Context())
	var ae *provider.APIError
	if !errors.As(err, &ae) || ae.Status != 403 || !strings.Contains(ae.Message, "Users and permissions") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseServiceAccountRejects(t *testing.T) {
	good, _ := serviceAccountJSON(t, "https://oauth2.googleapis.com/token")
	bad := []string{
		`not json`,
		`{"type":"authorized_user"}`,
		`{"type":"service_account","client_email":"x"}`,
		strings.Replace(string(good), `"type":"service_account"`, `"type":"other"`, 1),
	}
	for _, b := range bad {
		if _, _, err := ParseServiceAccount([]byte(b)); err == nil {
			t.Errorf("accepted %.40s", b)
		}
	}
	insecure, _ := serviceAccountJSON(t, "http://evil.example/token")
	if _, err := New(insecure); err == nil {
		t.Error("accepted non-https token_uri")
	}
}

func TestFetchListingUsesTemporaryEdit(t *testing.T) {
	var calls []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	})
	const base = "/androidpublisher/v3/applications/com.ex.app/edits"
	mux.HandleFunc("POST "+base, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "insert")
		w.Write([]byte(`{"id":"e1","expiryTimeSeconds":"123"}`))
	})
	mux.HandleFunc("GET "+base+"/e1/details", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "details")
		w.Write([]byte(`{"defaultLanguage":"en-US","contactEmail":"x@y.z"}`))
	})
	mux.HandleFunc("GET "+base+"/e1/listings", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "listings")
		w.Write([]byte(`{"kind":"androidpublisher#listingsListResponse","listings":[
			{"language":"en-US","title":"Ex App","shortDescription":"Short","fullDescription":"Full","video":""},
			{"language":"de-DE","title":"Ex App DE","shortDescription":"Kurz","fullDescription":"Voll"}]}`))
	})
	mux.HandleFunc("DELETE "+base+"/e1", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "delete")
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	saJSON, _ := serviceAccountJSON(t, "https://oauth2.googleapis.com/token")
	c, _ := New(saJSON)
	c.PublisherURL, c.TokenURL, c.HTTP = srv.URL, srv.URL+"/token", srv.Client()
	l, err := c.FetchListing(t.Context(), provider.App{StoreID: "com.ex.app"})
	if err != nil {
		t.Fatal(err)
	}
	if l.DefaultLocale != "en-US" || len(l.Localizations) != 2 || l.Localizations[1].Subtitle != "Kurz" {
		t.Fatalf("listing %+v", l)
	}
	if strings.Join(calls, ",") != "insert,details,listings,delete" {
		t.Fatalf("calls %v", calls)
	}
}

func TestFetchListingDeletesEditOnError(t *testing.T) {
	deleted := false
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	})
	const base = "/androidpublisher/v3/applications/com.ex.app/edits"
	mux.HandleFunc("POST "+base, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"id":"e9"}`)) })
	mux.HandleFunc("GET "+base+"/e9/details", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":{"code":403,"message":"The caller does not have permission"}}`))
	})
	mux.HandleFunc("DELETE "+base+"/e9", func(w http.ResponseWriter, r *http.Request) { deleted = true })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	saJSON, _ := serviceAccountJSON(t, "https://oauth2.googleapis.com/token")
	c, _ := New(saJSON)
	c.PublisherURL, c.TokenURL, c.HTTP = srv.URL, srv.URL+"/token", srv.Client()
	if _, err := c.FetchListing(t.Context(), provider.App{StoreID: "com.ex.app"}); err == nil {
		t.Fatal("want error")
	}
	if !deleted {
		t.Fatal("edit not deleted after error")
	}
}
