package app

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cpa-helper/backend/internal/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

func TestOIDCSignIn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	issuer := server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "userinfo_endpoint": issuer + "/userinfo"})
	})
	var profileMode atomic.Int32
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer unused" {
			t.Error("missing access token")
		}
		switch profileMode.Load() {
		case 1:
			writeJSON(w, 200, map[string]string{"sub": "different"})
		case 2:
			w.WriteHeader(503)
		case 3:
			writeJSON(w, 200, map[string]string{"sub": "stable-id", "preferred_username": "updated"})
		default:
			writeJSON(w, 200, map[string]any{"sub": "stable-id", "preferred_username": "from-info", "name": "Profile Name", "email": "test@example.org", "groups": []string{"admins"}})
		}
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		code, _ := url.ParseQuery(r.FormValue("code"))
		if code.Get("challenge") != oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) {
			t.Error("PKCE mismatch")
			w.WriteHeader(400)
			return
		}
		claims := map[string]any{"iss": issuer, "aud": "client", "sub": "stable-id", "preferred_username": "alice", "nonce": code.Get("nonce"), "exp": time.Now().Add(time.Minute).Unix(), "urn:test:project:roles": map[string]any{code.Get("group"): map[string]any{"org": "test"}}}
		body, _ := json.Marshal(claims)
		signed, err := signer.Sign(body)
		if err != nil {
			t.Error(err)
			return
		}
		jwt, _ := signed.CompactSerialize()
		writeJSON(w, 200, map[string]string{"access_token": "unused", "id_token": jwt})
	})
	t.Setenv("CPA_HELPER_DATA_DIR", t.TempDir())
	t.Setenv("CPA_AUTH_MODE", "oidc")
	t.Setenv("CPA_OIDC_ISSUER", issuer)
	t.Setenv("CPA_OIDC_CLIENT_ID", "client")
	t.Setenv("CPA_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("CPA_OIDC_REDIRECT_URL", "https://app.example/api/auth/oidc/callback")
	t.Setenv("CPA_OIDC_ALLOW_SIGNUP", "true")
	t.Setenv("CPA_OIDC_ALLOWED_GROUPS", "users,admins")
	t.Setenv("CPA_OIDC_GROUPS_CLAIM", "urn:test:project:roles")
	t.Setenv("CPA_OIDC_ADMIN_GROUPS", "admins")
	app, err := NewWithOptions(t.Context(), NewOptions{Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	h := app.Routes()
	call := func(method, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/auth/"+path, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"setup", "login"} {
		if w := call("POST", path); w.Code != 403 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	login := func(group string, badNonce bool, want string) *httptest.ResponseRecorder {
		t.Helper()
		start := call("GET", "oidc/login?redirect=%2Faccount%2Fkeys")
		u, e := start.Result().Location()
		if e != nil {
			t.Fatal(start.Body.String(), e)
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			t.Fatal(q)
		}
		nonce := q.Get("nonce")
		if badNonce {
			nonce = "wrong"
		}
		code := url.Values{"nonce": {nonce}, "challenge": {q.Get("code_challenge")}, "group": {group}}.Encode()
		path := "oidc/callback?state=" + q.Get("state") + "&code=" + url.QueryEscape(code)
		cookie := start.Result().Cookies()[0]
		if !cookie.Secure || !cookie.HttpOnly {
			t.Fatal("insecure transaction cookie")
		}
		if call("GET", path).Header().Get("Location") != "/login?error=session" {
			t.Fatal("missing browser binding")
		}
		result := call("GET", path, cookie)
		if got := result.Header().Get("Location"); got != want {
			t.Fatalf("location=%s want %s: %s", got, want, result.Body.String())
		}
		if call("GET", path, cookie).Header().Get("Location") != "/login?error=session" {
			t.Fatal("replay accepted")
		}
		return result
	}
	login("users", false, "/login?error=denied")
	login("admins", true, "/login?error=provider")
	login("other", false, "/login?error=denied")
	profileMode.Store(1)
	login("admins", false, "/login?error=denied")
	profileMode.Store(0)
	session := login("admins", false, "/account/keys").Result().Cookies()[0]
	if !session.Secure || session.MaxAge != 28800 {
		t.Fatal("incorrect SSO cookie")
	}
	me := call("GET", "me", session)
	if !strings.Contains(me.Body.String(), `"is_admin":true`) || !strings.Contains(me.Body.String(), `"auth_method":"oidc"`) {
		t.Fatal(me.Body.String())
	}
	if !strings.Contains(me.Body.String(), `"profile_username":"from-info"`) || !strings.Contains(me.Body.String(), `"profile_email":"test@example.org"`) {
		t.Fatal(me.Body.String())
	}
	profileMode.Store(2)
	login("admins", false, "/account/keys")
	if !strings.Contains(call("GET", "me", session).Body.String(), `"profile_username":"alice"`) {
		t.Fatal("ID token fallback failed")
	}
	profileMode.Store(3)
	login("users", false, "/account/keys")
	updated := call("GET", "me", session).Body.String()
	if !strings.Contains(updated, `"profile_username":"updated"`) || !strings.Contains(updated, `"username":"updated"`) || !strings.Contains(updated, `"profile_name":"Profile Name"`) {
		t.Fatal(updated)
	}
	if !strings.Contains(call("GET", "me", session).Body.String(), `"is_admin":false`) {
		t.Fatal("admin role not removed")
	}
	if _, err := app.db.Exec(`UPDATE users SET disabled_at=CURRENT_TIMESTAMP`); err != nil {
		t.Fatal(err)
	}
	if call("GET", "me", session).Code != 401 {
		t.Fatal("disabled session accepted")
	}
	login("admins", false, "/login?error=denied")
}

func TestOIDCLinking(t *testing.T) {
	t.Setenv("CPA_HELPER_DATA_DIR", t.TempDir())
	app, err := NewWithOptions(t.Context(), NewOptions{Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.sso.Config = oidc.Config{Mode: "mixed", Issuer: "https://example.org", AllowSignup: true}
	ctx := t.Context()
	uid := seedQuotaTestUser(t, app, "alice")
	x := oidc.Identity{Username: "alice", Subject: "123"}
	if _, _, err := app.resolveExternal(ctx, x, 0); err != errCollision {
		t.Fatal("must not match by username", err)
	}
	id, link, err := app.resolveExternal(ctx, x, uid)
	if err != nil || id != uid {
		t.Fatal(id, err)
	}
	x.Username = "renamed"
	id, again, err := app.resolveExternal(ctx, x, 0)
	if err != nil || id != uid || again != link {
		t.Fatal("subject match failed", id, err)
	}
	if _, _, err := app.resolveExternal(ctx, x, uid+1); err != errCollision {
		t.Fatal("duplicate link accepted")
	}
}
func TestOIDCReturnPath(t *testing.T) {
	for _, raw := range []string{"https://host", "//host", "/\\host", "/%2fhost", "/%5Chost", "/api/auth/oidc/login", "/login"} {
		if returnPath(raw) != "/" {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestOIDCProfilePreservesAccounting(t *testing.T) {
	t.Setenv("CPA_HELPER_DATA_DIR", t.TempDir())
	ctx := t.Context()
	app, err := NewWithOptions(ctx, NewOptions{Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.sso.Config = oidc.Config{Mode: "mixed", Issuer: "https://id.example"}
	uid := seedQuotaTestUser(t, app, "admin")
	seedQuotaTestUser(t, app, "taken")
	seedQuotaTestAPIKey(t, app, uid, "sk-profile")
	seedQuotaTestPrice(t, app, "openai", "gpt-quota", 1)
	lifetime := 5.0
	if _, err := app.updateUserQuota(ctx, uid, userQuotaPayload{LifetimeQuotaUSD: &lifetime}); err != nil {
		t.Fatal(err)
	}
	raw := `{"api_key":"sk-profile","provider":"openai","model":"gpt-quota","input_tokens":1000000,"request_id":"before"}`
	if _, created, err := app.saveUsageMessage(ctx, []byte(raw)); err != nil || !created {
		t.Fatal(err)
	}
	x := oidc.Identity{Subject: "stable", Username: "admin", Nickname: "Administrator"}
	if _, _, err := app.resolveExternal(ctx, x, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := app.db.Exec(`UPDATE user_identities SET profile_username='alice',profile_name='Alice Example'`); err != nil {
		t.Fatal(err)
	}
	if err := app.syncStoredProfiles(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(name string) {
		t.Helper()
		user, err := app.getUser(ctx, uid)
		if err != nil {
			t.Fatal(err)
		}
		if user.Username != name || user.Nickname != "Alice Example" || user.QuotaLifetimeUSD == nil || *user.QuotaLifetimeUSD != 4 {
			t.Fatalf("unexpected user %s / %s or balance", user.Username, user.Nickname)
		}
		owner, _, err := app.usageOwnerSnapshot(ctx, hashAPIKey("sk-profile"))
		if err != nil || owner == nil || *owner != name {
			t.Fatal("key lost", err)
		}
		var n int
		if err := app.db.QueryRow(`SELECT COUNT(*) FROM usage_records r JOIN user_quota_charges c ON c.usage_record_id=r.id WHERE c.user_id=? AND c.usage_username=? AND r.usage_username=?`, uid, name, name).Scan(&n); err != nil || n != 1 {
			t.Fatal("incorrect accounting", n, err)
		}
	}
	check("alice")
	x.Username = "renamed"
	x.Nickname = ""
	if _, _, err := app.resolveExternal(ctx, x, 0); err != nil {
		t.Fatal(err)
	}
	check("renamed")
	x.Username = "taken"
	x.Nickname = "Wrong"
	if _, _, err := app.resolveExternal(ctx, x, 0); err != errCollision {
		t.Fatal("collision not rejected", err)
	}
	if _, err := app.updateUser(ctx, uid, userPayload{Username: "renamed", Nickname: "Override"}); err == nil {
		t.Fatal("manual profile change accepted")
	}
	if _, created, err := app.saveUsageMessage(ctx, []byte(raw)); err != nil || created {
		t.Fatal("duplicate record after rename", err)
	}
	check("renamed")
}
