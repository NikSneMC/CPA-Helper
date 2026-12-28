package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProxyEnvironment(t *testing.T) {
	ctx := t.Context()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0/management/usage-queue" || r.Header.Get("X-Management-Key") != "file-key" {
			t.Error("unexpected upstream request")
			w.WriteHeader(403)
			return
		}
		writeJSON(w, 200, []string{"event"})
	}))
	defer remote.Close()
	dir := t.TempDir()
	t.Setenv("CPA_HELPER_DATA_DIR", dir)
	t.Setenv("CPA_HELPER_CLIPROXY_URL", remote.URL+"/")
	t.Setenv("CPA_HELPER_MODEL_REQUEST_URL", "https://models.example/")
	t.Setenv("CPA_HELPER_MANAGEMENT_KEY", "inline-key")
	t.Setenv("CPA_HELPER_COLLECTOR_ENABLED", "false")
	if o, err := loadProxyOverrides(); err != nil || o.key != "inline-key" {
		t.Fatal("inline key failed", err)
	}
	path := dir + "/key"
	if err := os.WriteFile(path, []byte("file-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CPA_HELPER_MANAGEMENT_KEY_FILE", path)
	app, err := NewWithOptions(ctx, NewOptions{Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if _, err := app.db.Exec(`UPDATE app_settings SET collector_enabled=1,cliaproxy_url='https://stored.example',management_key='stored-key',model_request_url='https://old.example'`); err != nil {
		t.Fatal(err)
	}
	cfg, err := app.loadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Collector.Enabled || cfg.Collector.CLIProxyURL != remote.URL || cfg.ModelRequestURL != "https://models.example" {
		t.Fatal("override not applied")
	}
	events, err := consumeHTTPUsageQueue(ctx, cfg.Collector)
	if err != nil || len(events) != 1 {
		t.Fatal("queue request failed", err)
	}
	h := app.Routes()
	setup := httptest.NewRecorder()
	h.ServeHTTP(setup, httptest.NewRequest("POST", "/api/auth/setup", strings.NewReader(`{"username":"admin","nickname":"test","password":"test-password"}`)))
	if setup.Code != 200 {
		t.Fatal(setup.Body.String())
	}
	request := func(method, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/settings", strings.NewReader(body))
		r.AddCookie(setup.Result().Cookies()[0])
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d want %d", w.Code, want)
		}
		if strings.Contains(w.Body.String(), "-key") {
			t.Fatal("exposed key")
		}
		if want == 200 {
			var value struct {
				Managed map[string]bool `json:"managed"`
				KeySet  bool            `json:"management_key_set"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil || !value.KeySet || !value.Managed["management_key"] || !value.Managed["collector_enabled"] {
				t.Fatal("missing managed flags", err)
			}
		}
	}
	request("GET", "", 200)
	for _, body := range []string{`{"cliaproxy_url":"https://other.example"}`, `{"management_key":"override"}`, `{"collector_enabled":true}`, `{"model_request_url":"https://other.example"}`} {
		request("PUT", body, 403)
	}
	request("PUT", `{"batch_size":42}`, 200)
	app.proxy = proxyOverrides{}
	stored, err := app.loadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Collector.Enabled || stored.Collector.BatchSize != 42 || stored.Collector.ManagementKey != "stored-key" || stored.Collector.CLIProxyURL != "https://stored.example" || stored.ModelRequestURL != "https://old.example" {
		t.Fatal("saving unrelated settings changed overridden fields")
	}
}

func TestInvalidProxyEnvironment(t *testing.T) {
	t.Setenv("CPA_HELPER_MANAGEMENT_KEY", "key")
	if _, err := loadProxyOverrides(); err == nil {
		t.Fatal("accepted unpinned key")
	}
	t.Setenv("CPA_HELPER_CLIPROXY_URL", "https://proxy.example")
	for name, value := range map[string]string{"CPA_HELPER_MANAGEMENT_KEY_FILE": t.TempDir() + "/missing", "CPA_HELPER_MANAGEMENT_KEY": " ", "CPA_HELPER_CLIPROXY_URL": "invalid", "CPA_HELPER_MODEL_REQUEST_URL": "https://user:pass@example.org", "CPA_HELPER_COLLECTOR_ENABLED": "maybe"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := loadProxyOverrides(); err == nil {
				t.Fatal("invalid setting accepted")
			}
		})
	}
}

func TestManagementKeyRedirect(t *testing.T) {
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed cross-origin management redirect") }))
	defer dst.Close()
	origin := httptest.NewServer(http.RedirectHandler(dst.URL, 302))
	defer origin.Close()
	resp, _, err := doJSON(t.Context(), httpClient(time.Second), "GET", origin.URL, managementHeaders("test"), nil)
	if err != nil || resp.StatusCode != 302 {
		t.Fatal("expected blocked redirect", err)
	}
}
