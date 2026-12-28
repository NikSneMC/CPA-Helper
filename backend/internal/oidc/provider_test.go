package oidc

import (
	"os"
	"testing"
	"time"
)

func TestConfiguration(t *testing.T) {
	t.Setenv("CPA_AUTH_MODE", "local")
	if c, err := Load(); err != nil || c.Mode != "local" || c.Issuer != "" {
		t.Fatal("local mode must not require OIDC")
	}
	t.Setenv("CPA_AUTH_MODE", "mixed")
	t.Setenv("CPA_OIDC_ISSUER", "https://id.example")
	t.Setenv("CPA_OIDC_REDIRECT_URL", "https://app.example/api/auth/oidc/callback")
	t.Setenv("CPA_OIDC_CLIENT_ID", "app")
	t.Setenv("CPA_OIDC_CLIENT_SECRET", "fallback")
	dir := t.TempDir()
	idPath := dir + "/client-id"
	if err := os.WriteFile(idPath, []byte("file-id\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CPA_OIDC_CLIENT_ID_FILE", idPath)
	path := dir + "/secret"
	if err := os.WriteFile(path, []byte("file-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CPA_OIDC_CLIENT_SECRET_FILE", path)
	t.Setenv("CPA_OIDC_ADMIN_SUBJECTS", "123, 456")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.Secure || !c.Managed || c.AllowSignup || c.LocalAdmin || c.ClientID != "file-id" || c.Secret != "file-secret" || c.AdminSubjects[1] != "456" || c.Lifetime != 8*time.Hour {
		t.Fatal("unexpected defaults or file precedence")
	}
	for key, value := range map[string]string{"CPA_AUTH_MODE": "typo", "CPA_OIDC_CLIENT_ID_FILE": idPath + ".missing", "CPA_OIDC_CLIENT_SECRET_FILE": path + ".missing", "CPA_OIDC_SESSION_MAX_AGE": "0s", "CPA_OIDC_SCOPES": "profile", "CPA_OIDC_ALLOWED_GROUPS": ",", "CPA_OIDC_ALLOW_SIGNUP": "sometimes", "CPA_OIDC_ISSUER": "http://id.example", "CPA_OIDC_REDIRECT_URL": "https://app.example/other"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := Load(); err == nil {
				t.Fatal("accepted invalid setting")
			}
		})
	}
}

func TestGroupClaimShapes(t *testing.T) {
	extract := func(claims map[string]any, key string) []string {
		var groups []string
		switch values := claims[key].(type) {
		case []any:
			for _, v := range values {
				if s, ok := v.(string); ok {
					groups = append(groups, s)
				}
			}
		case map[string]any:
			for k := range values {
				groups = append(groups, k)
			}
		}
		return groups
	}
	array := extract(map[string]any{"groups": []any{"a", "b", 3}}, "groups")
	if len(array) != 2 || array[0] != "a" {
		t.Fatal(array)
	}
	roles := extract(map[string]any{"roles": map[string]any{"cpa-admins": map[string]any{"org": "x"}, "cpa-users": nil}}, "roles")
	if len(roles) != 2 || roles[0] != "cpa-admins" && roles[1] != "cpa-admins" {
		t.Fatal(roles)
	}
}
