package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	core "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Config struct {
	Mode, Issuer, ClientID, Secret, Redirect, DisplayName  string
	Username, Nickname, Groups                             string
	Scopes, AllowedGroups, AdminGroups, AdminSubjects      []string
	AutoRedirect, AllowSignup, LocalAdmin, Managed, Secure bool
	Lifetime                                               time.Duration
}

func Load() (Config, error) {
	c := Config{Mode: os.Getenv("CPA_AUTH_MODE")}
	if c.Mode == "" {
		c.Mode = "local"
	}
	if c.Mode == "local" {
		return c, nil
	}
	if c.Mode != "mixed" && c.Mode != "oidc" {
		return c, errors.New("invalid CPA_AUTH_MODE")
	}
	var err error
	get := func(key, fallback string) string {
		v := strings.TrimSpace(os.Getenv("CPA_OIDC_" + key))
		if v == "" {
			return fallback
		}
		return v
	}
	flag := func(key string) bool {
		v, e := strconv.ParseBool(get(key, "false"))
		if e != nil {
			err = fmt.Errorf("invalid CPA_OIDC_%s", key)
		}
		return v
	}
	list := func(key, fallback string) []string {
		raw := get(key, fallback)
		if raw == "" {
			return nil
		}
		values := strings.Split(raw, ",")
		for i, v := range values {
			values[i] = strings.TrimSpace(v)
			if values[i] == "" {
				err = fmt.Errorf("empty item in CPA_OIDC_%s", key)
			}
		}
		return values
	}
	c.Issuer = get("ISSUER", "")
	c.Redirect = get("REDIRECT_URL", "")
	credential := func(key string) (string, error) {
		path := get(key+"_FILE", "")
		if path == "" {
			return get(key, ""), nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("CPA_OIDC_%s_FILE: %w", key, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	c.ClientID, err = credential("CLIENT_ID")
	if err != nil {
		return c, err
	}
	c.Secret, err = credential("CLIENT_SECRET")
	if err != nil {
		return c, err
	}
	if c.ClientID == "" || c.Secret == "" || !validURL(c.Issuer) || !validURL(c.Redirect) {
		return c, errors.New("OIDC requires client ID, secret, HTTPS issuer and callback (HTTP allowed on loopback)")
	}
	u, _ := url.Parse(c.Redirect)
	if u.Path != "/api/auth/oidc/callback" {
		return c, errors.New("OIDC redirect URL must use /api/auth/oidc/callback")
	}
	c.Secure = u.Scheme == "https"
	c.DisplayName = get("DISPLAY_NAME", "SSO")
	c.Username = get("USERNAME_CLAIM", "preferred_username")
	c.Nickname = get("NICKNAME_CLAIM", "name")
	c.Groups = get("GROUPS_CLAIM", "groups")
	c.Scopes = list("SCOPES", "openid,profile,email")
	c.AllowedGroups = list("ALLOWED_GROUPS", "")
	c.AdminGroups = list("ADMIN_GROUPS", "")
	c.AdminSubjects = list("ADMIN_SUBJECTS", "")
	if !slices.Contains(c.Scopes, "openid") {
		return c, errors.New("OIDC scopes must include openid")
	}
	c.AutoRedirect = flag("AUTO_REDIRECT")
	c.AllowSignup = flag("ALLOW_SIGNUP")
	c.LocalAdmin = flag("ALLOW_LOCAL_ADMIN_LOGIN")
	if err != nil {
		return c, err
	}
	policy := len(c.AdminGroups)+len(c.AdminSubjects) > 0
	switch get("ROLE_SOURCE", "auto") {
	case "auto":
		c.Managed = policy
	case "oidc":
		c.Managed = true
	case "local":
	default:
		return c, errors.New("invalid OIDC role source")
	}
	if c.Managed && !policy {
		return c, errors.New("OIDC role management requires admin groups or subjects")
	}
	c.Lifetime, err = time.ParseDuration(get("SESSION_MAX_AGE", "8h"))
	if err != nil || c.Lifetime < time.Second {
		return c, errors.New("invalid OIDC session lifetime")
	}
	return c, nil
}

func validURL(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
}

type Provider struct {
	Config
	mu        sync.Mutex
	oauth     *oauth2.Config
	verifier  *core.IDTokenVerifier
	discovery *core.Provider
}

// Discover lazily so an IdP outage cannot prevent local recovery or startup.
func (p *Provider) Start(ctx context.Context, state, nonce, verifier string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.oauth == nil {
		ctx = core.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second})
		provider, err := core.NewProvider(ctx, p.Issuer)
		if err != nil {
			return "", err
		}
		ep := provider.Endpoint()
		endpoints := []string{ep.AuthURL, ep.TokenURL}
		if info := provider.UserInfoEndpoint(); info != "" {
			endpoints = append(endpoints, info)
		}
		for _, raw := range endpoints {
			endpoint, e := url.Parse(raw)
			if e != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" || (endpoint.Scheme != "https" && !(strings.HasPrefix(p.Issuer, "http://") && validURL(raw))) {
				return "", errors.New("invalid OIDC endpoint")
			}
		}
		p.discovery = provider
		p.oauth = &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.Secret, Endpoint: ep, RedirectURL: p.Redirect, Scopes: p.Scopes}
		p.verifier = provider.Verifier(&core.Config{ClientID: p.ClientID})
	}
	return p.oauth.AuthCodeURL(state, core.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

type Identity struct {
	Subject, Username, Nickname, Email string
	Admin                              bool
}

var ErrDenied = errors.New("OIDC access denied")

func (p *Provider) Finish(ctx context.Context, code, nonce, verifier string) (Identity, error) {
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Identity{}, err
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := p.verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != nonce || id.Subject == "" {
		return Identity{}, errors.New("invalid ID token")
	}
	var claims map[string]any
	if err := id.Claims(&claims); err != nil {
		return Identity{}, err
	}
	str := func(k string) string { v, _ := claims[k].(string); return strings.TrimSpace(v) }
	if (len(id.Audience) > 1 || claims["azp"] != nil) && str("azp") != p.ClientID {
		return Identity{}, ErrDenied
	}
	// Accept both ["a","b"] and provider-specific maps like
	// ZITADEL's {"a": {"org": "..."}, "b": {...}} project role claims.
	var groups []string
	switch values := claims[p.Groups].(type) {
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
		slices.Sort(groups)
	}
	matches := func(want []string) bool {
		for _, g := range want {
			if slices.Contains(groups, g) {
				return true
			}
		}
		return false
	}
	if len(p.AllowedGroups) > 0 && !matches(p.AllowedGroups) {
		return Identity{}, ErrDenied
	}
	// UserInfo can refresh profile data, but never override authorization claims.
	var profile map[string]any
	if p.discovery.UserInfoEndpoint() != "" {
		client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		info, err := p.discovery.UserInfo(core.ClientContext(ctx, client), oauth2.StaticTokenSource(token))
		if err == nil {
			if info.Subject != id.Subject {
				return Identity{}, ErrDenied
			}
			if err := info.Claims(&profile); err != nil {
				return Identity{}, err
			}
		}
	}
	field := func(key string) string {
		if v, ok := profile[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return str(key)
	}
	return Identity{Subject: id.Subject, Username: field(p.Username), Nickname: field(p.Nickname), Email: field("email"), Admin: matches(p.AdminGroups) || slices.Contains(p.AdminSubjects, id.Subject)}, nil
}
