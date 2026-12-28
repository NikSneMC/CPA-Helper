package app

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type proxyOverrides struct {
	baseURL, modelURL, key string
	enabled                *bool
}

func loadProxyOverrides() (proxyOverrides, error) {
	var o proxyOverrides
	for name, dest := range map[string]*string{"CPA_HELPER_CLIPROXY_URL": &o.baseURL, "CPA_HELPER_MODEL_REQUEST_URL": &o.modelURL} {
		raw, ok := os.LookupEnv(name)
		if !ok {
			continue
		}
		value := strings.TrimRight(strings.TrimSpace(raw), "/")
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return o, fmt.Errorf("%s must be an HTTP(S) base URL without credentials, query or fragment", name)
		}
		*dest = value
	}
	key, provided := os.LookupEnv("CPA_HELPER_MANAGEMENT_KEY")
	if path, ok := os.LookupEnv("CPA_HELPER_MANAGEMENT_KEY_FILE"); ok {
		data, err := os.ReadFile(path)
		if err != nil {
			return o, fmt.Errorf("CPA_HELPER_MANAGEMENT_KEY_FILE: %w", err)
		}
		key, provided = string(data), true
	}
	if provided {
		o.key = strings.TrimSpace(key)
		if o.key == "" || strings.ContainsAny(o.key, "\r\n") {
			return o, errors.New("CLIProxyAPI management key must be a non-empty single line")
		}
		if o.baseURL == "" {
			return o, errors.New("set CPA_HELPER_CLIPROXY_URL when supplying a management key to pin its destination")
		}
	}
	if raw, ok := os.LookupEnv("CPA_HELPER_COLLECTOR_ENABLED"); ok {
		enabled, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return o, errors.New("invalid CPA_HELPER_COLLECTOR_ENABLED")
		}
		o.enabled = &enabled
	}
	return o, nil
}

func (o proxyOverrides) apply(cfg *AppConfig) {
	if o.baseURL != "" {
		cfg.Collector.CLIProxyURL = o.baseURL
	}
	if o.modelURL != "" {
		cfg.ModelRequestURL = o.modelURL
	}
	if o.key != "" {
		cfg.Collector.ManagementKey = o.key
	}
	if o.enabled != nil {
		cfg.Collector.Enabled = *o.enabled
	}
}

// A nil SQL parameter preserves the stored value via COALESCE, including on keeper saves.
func storedSetting(managed bool, value any) any {
	if managed {
		return nil
	}
	return value
}
