// Package config owns the per-user kai profile file.
package config

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type Profile struct {
	APIKey  string `json:"api_key"`
	BaseURL string `json:"base_url,omitempty"`
}

type Config struct {
	ActiveProfile string             `json:"active_profile,omitempty"`
	Profiles      map[string]Profile `json:"profiles"`
	path          string
	mu            sync.Mutex
}

// NameForUpdate selects a local login or logout destination without resolving
// a saved credential or an API endpoint.
func (c *Config) NameForUpdate(name string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return first(name, os.Getenv("KAIZEN_PROFILE"), c.ActiveProfile, "default")
}

// Resolve keeps a saved credential on its own endpoint unless explicitly overridden.
func (c *Config) Resolve(name string, flags Profile) (string, Profile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	explicit := name != ""
	selected := first(name, os.Getenv("KAIZEN_PROFILE"))
	name = first(selected, c.ActiveProfile, "default")
	saved, exists := c.Profiles[name]
	if selected != "" && !exists {
		return "", Profile{}, fmt.Errorf("unknown profile %q", name)
	}
	key := first(flags.APIKey, os.Getenv("KAIZEN_API_KEY"))
	base := os.Getenv("KAIZEN_API_BASE_URL")
	if flags.BaseURL != "" {
		base = flags.BaseURL
	}
	if base != "" && !validBaseURL(base) {
		return "", Profile{}, ErrBaseURL
	}
	if explicit || key == "" && saved.APIKey != "" {
		key = first(flags.APIKey, saved.APIKey, key)
		if flags.BaseURL == "" {
			base = saved.BaseURL
			if base != "" && !validBaseURL(base) {
				return "", Profile{}, ErrBaseURL
			}
		}
	}
	if IsDatabaseDSN(key) {
		return "", Profile{}, ErrDatabaseDSN
	}
	return name, Profile{APIKey: key, BaseURL: strings.TrimRight(base, "/")}, nil
}

var ErrBaseURL = errors.New("base URL must use HTTPS (HTTP only for localhost, 127.0.0.1 or [::1]) without credentials, query or fragment")

func validBaseURL(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(base, "?# \t\r\n") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	host := strings.TrimSuffix(u.Host, ":"+u.Port())
	if strings.ContainsAny(host, "[]:") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() || host != "["+u.Hostname()+"]" {
			return false
		}
	}
	return u.Scheme == "https" || u.Scheme == "http" && (strings.ToLower(host) == "localhost" || host == "127.0.0.1" || host == "[::1]")
}

func first(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// The Go MySQL DSN grammar always includes a slash before the database,
// even with no network or a custom network. Issued API keys have no slash.
var databaseDSN = regexp.MustCompile(`(?i)/|@(?:tcp[46]?|unix)\(|(?:password|passwd|\bpass|\bpwd)\s*=`)

var ErrDatabaseDSN = errors.New("API key cannot be a database DSN")

func IsDatabaseDSN(key string) bool { return databaseDSN.MatchString(key) }

func (c *Config) Login(ctx context.Context, name string, p Profile) error {
	if IsDatabaseDSN(p.APIKey) {
		return ErrDatabaseDSN
	}
	if p.APIKey == "" || strings.ContainsAny(p.APIKey, " \t\r\n") {
		return errors.New("provide a nonempty API key via --api-key-stdin or KAIZEN_API_KEY")
	}
	if p.BaseURL != "" && !validBaseURL(p.BaseURL) {
		return ErrBaseURL
	}
	p.BaseURL = strings.TrimRight(p.BaseURL, "/")
	return c.update(ctx, name, &p)
}

var ErrProfileNotFound = errors.New("profile has no saved credentials")

func (c *Config) Logout(ctx context.Context, name string) error {
	return c.update(ctx, name, nil)
}
