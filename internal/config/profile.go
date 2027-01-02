// Package config owns the per-user kai profile file.
package config

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

type Profile struct {
	APIKey  string `json:"api_key"`
	BaseURL string `json:"base_url,omitempty"`
}

type Config struct {
	ActiveProfile string             `json:"active_profile,omitempty"`
	Profiles      map[string]Profile `json:"profiles"`
	path          string
	data          []byte // the file that Profiles was read from
	mu            sync.Mutex
}

// NameForUpdate selects a local login or logout destination without resolving
// a saved credential or an API endpoint. inherited reports that neither name nor
// KAIZEN_PROFILE chose it, so that the file did.
func (c *Config) NameForUpdate(name string) (selected string, inherited bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if selected = first(name, os.Getenv("KAIZEN_PROFILE")); selected != "" {
		return selected, false
	}
	return first(c.ActiveProfile, "default"), true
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
	base, err := normalizeOptional(cmp.Or(flags.BaseURL, os.Getenv("KAIZEN_API_BASE_URL")))
	if err != nil {
		return "", Profile{}, err
	}
	if explicit || key == "" && saved.APIKey != "" {
		key = first(flags.APIKey, saved.APIKey, key)
		if flags.BaseURL == "" {
			if base, err = normalizeOptional(saved.BaseURL); err != nil {
				return "", Profile{}, err
			}
		}
	}
	if IsDatabaseDSN(key) {
		return "", Profile{}, ErrDatabaseDSN
	}
	return name, Profile{APIKey: key, BaseURL: base}, nil
}

// Path is the file that holds the profiles.
func (c *Config) Path() string { return c.path }

// DefaultBaseURL is the endpoint of a profile that has none. The SDK has the
// same default.
const DefaultBaseURL = "https://api.kaizenaisystems.com"

var ErrBaseURL = errors.New("base URL must use HTTPS (HTTP only for localhost, 127.0.0.1 or [::1]) without credentials, query or fragment")

// ScanBaseURL is the endpoint of kai scan, which has no profile: the flag, else
// KAIZEN_API_BASE_URL, else the default. It opens no file.
func ScanBaseURL(flag string) (string, error) {
	return normalize(cmp.Or(flag, os.Getenv("KAIZEN_API_BASE_URL"), DefaultBaseURL))
}

// ValidBaseURL reports whether a base URL fits ErrBaseURL.
func ValidBaseURL(base string) bool {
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

var errBaseURLEncoding = errors.New("base URL must be valid UTF-8")

// NormalizeBaseURL checks a base URL and gives the one form in which it is
// used, shown and saved. The result holds no credentials, query, fragment,
// ASCII white space or ASCII control character. It is UTF-8, so the profile file
// gives it back unchanged: JSON has no other bytes, and encoding/json replaces
// them, which would save another endpoint than the one that was checked.
func NormalizeBaseURL(base string) (string, error) {
	if !utf8.ValidString(base) {
		return "", errBaseURLEncoding
	}
	return normalize(base)
}

func normalize(base string) (string, error) {
	if !ValidBaseURL(base) {
		return "", ErrBaseURL
	}
	return strings.TrimRight(base, "/"), nil
}

// normalizeOptional is for Resolve and Login. It leaves out the check for a base
// URL that was not given, and takes every byte that they have always taken.
func normalizeOptional(base string) (string, error) {
	if base == "" {
		return "", nil
	}
	return normalize(base)
}

// damagedText reports a JSON string that encoding/json changes in silence. It
// reads bytes that are not UTF-8 and broken escapes as U+FFFD.
type damagedText bool

func (d *damagedText) UnmarshalJSON(raw []byte) error {
	if string(raw) != "null" { // which leaves a string as it was
		*d = damagedText(!strictjson.Check(raw, nil, nil))
	}
	return nil
}

// damagedFile has the members of the profile file that an interactive login takes
// from it. encoding/json treats a repeated member and a null here as in Config.
type damagedFile struct {
	ActiveProfile damagedText `json:"active_profile"`
	Profiles      map[string]struct {
		BaseURL damagedText `json:"base_url"`
	} `json:"profiles"`
}

// damaged reads the file that Profiles was read from. The caller holds c.mu.
func (c *Config) damaged() (file damagedFile, err error) {
	if c.data != nil {
		err = json.Unmarshal(c.data, &file)
	}
	return file, err
}

// ActiveProfileDamaged reports that the active profile has another name in the
// file than in ActiveProfile, where it can be that of another profile.
func (c *Config) ActiveProfileDamaged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	file, err := c.damaged()
	return err != nil || bool(file.ActiveProfile)
}

// LoginEndpoint gives the endpoint that an interactive login checks a key with:
// given, or else the one that the profile has. It refuses a saved base URL that
// is another one in the file than in Profiles.
func (c *Config) LoginEndpoint(name, given string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if given == "" {
		if file, err := c.damaged(); err != nil || bool(file.Profiles[name].BaseURL) {
			return "", errBaseURLEncoding
		}
	}
	return NormalizeBaseURL(cmp.Or(given, c.Profiles[name].BaseURL, DefaultBaseURL))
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
	return c.login(ctx, name, p, nil)
}

// ErrProfileChanged reports that a profile no longer has the endpoint that its
// new key was checked with, or that the file no longer gives its name intact.
var ErrProfileChanged = errors.New("the profile changed while the key was being checked")

// LoginChecked saves p only for the endpoint checked, a normalized base URL.
// It compares under the file lock, because another process can change the
// profile while the key is being checked. A base URL that the profile has already
// is saved in its normalized form, the one that was checked. inherited is that of
// NameForUpdate: a name from the file must not be damaged in it. replaced is the
// key that the profile had before.
func (c *Config) LoginChecked(ctx context.Context, name string, inherited bool, p Profile, checked string) (replaced string, err error) {
	err = c.login(ctx, name, p, func(fresh *Config, next *Profile) error {
		if inherited && fresh.ActiveProfileDamaged() {
			return ErrProfileChanged
		}
		base, err := fresh.LoginEndpoint(name, p.BaseURL)
		if err != nil || base != checked {
			return ErrProfileChanged
		}
		if next.BaseURL != "" {
			next.BaseURL = base
		}
		replaced = fresh.Profiles[name].APIKey
		return nil
	})
	return replaced, err
}

func (c *Config) login(ctx context.Context, name string, p Profile, check func(fresh *Config, next *Profile) error) error {
	if IsDatabaseDSN(p.APIKey) {
		return ErrDatabaseDSN
	}
	if p.APIKey == "" || strings.ContainsAny(p.APIKey, " \t\r\n") {
		return errors.New("provide a nonempty API key via --api-key-stdin or KAIZEN_API_KEY")
	}
	base, err := normalizeOptional(p.BaseURL)
	if err != nil {
		return err
	}
	p.BaseURL = base
	return c.update(ctx, name, &p, check)
}

// ErrNotSynced reports a save that took effect but may not survive a crash.
var ErrNotSynced = errors.New("the profile file was replaced, but its directory could not be synced")

var ErrProfileNotFound = errors.New("profile has no saved credentials")

func (c *Config) Logout(ctx context.Context, name string) error {
	return c.update(ctx, name, nil, nil)
}
