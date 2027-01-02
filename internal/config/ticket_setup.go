package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// TicketFilename is the saved setup of kai ticket in the current directory.
const TicketFilename = ".kai-ticket.json"

// TicketSetup is a saved setup. It has no free text and no secret: never a key,
// a token, a tenant ID, a DSN, a path of the base URL, a question or a row.
type TicketSetup struct {
	Version           int      `json:"version"`
	APIOrigin         string   `json:"apiOrigin"`
	APIPathSHA256     string   `json:"apiPathSha256,omitempty"`
	SourceID          string   `json:"sourceId"`
	Dialect           string   `json:"dialect"`
	TenantCol         string   `json:"tenantCol"`
	TenantType        string   `json:"tenantType"`
	Tables            []string `json:"tables"`
	SharedTables      []string `json:"sharedTables"`
	RLSSetting        string   `json:"rlsSetting,omitempty"`
	SchemaFingerprint string   `json:"schemaFingerprint"`
	PolicyRevision    int64    `json:"policyRevision"`

	// ColumnFacts is what the server answered to the last upload of kai that had
	// column facts: stored or not_stored. It is absent after an upload without them.
	ColumnFacts string `json:"columnFacts,omitempty"`
}

// TicketFile is a setup together with the bytes that the trust record names.
type TicketFile struct {
	TicketSetup
	data []byte
}

// ErrTicketNotSynced reports a setup that is in its file but may not survive a
// crash.
var ErrTicketNotSynced = errors.New("the setup file was replaced, but its directory could not be synced")

const maxTicketFile = 64 << 10

var (
	ticketMembers    = strings.Fields("version apiOrigin apiPathSha256 sourceId dialect tenantCol tenantType tables sharedTables rlsSetting schemaFingerprint policyRevision columnFacts")
	secretLikeMember = regexp.MustCompile(`(?i)pass|pwd|secret|token|dsn|key|credential|connection|rows`)

	ticketUUID       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	ticketIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	ticketSetting    = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$`)
	ticketDigest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidTicketIdentifier is the grammar that a tenant policy has for a column
// and for each part of a table name.
func ValidTicketIdentifier(name string) bool { return ticketIdentifier.MatchString(name) }

// ValidTicketTable reports whether name is schema.table in that grammar.
func ValidTicketTable(name string) bool {
	schema, table, ok := strings.Cut(name, ".")
	return ok && ValidTicketIdentifier(schema) && ValidTicketIdentifier(table)
}

// ValidTicketSetting is the grammar of a session setting for row-level security.
func ValidTicketSetting(name string) bool { return ticketSetting.MatchString(name) }

// TicketEndpoint splits a base URL into the origin, which kai ticket prints and
// saves, and the escaped path, which can hold a secret.
func TicketEndpoint(base string) (origin, path string, err error) {
	u, err := url.Parse(base)
	if err != nil || !ValidBaseURL(base) {
		return "", "", ErrBaseURL
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), strings.TrimRight(u.EscapedPath(), "/"), nil
}

// TicketPathDigest is how a setup names a path. It is empty for no path.
func TicketPathDigest(path string) string {
	if path == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])
}

func ticketTrustDigest(data []byte) string {
	sum := sha256.Sum256(append([]byte("kai-ticket-trust-v1\x00"), data...))
	return hex.EncodeToString(sum[:])
}

// parseTicketSetup accepts a closed set of members, each with its own grammar.
func parseTicketSetup(data []byte) (*TicketFile, error) {
	if len(data) > maxTicketFile {
		return nil, errors.New("it is larger than 64 KiB")
	}
	var members map[string]json.RawMessage
	if !strictjson.Check(data, nil, nil) || json.Unmarshal(data, &members) != nil {
		return nil, errors.New("it is not one valid JSON object without duplicate members")
	}
	for name := range members {
		switch {
		case slices.Contains(ticketMembers, name):
		case secretLikeMember.MatchString(name):
			return nil, fmt.Errorf("refusing a config with the secret-like member %.64s", name)
		default:
			return nil, fmt.Errorf("it has the unknown member %.64s", name)
		}
	}
	f := &TicketFile{data: bytes.Clone(data)}
	if json.Unmarshal(data, &f.TicketSetup) != nil {
		return nil, errors.New("a member has the wrong type")
	}
	origin, path, err := TicketEndpoint(f.APIOrigin)
	unknownTable := func(name string) bool { return !ValidTicketTable(name) }
	for _, rule := range []struct {
		member string
		ok     bool
	}{
		{"version", f.Version == 1},
		{"apiOrigin", err == nil && path == "" && origin == f.APIOrigin},
		{"apiPathSha256", members["apiPathSha256"] == nil || ticketDigest.MatchString(f.APIPathSHA256)},
		{"sourceId", ticketUUID.MatchString(f.SourceID)},
		{"dialect", f.Dialect == "postgres" || f.Dialect == "mysql"},
		{"tenantCol", ValidTicketIdentifier(f.TenantCol)},
		{"tenantType", f.TenantType == "text" || f.TenantType == "uuid" || f.TenantType == "int64"},
		{"tables", len(f.Tables) > 0 && !slices.ContainsFunc(f.Tables, unknownTable) && !repeats(f.Tables)},
		{"sharedTables", f.SharedTables != nil && !repeats(f.SharedTables) &&
			!slices.ContainsFunc(f.SharedTables, func(name string) bool { return !slices.Contains(f.Tables, name) })},
		{"rlsSetting", members["rlsSetting"] == nil || f.Dialect == "postgres" && ValidTicketSetting(f.RLSSetting)},
		{"schemaFingerprint", ticketDigest.MatchString(f.SchemaFingerprint)},
		{"policyRevision", f.PolicyRevision >= 1},
		{"columnFacts", members["columnFacts"] == nil || f.ColumnFacts == "stored" || f.ColumnFacts == "not_stored"},
	} {
		if !rule.ok {
			return nil, errors.New("the member " + rule.member + " is missing or not valid")
		}
	}
	return f, nil
}

func repeats(names []string) bool {
	sorted := slices.Sorted(slices.Values(names))
	return len(slices.Compact(sorted)) != len(names)
}

func (s TicketSetup) encode() ([]byte, error) {
	if s.SharedTables == nil {
		s.SharedTables = []string{}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if _, err := parseTicketSetup(data); err != nil {
		return nil, fmt.Errorf("the setup is not valid: %w", err)
	}
	return data, nil
}
