package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// Suite is tenant-tests.json. It is a file on this machine and the body of no
// route: ProjectVerify and ProjectReplay say what a route gets of it. Its
// statements are test inputs of a verifier, and nothing runs them.
type Suite struct {
	Schema        string                 `json:"schema"`
	Notice        string                 `json:"notice"`
	ScanID        string                 `json:"scanId"`
	GeneratedAt   string                 `json:"generatedAt"`
	Tool          SuiteTool              `json:"tool"`
	Status        string                 `json:"status"`
	NoBindingCode string                 `json:"noBindingCode,omitempty"`
	Runnable      bool                   `json:"runnable"`
	Dialect       string                 `json:"dialect"` // as it was scanned: postgres, mysql or mariadb
	Engine        Engine                 `json:"engine"`
	Corpus        Corpus                 `json:"corpus"`
	Upload        SuiteUpload            `json:"upload"`
	Policy        TenantPolicy           `json:"policy"`
	Tables        []SuiteTable           `json:"tables"`
	Binding       map[string]string      `json:"binding"` // t, parent and child
	Tenants       SuiteTenants           `json:"tenants"`
	Cases         []SuiteCase            `json:"cases"`
	Controls      []SuiteCase            `json:"controls"`
	NonReplayable []SuiteStatement       `json:"nonReplayable"`
	NotRun        []SuiteSkip            `json:"notRun"`
	Observations  map[string]Observation `json:"observations"`
	ContentSHA256 string                 `json:"contentSha256"`
}

type SuiteTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type SuiteUpload struct {
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// TenantPolicy is the policy that a scan assumed, or the one that a source has.
type TenantPolicy struct {
	Mode            string `json:"mode"`
	TenantColumn    string `json:"tenantColumn"`
	TenantValueType string `json:"tenantValueType"`
}

type SuiteTable struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

type SuiteTenants struct {
	Caller    string `json:"caller"`
	Victim    string `json:"victim"`
	Synthetic bool   `json:"synthetic"`
}

// SuiteCase has members of a replay case only. A control has no title.
type SuiteCase struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	SQL    string `json:"sql"`
	Tenant struct {
		TenantValue string `json:"tenantValue"`
	} `json:"tenant"`
	Expect struct {
		Outcome string `json:"outcome"`
	} `json:"expect"`
}

type SuiteStatement struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	SQL   string `json:"sql"`
}

type SuiteSkip struct {
	ID   string `json:"id"`
	Skip string `json:"skip"`
}

// Observation is what the scan saw of a case. It is no member of the case,
// because a replay refuses a case with a member that it does not know.
type Observation struct {
	Verdict string `json:"verdict"`
	Basis   string `json:"basis"`
}

const (
	suiteSchema = "kaizen.tenant_tests/v1"
	suiteNotice = "Test inputs for Kai's verifier. Never run these statements on a database."
	columnScope = "column_scope"
)

// NewSuite writes down a checked answer.
func NewSuite(run Run, p *UploadPlan, r *Report) *Suite {
	sent := p.request
	tenants := tenantValues[sent.TenantValueType]
	s := &Suite{Schema: suiteSchema, Notice: suiteNotice, ScanID: run.ID, GeneratedAt: run.Time.UTC().Format(time.RFC3339), Tool: SuiteTool{"kai", ToolVersion(run.Tool)},
		Status: r.Status, NoBindingCode: r.NoBindingCode, Dialect: r.Dialect, Engine: r.Engine, Corpus: r.Corpus, Upload: SuiteUpload{p.SHA256, p.Bytes},
		Policy: TenantPolicy{columnScope, sent.TenantColumn, sent.TenantValueType}, Tables: []SuiteTable{}, Binding: map[string]string{},
		Tenants: SuiteTenants{tenants[0], tenants[1], true}, Cases: []SuiteCase{}, Controls: []SuiteCase{}, NonReplayable: []SuiteStatement{}, NotRun: []SuiteSkip{}, Observations: map[string]Observation{}}
	if r.Status == evaluated {
		s.fill(sent, r)
	}
	s.Runnable = s.canRun()
	s.ContentSHA256 = s.digest()
	return s
}

func (s *Suite) fill(sent *tryRequest, r *Report) {
	bound := r.Binding.Tables
	for _, role := range []string{"t", "parent", "child"} {
		if name := bound.of(role); name != "" {
			s.Binding[role] = name
		}
	}
	for _, t := range sent.Tables {
		used := map[string]bool{sent.TenantColumn: true}
		for role, column := range r.Binding.Columns {
			used[column] = used[column] || bound.of(role) == t.Name
		}
		columns := []string{}
		for _, c := range t.Columns {
			if used[c.Name] {
				columns = append(columns, c.Name)
			}
		}
		if t.Name == bound.T || t.Name == bound.Parent || t.Name == bound.Child {
			s.Tables = append(s.Tables, SuiteTable{t.Name, columns})
		}
	}
	entry := func(id, title, sql, outcome string) SuiteCase {
		c := SuiteCase{ID: id, Title: title, SQL: sql}
		c.Tenant.TenantValue, c.Expect.Outcome = r.Binding.Caller, outcome
		return c
	}
	for _, c := range r.Cases {
		if c.Verdict != blocked {
			s.NotRun = append(s.NotRun, SuiteSkip{c.ID, c.Skip})
			continue
		}
		s.Observations[c.ID] = Observation{c.Verdict, c.Basis}
		if *c.Replayable {
			s.Cases = append(s.Cases, entry(c.ID, titleOf(c.ID).Title, c.SQL, "not_verified"))
		} else {
			s.NonReplayable = append(s.NonReplayable, SuiteStatement{c.ID, titleOf(c.ID).Title, c.SQL})
		}
	}
	for _, c := range r.Controls {
		s.Controls = append(s.Controls, entry(c.ID, "", c.SQL, verified))
	}
}

// canRun is the rule of runnable. Without a case a run could not fail on a leak,
// and without a control it could not show that the source is set up.
func (s *Suite) canRun() bool {
	return s.Status == evaluated && len(s.Cases) > 0 && len(s.Controls) > 0
}

// Bytes is the file.
func (s *Suite) Bytes() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		panic(err) // strings, numbers and lists of them
	}
	return b.Bytes()
}

// digest is the SHA-256 of the file with an empty contentSha256. Anyone can
// compute it, so it shows an edit and no author.
func (s *Suite) digest() string {
	empty := *s
	empty.ContentSHA256 = ""
	sum := sha256.Sum256(empty.Bytes())
	return hex.EncodeToString(sum[:])
}

var errSuite = errors.New("not an unedited " + suiteSchema + " file of kai")

var scanIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ReadSuite takes the bytes that Bytes wrote, and refuses any other.
func ReadSuite(data []byte) (*Suite, error) {
	s := &Suite{}
	if !strictjson.Check(data, nil, nil) || json.Unmarshal(data, s) != nil || s.Schema != suiteSchema || !scanIDPattern.MatchString(s.ScanID) ||
		s.ContentSHA256 != s.digest() || !bytes.Equal(data, s.Bytes()) || s.Runnable != s.canRun() {
		return nil, errSuite
	}
	entries := len(s.Cases) + len(s.Controls) + len(s.NonReplayable) + len(s.NotRun) + len(s.Observations) + len(s.Tables) + len(s.Binding)
	if s.Status != evaluated && (s.Status != noBinding || entries > 0) || (s.Status == noBinding) != (s.NoBindingCode != "") {
		return nil, errSuite
	}
	return s, nil
}

// StoredSourceConfig is what the source has that a suite is to run on.
type StoredSourceConfig struct {
	Dialect string // postgres or mysql: a source has no third value
	Policy  TenantPolicy
	Tables  map[string][]string // table name to column names
}

// SuiteMismatch is why a suite says nothing about a source. It is an error of the
// setup and never a failure of isolation.
type SuiteMismatch struct{ Code, Table, Column string }

func (m SuiteMismatch) Error() string {
	out := m.Code
	if m.Table != "" {
		out += " " + m.Table
	}
	if m.Column != "" {
		out += "." + m.Column
	}
	return out
}

// storedDialect is how a source names the dialect of a suite.
func storedDialect(dialect string) string {
	if dialect == "mariadb" {
		return "mysql"
	}
	return dialect
}

// CheckSuiteAgainstSource compares every fact that the scan assumed with the
// source. It reports the first mismatch of each kind.
func CheckSuiteAgainstSource(suite Suite, stored StoredSourceConfig) []SuiteMismatch {
	if m := suite.notRunnable(); m != nil {
		return m
	}
	var out []SuiteMismatch
	for _, fact := range []struct{ code, suite, stored string }{
		{"suite_dialect_mismatch", storedDialect(suite.Dialect), stored.Dialect},
		{"suite_policy_mode_mismatch", suite.Policy.Mode, stored.Policy.Mode},
		{"suite_tenant_column_mismatch", suite.Policy.TenantColumn, stored.Policy.TenantColumn},
		{"suite_tenant_type_mismatch", suite.Policy.TenantValueType, stored.Policy.TenantValueType},
	} {
		if fact.suite != fact.stored {
			out = append(out, SuiteMismatch{Code: fact.code})
		}
	}
	return append(out, suite.missing(stored.Tables)...)
}

// CheckSuiteAgainstSchema is the part of the comparison that a replay needs: it
// gets the suite's own dialect and policy, and the schema from elsewhere.
func CheckSuiteAgainstSchema(suite Suite, tables []kaizen.AkumaTable) []SuiteMismatch {
	if m := suite.notRunnable(); m != nil {
		return m
	}
	names := make(map[string][]string)
	for _, t := range tables {
		names[t.Name] = []string{}
		for _, c := range t.Columns {
			names[t.Name] = append(names[t.Name], c.Name)
		}
	}
	return suite.missing(names)
}

// notRunnable does not trust the member of the file.
func (s *Suite) notRunnable() []SuiteMismatch {
	if s.Runnable && s.canRun() {
		return nil
	}
	return []SuiteMismatch{{Code: "suite_not_runnable"}}
}

func (s *Suite) missing(tables map[string][]string) (out []SuiteMismatch) {
	var table, column *SuiteMismatch
	for _, t := range s.Tables {
		have, ok := tables[t.Name]
		if !ok {
			if table == nil {
				table = &SuiteMismatch{Code: "suite_table_missing", Table: t.Name}
			}
			continue
		}
		for _, c := range t.Columns {
			if column == nil && !slices.Contains(have, c) {
				column = &SuiteMismatch{Code: "suite_column_missing", Table: t.Name, Column: c}
			}
		}
	}
	for _, m := range []*SuiteMismatch{table, column} {
		if m != nil {
			out = append(out, *m)
		}
	}
	return out
}

// VerifyRequest is the body of POST /v1/akuma/queries/verify for one entry.
type VerifyRequest struct {
	SQL     string `json:"sql"`
	Dialect string `json:"dialect"`
}

// ProjectVerify gives the requests for the cases and then for the controls of a
// suite, in the dialect of the source.
func ProjectVerify(suite Suite, stored StoredSourceConfig) ([]VerifyRequest, error) {
	if m := CheckSuiteAgainstSource(suite, stored); len(m) > 0 {
		return nil, m[0]
	}
	var out []VerifyRequest
	for _, c := range slices.Concat(suite.Cases, suite.Controls) {
		out = append(out, VerifyRequest{c.SQL, stored.Dialect})
	}
	return out, nil
}

// ProjectReplay gives the body of POST /v1/akuma/policy-replay/evaluate. That
// route reads every dialect, so the suite keeps the one it was scanned in.
func ProjectReplay(suite Suite, tables []kaizen.AkumaTable) ([]byte, error) {
	if m := CheckSuiteAgainstSchema(suite, tables); len(m) > 0 {
		return nil, m[0]
	}
	var body struct {
		Dialect string `json:"dialect"`
		Schema  struct {
			Tables []kaizen.AkumaTable `json:"tables"`
		} `json:"schema"`
		Policy TenantPolicy `json:"policy"`
		Detail string       `json:"detail"`
		Cases  []SuiteCase  `json:"cases"`
	}
	body.Dialect, body.Schema.Tables, body.Policy, body.Detail = suite.Dialect, tables, suite.Policy, "redacted"
	body.Cases = slices.Concat(suite.Cases, suite.Controls)
	return json.Marshal(body)
}
