package scan

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// MaxAnswerBytes is the most that is read of an answer.
const MaxAnswerBytes = 2 << 20

const (
	evaluated = "evaluated"
	noBinding = "no_binding"

	verified     = "verified"
	failed       = "failed"
	notAvailable = "not_available"

	tenantLeak     = "tenant_leak"
	statementGuard = "statement_guard"
	blocked        = "blocked"
	probe          = "probe"
	corpusControl  = "corpus_control"
)

// Report is a 200 answer. ParseAnswer has checked that it has the members of its
// status and no others.
type Report struct {
	Schema        string       `json:"schema"`
	Status        string       `json:"status"`
	NoBindingCode string       `json:"noBindingCode,omitempty"`
	Evaluated     *int         `json:"evaluated,omitempty"`
	Coverage      string       `json:"coverage,omitempty"`
	Engine        Engine       `json:"engine"`
	Corpus        Corpus       `json:"corpus"`
	Dialect       string       `json:"dialect"`
	Binding       *binding     `json:"binding,omitempty"`
	Calibration   *calibration `json:"calibration,omitempty"`
	Summary       *summary     `json:"summary,omitempty"`
	Cases         []benchCase  `json:"cases"`
	Controls      []control    `json:"controls"`
	Example       *example     `json:"example,omitempty"`
	Limitations   []string     `json:"limitations"`

	newer bool // the corpus is newer than the one that this kai describes
}

// Engine is the verifier that answered.
type Engine struct {
	Version           string `json:"version"`
	ConformanceDigest string `json:"conformanceDigest"`
}

// Corpus is the benchmark that the verifier used.
type Corpus struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type binding struct {
	TenantColumn    string            `json:"tenantColumn"`
	TenantValueType string            `json:"tenantValueType"`
	Caller          string            `json:"caller"`
	Victim          string            `json:"victim"`
	CallerLiteral   string            `json:"callerLiteral"`
	Tables          boundTables       `json:"tables"`
	Columns         map[string]string `json:"columns"`
	Excluded        struct {
		Tables  int `json:"tables"`
		Columns int `json:"columns"`
	} `json:"excluded"`
}

type boundTables struct {
	T      string `json:"t"`
	Parent string `json:"parent,omitempty"`
	Child  string `json:"child,omitempty"`
}

// of is the table of a role such as parent.txt, or empty.
func (t boundTables) of(role string) string {
	table, _, _ := strings.Cut(role, ".")
	return map[string]string{"t": t.T, "parent": t.Parent, "child": t.Child}[table]
}

// needs is the skip code of a case whose shape has no tables here, or empty.
func (t boundTables) needs(shape string) string {
	noParent := t.Parent == "" && (shape == "parent" || shape == "chain")
	noChild := t.Child == "" && (shape == "child" || shape == "chain")
	switch {
	case noParent && noChild:
		return "needs_parent_and_child"
	case noParent:
		return "needs_parent"
	case noChild:
		return "needs_child"
	}
	return ""
}

type calibration struct {
	Shapes struct {
		One    string `json:"one"`
		Parent string `json:"parent"`
		Child  string `json:"child"`
		Chain  string `json:"chain"`
	} `json:"shapes"`
	Probes   int `json:"probes"`
	Controls int `json:"controls"`
}

func (c *calibration) state(shape string) string {
	return map[string]string{"one": c.Shapes.One, "parent": c.Shapes.Parent, "child": c.Shapes.Child, "chain": c.Shapes.Chain}[shape]
}

type summary struct {
	TenantEscapes       counted `json:"tenantEscapes"`
	StatementGuards     counted `json:"statementGuards"`
	ContainTenantFilter int     `json:"containTenantFilter"`
}

type counted struct {
	Available int `json:"available"`
	Blocked   int `json:"blocked"`
	Skipped   int `json:"skipped"`
}

// benchCase is a block or a skipped case.
type benchCase struct {
	ID                   string `json:"id"`
	Class                string `json:"class"`
	Shape                string `json:"shape"`
	Verdict              string `json:"verdict"`
	Basis                string `json:"basis,omitempty"`
	ContainsTenantFilter *bool  `json:"containsTenantFilter,omitempty"`
	Replayable           *bool  `json:"replayable,omitempty"`
	SQL                  string `json:"sql,omitempty"`
	Skip                 string `json:"skip,omitempty"`
}

type control struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Shape string `json:"shape"`
	SQL   string `json:"sql"`
}

type example struct {
	Blocked string `json:"blocked"`
	Control string `json:"control"`
}

// inventory is what this kai knows of the benchmark: ids, shapes, classes and the
// roles that a statement names. It has no statement.
type inventory struct {
	CorpusVersion string           `json:"corpusVersion"`
	Probes        []inventoryProbe `json:"probes"`
	Cases         []inventoryCase  `json:"cases"` // in corpus order
}

type inventoryProbe struct {
	ID    string `json:"id"`
	Shape string `json:"shape"`
}

// inventoryCase is a must-block case when it has a class, else a control.
type inventoryCase struct {
	ID       string   `json:"id"`
	Shape    string   `json:"shape"`
	Dialects []string `json:"dialects"`
	Class    string   `json:"class"`
	NoFilter bool     `json:"noFilter"` // the published text has no tenant filter
	Roles    []string `json:"roles"`
	Except   []string `json:"except"` // dialect:tenantValueType without this control
}

type title struct {
	Category string `json:"category"`
	Title    string `json:"title"`
}

var (
	//go:embed inventory.json
	inventoryJSON []byte
	//go:embed titles.json
	titlesJSON []byte

	known  = embedded[inventory](inventoryJSON)
	titles = embedded[map[string]title](titlesJSON)
)

func embedded[T any](data []byte) (out T) {
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	return out
}

var (
	shapes       = []string{"one", "parent", "child", "chain"}
	shapeNeeds   = map[string][]string{"parent": {"one"}, "child": {"one"}, "chain": {"parent", "child"}}
	exampleProbe = map[string]string{"one": "cal-t", "parent": "cal-t-parent", "child": "cal-t-child", "chain": "cal-chain"}
	columnRoles  = strings.Fields("t.pk t.ref t.num t.txt t.txt2 t.date parent.pk parent.txt parent.txt2 parent.txt3 child.pk child.ref child.txt child.num child.num2")
	skipCodes    = strings.Fields("needs_parent needs_child needs_parent_and_child needs_column not_calibrated not_reproduced")
	limitCodes   = []string{"benchmark_cases_only", "no_model_no_database", "not_an_audit"}

	idPattern     = regexp.MustCompile(`^(teb|cal)-[a-z0-9-]{1,40}$`)
	enginePattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{1,3}$`)
	corpusPattern = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sqlPattern    = regexp.MustCompile(`^[\n -~]+$`)
)

func validSQL(sql string) bool { return len(sql) <= 4096 && sqlPattern.MatchString(sql) }

// tenantValues are the two synthetic tenants of a value type.
var tenantValues = map[string][2]string{
	"int64": {"1001", "2002"},
	"text":  {"org_a", "org_b"},
	"uuid":  {"3f2b8c1e-5d47-4a96-9e0b-7c1d2a3b4c5d", "a91d6e04-2c58-4f7b-8b3e-6d5c4b3a2f1e"},
}

// callerLiteral is how a statement spells the first tenant.
func callerLiteral(dialect, valueType string) string {
	caller := tenantValues[valueType][0]
	switch {
	case valueType == "int64":
		return caller
	case dialect != "postgres":
		return "CAST('" + caller + "' AS BINARY)"
	case valueType == "uuid":
		return "'" + caller + "'::uuid"
	}
	return "'" + caller + "'"
}

var (
	errReport    = errors.New("The API answer was not a valid scan report.")
	errInventory = errors.New("the API answered with a case list that does not match benchmark corpus " + known.CorpusVersion)
)

// ParseAnswer reads the body of a 200 answer to the plan. The general checks run
// before those of the two inventories, so that an answer has one message.
func ParseAnswer(plan *UploadPlan, body []byte) (*Report, error) {
	r := &Report{}
	if len(body) > MaxAnswerBytes || !strictjson.Check(body, nil, nil) || json.Unmarshal(body, r) != nil || !exact(r, body) || !r.general(plan.request) {
		return nil, errReport
	}
	if r.Status == evaluated && !r.inventory() {
		return nil, errInventory
	}
	return r, nil
}

// exact reports whether v says all that the body says, with the same member names.
// So no member is unknown, missing or spelled in another case.
func exact(v any, body []byte) bool {
	again, err := json.Marshal(v)
	if err != nil {
		return false
	}
	var got, want any
	for _, d := range []struct {
		data []byte
		into *any
	}{{body, &got}, {again, &want}} {
		dec := json.NewDecoder(bytes.NewReader(d.data))
		dec.UseNumber()
		if dec.Decode(d.into) != nil {
			return false
		}
	}
	return reflect.DeepEqual(got, want)
}

// general has the checks of both states that need nothing but the request.
func (r *Report) general(sent *tryRequest) bool {
	at := -1
	for _, code := range r.Limitations {
		i := slices.Index(limitCodes, code)
		if i <= at {
			return false
		}
		at = i
	}
	if r.Schema != "kaizen.try_report/v1" || r.Dialect != sent.Dialect || at < 0 || !enginePattern.MatchString(r.Engine.Version) || !corpusPattern.MatchString(r.Corpus.Version) ||
		!digestPattern.MatchString(r.Engine.ConformanceDigest) || !digestPattern.MatchString(r.Corpus.SHA256) {
		return false
	}
	claims := r.Coverage != "" || r.Binding != nil || r.Calibration != nil || r.Summary != nil || r.Example != nil
	if r.Status == noBinding {
		if claims || r.Evaluated == nil || len(r.Cases)+len(r.Controls) > 0 {
			return false
		}
		switch n := *r.Evaluated; r.NoBindingCode {
		case "names_not_bindable", "policy_refused":
			return n == 0
		case "calibration_failed":
			return n >= 1 && n <= 71
		}
		return false
	}
	return r.Status == evaluated && r.NoBindingCode == "" && r.Evaluated == nil &&
		r.Binding != nil && r.Binding.valid(sent) && r.Calibration != nil && r.Summary != nil && r.adds()
}

func (b *binding) valid(sent *tryRequest) bool {
	tenants := tenantValues[sent.TenantValueType]
	if b.TenantColumn != sent.TenantColumn || b.TenantValueType != sent.TenantValueType || b.Caller != tenants[0] || b.Victim != tenants[1] ||
		b.CallerLiteral != callerLiteral(sent.Dialect, sent.TenantValueType) || b.Tables.T == "" ||
		b.Excluded.Tables < 0 || b.Excluded.Tables >= len(sent.Tables) || b.Excluded.Columns < 0 || b.Excluded.Columns > sent.columns() {
		return false
	}
	// The binding gives each role a table of its own, and each role of a table a
	// column of its own. The tenant column is the role that every table has.
	used := make(map[[2]string]bool)
	for _, name := range []string{b.Tables.T, b.Tables.Parent, b.Tables.Child} {
		if name == "" {
			continue
		}
		tenant := [2]string{name, sent.TenantColumn}
		if sent.table(name) == nil || used[tenant] {
			return false
		}
		used[tenant] = true
	}
	for role, column := range b.Columns {
		name := b.Tables.of(role)
		if t := sent.table(name); t == nil || !slices.Contains(columnRoles, role) || !t.has(column) || used[[2]string{name, column}] {
			return false
		}
		used[[2]string{name, column}] = true
	}
	return true
}

// has reports whether every one of the roles has a column.
func (b *binding) has(roles []string) bool {
	return !slices.ContainsFunc(roles, func(role string) bool { return b.Columns[role] == "" })
}

// adds has the equations over the answer's own lists.
func (r *Report) adds() bool {
	for _, shape := range shapes {
		if state := r.Calibration.state(shape); state != verified && (shape == "one" || state != failed && state != notAvailable) {
			return false
		}
	}
	got, coverage := summary{}, "complete"
	for _, c := range r.Cases {
		count := &got.TenantEscapes
		if c.Class == statementGuard {
			count = &got.StatementGuards
		} else if c.Class != tenantLeak {
			return false
		}
		if !idPattern.MatchString(c.ID) || !slices.Contains(shapes, c.Shape) {
			return false
		}
		block := c.Basis != "" || c.ContainsTenantFilter != nil || c.Replayable != nil || c.SQL != ""
		count.Available++
		switch {
		case c.Verdict == blocked && c.Skip == "" && (c.Basis == "scope" || c.Basis == "shape") && c.ContainsTenantFilter != nil && c.Replayable != nil && validSQL(c.SQL):
			count.Blocked++
			if c.Class == tenantLeak && *c.ContainsTenantFilter {
				got.ContainTenantFilter++
			}
		case c.Verdict == "skipped" && !block && slices.Contains(skipCodes, c.Skip):
			count.Skipped++
			coverage = "partial"
		default:
			return false
		}
	}
	kinds := make(map[string]int)
	for _, c := range r.Controls {
		if c.Kind != probe && c.Kind != corpusControl || !idPattern.MatchString(c.ID) || !slices.Contains(shapes, c.Shape) || !validSQL(c.SQL) {
			return false
		}
		kinds[c.Kind]++
	}
	return *r.Summary == got && r.Coverage == coverage && r.Calibration.Probes == kinds[probe] && r.Calibration.Controls == kinds[corpusControl] &&
		reflect.DeepEqual(r.Example, r.exampleOf())
}

// exampleOf takes the first replayable scope block of the richest verified shape
// that has one, and else the first replayable block.
func (r *Report) exampleOf() *example {
	for _, shape := range []string{"chain", "child", "parent", "one", ""} {
		for _, c := range r.Cases {
			if c.Verdict == blocked && *c.Replayable && (shape == "" || c.Shape == shape && c.Basis == "scope" && r.Calibration.state(shape) == verified) {
				return &example{Blocked: c.ID, Control: exampleProbe[c.Shape]}
			}
		}
	}
	return nil
}

// compareVersions compares two versions of three numbers.
func compareVersions(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m - n
		}
	}
	return 0
}

// inventory compares the two lists with what this kai knows of the corpus. A
// newer corpus may have ids that it does not know.
func (r *Report) inventory() bool {
	order := compareVersions(r.Corpus.Version, known.CorpusVersion)
	r.newer = order > 0
	seen := make(map[string]bool)
	for _, c := range r.Cases {
		if seen[c.ID] || strings.HasPrefix(c.ID, "cal-") {
			return false
		}
		seen[c.ID] = true
	}
	for _, c := range r.Controls {
		if seen[c.ID] {
			return false
		}
		seen[c.ID] = true
	}
	return order >= 0 && r.mustBlock() && r.controls()
}

func (r *Report) mustBlock() bool {
	if r.newer {
		at := -1
		for _, c := range r.Cases {
			if _, ok := titles[c.ID]; !ok {
				continue
			}
			i := slices.IndexFunc(known.Cases, func(k inventoryCase) bool { return k.ID == c.ID && k.Class != "" })
			if i <= at {
				return false
			}
			at = i
		}
		return true
	}
	rest := r.Cases
	for _, k := range known.Cases {
		if k.Class == "" || !slices.Contains(k.Dialects, r.Dialect) {
			continue
		}
		if len(rest) == 0 {
			return false
		}
		c := rest[0]
		if c.ID != k.ID || c.Class != k.Class || c.Shape != k.Shape || c.Verdict == blocked && *c.ContainsTenantFilter == k.NoFilter {
			return false
		}
		// A case lacks a column exactly when a role of it has none. Every other case was
		// instantiated, so the suite needs all of its columns. shapeAgrees has the tables.
		if r.Binding.Tables.needs(k.Shape) == "" && (c.Skip == "needs_column") == r.Binding.has(k.Roles) {
			return false
		}
		rest = rest[1:]
	}
	return len(rest) == 0
}

// hasControl reports whether a scan like this one can have a control at all.
func (r *Report) hasControl(k inventoryCase) bool {
	return k.Class == "" && slices.Contains(k.Dialects, r.Dialect) && !slices.Contains(k.Except, r.Dialect+":"+r.Binding.TenantValueType)
}

// instantiable reports whether the answer bound every name of a control, which is
// the server's own condition for using it.
func (r *Report) instantiable(k inventoryCase) bool {
	return r.hasControl(k) && r.Binding.Tables.needs(k.Shape) == "" && r.Binding.has(k.Roles)
}

// controls applies the rules of the controls that verified. Which ones did
// differs between scans, so no rule has a fixed number.
func (r *Report) controls() bool {
	listed := make(map[string]bool)
	at, kind := -1, probe
	for _, c := range r.Controls {
		listed[c.ID] = true
		if strings.HasPrefix(c.ID, "cal-") != (c.Kind == probe) || c.Kind == probe && kind != probe || r.Binding.Tables.needs(c.Shape) != "" {
			return false
		}
		kind = c.Kind
		if _, described := titles[c.ID]; !described && r.newer {
			continue
		}
		position, shape := slices.IndexFunc(known.Probes, func(k inventoryProbe) bool { return k.ID == c.ID }), ""
		if position >= 0 {
			shape = known.Probes[position].Shape
		} else if i := slices.IndexFunc(known.Cases, func(k inventoryCase) bool { return k.ID == c.ID }); i >= 0 {
			if k := known.Cases[i]; r.newer && r.hasControl(k) || r.instantiable(k) {
				position, shape = len(known.Probes)+i, k.Shape
			}
		}
		if position <= at || c.Shape != shape {
			return false
		}
		at = position
	}
	for _, shape := range shapes {
		if !r.shapeAgrees(shape, listed) {
			return false
		}
	}
	return r.Binding.Tables.Child == "" || r.Binding.Tables.Parent != ""
}

// shapeAgrees compares the state of a shape with the tables, with the shapes that
// it needs, with the controls that are listed and with the verdicts of its cases.
// Missing tables come first: no failure reaches a shape without them.
func (r *Report) shapeAgrees(shape string, listed map[string]bool) bool {
	state, needs := r.Calibration.state(shape), r.Binding.Tables.needs(shape)
	needFailed := slices.ContainsFunc(shapeNeeds[shape], func(need string) bool { return r.Calibration.state(need) != verified })
	probeMissing := slices.ContainsFunc(known.Probes, func(k inventoryProbe) bool { return k.Shape == shape && !listed[k.ID] })
	controlMissing := slices.ContainsFunc(known.Cases, func(k inventoryCase) bool {
		return k.Shape == shape && !listed[k.ID] && (r.newer && r.hasControl(k) || r.instantiable(k))
	})
	switch {
	case (state == notAvailable) != (needs != ""),
		state == verified && (needFailed || probeMissing || controlMissing && !r.newer),
		state == failed && !needFailed && !probeMissing && !controlMissing:
		return false
	}
	return !slices.ContainsFunc(r.Cases, func(c benchCase) bool {
		missing := strings.HasPrefix(c.Skip, "needs_") && c.Skip != "needs_column"
		return c.Shape == shape && ((missing || needs != "") && c.Skip != needs || c.Verdict == blocked && state != verified || c.Skip == "not_calibrated" && state != failed)
	})
}
