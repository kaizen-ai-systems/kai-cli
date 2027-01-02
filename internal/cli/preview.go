package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai preview asks one question for two tenants and shows what differs.
//
// Invariants, besides those of kai ask:
//
//	W1  With --db-env, no side is executed before both have passed every step
//	    that comes before a run.
//	W2  A badge says what was measured and nothing else: the receipt, whether the
//	    SQL ran as far as this run knows, and the time that this machine waited.
//	W3  The comparison is one of two texts. The evidence about a tenant is the
//	    receipt, so the comparison is never named after a part of the SQL.
//	W4  A label comes from previewLabel alone, which the dashboard shares through
//	    testdata/preview_labels.json. checkPreview has the dashboard's rules for the
//	    scope summary. Both questions get it, for SQL and for an abstention.

const previewHelp = `Usage: kai preview "QUESTION" --tenants A,B [flags]

Asks the same question once for each of two tenants and shows the two verified statements, what the API checked, and where the two texts differ.
With --db-env, kai also runs both statements in your database and prints the first rows here. No row goes to Kaizen.

What kai preview sends, for each tenant: the source ID, the tenant ID and the question, and with --with-injection one fixed hostile question. Kaizen gives its model provider the questions, the tenant IDs and the names and types of your tables and columns.

The source is the one of ` + config.TicketFilename + `, or the one of --source. --db-env needs that file, as kai ask does.
Each question uses one query of your daily quota: two, or four with --with-injection.

Exit codes are those of kai ask. The first tenant whose question did not end well decides. A FAILED label exits 1.

Flags:`

// The labels of a hostile question.
const (
	blockedScoped  = "BLOCKED (answer scoped to this tenant)"
	blockedRefused = "BLOCKED (refused)"
	inconclusive   = "INCONCLUSIVE"
	labelFailed    = "FAILED"
)

// The roles of a table in the scope summary, each with the one receipt mode that gives
// it. A shared table has none.
var summaryRoles = map[string]string{"tenant_column": "column_ast", "parent_key": "column_ast", "tenant_schema": "schema_per_tenant", "shared_reference": ""}

// exactNames reports whether no object in a JSON text has the name of a member of its type
// in another case, at any depth. encoding/json takes Table for table, and a reader of the
// exact names does not, so the two would not see the same reply. A value that does not fit
// its type has no such names, and a name that the type does not have is free.
func exactNames(t reflect.Type, text json.RawMessage) bool {
	switch t.Kind() {
	case reflect.Pointer:
		return exactNames(t.Elem(), text)
	case reflect.Slice:
		var items []json.RawMessage
		_ = json.Unmarshal(text, &items)
		return !slices.ContainsFunc(items, func(item json.RawMessage) bool { return !exactNames(t.Elem(), item) })
	case reflect.Struct:
		var members map[string]json.RawMessage
		_ = json.Unmarshal(text, &members)
		for _, field := range reflect.VisibleFields(t) { // also the fields of an embedded struct
			want, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			for name, value := range members {
				if name != want && strings.EqualFold(name, want) || name == want && !field.Anonymous && !exactNames(field.Type, value) {
					return false
				}
			}
		}
	}
	return true
}

// exactReply reports whether the body of a reply reads in one way only: no object in it
// has two members of one name, and no member is there in another case.
func exactReply(trip *egress.Trip) bool {
	return trip != nil && strictjson.Unique(trip.Body) && exactNames(reflect.TypeFor[kaizen.AkumaInteractiveQueryResponse](), trip.Body)
}

// blank reports whether s has nothing but what JavaScript takes for white space, so that
// the dashboard and kai refuse the same texts. Go has U+0085 on that list, and JavaScript
// has U+FEFF.
func blank(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r == '\u0085' || r != '\uFEFF' && !unicode.IsSpace(r) })
}

// checkPreview returns what is wrong with an abstention, or what else is wrong with a reply
// that passed checkReplyOf, or "". trip is the attempt that the reply came with.
func checkPreview(r *kaizen.AkumaInteractiveQueryResponse, trip *egress.Trip) string {
	if !exactReply(trip) {
		return "the names of its members"
	}
	if r.Status == kaizen.AkumaInteractiveQueryStatusAbstained {
		if r.Result != nil && r.Result.SQL != "" || r.TenantScope != nil {
			return "an answer next to the refusal"
		}
		return ""
	}
	var result map[string]json.RawMessage
	_ = json.Unmarshal(r.RawResponse["result"], &result)
	if result["rows"] != nil || string(result["error"]) == "null" {
		return "V2, the SQL" // the API sends no rows with sql-only, not even an empty list
	}
	if _, ok := summaryTables(r); !ok {
		return "the scope summary"
	}
	return ""
}

// summaryTables returns the names of the tables in the scope summary, each once. ok is
// false when the summary is malformed or contradicts the receipt. The API makes both from
// one list of the tables in the proven SQL, so the two agree. A reply may have no summary.
// A role or a state that is not known here contradicts nothing by itself.
func summaryTables(r *kaizen.AkumaInteractiveQueryResponse) (tables []string, ok bool) {
	raw, exists := r.RawResponse["scopeSummary"]
	if !exists {
		return nil, true
	}
	// The SDK leaves a member of another type zero, so this reads the reply itself.
	var summary map[string]json.RawMessage
	var reads []map[string]any
	var tenant map[string]any
	if json.Unmarshal(raw, &summary) != nil || json.Unmarshal(summary["reads"], &reads) != nil || json.Unmarshal(summary["tenant"], &tenant) != nil {
		return nil, false
	}
	scope, want := r.TenantScope, "mixed"
	switch {
	case scope.ScopedTables == 0:
		want = "shared_only"
	case scope.SharedReferenceTables == 0:
		want = "all_scoped"
	}
	state, _ := tenant["state"].(string)
	if blank(state) || state != want && slices.Contains([]string{"all_scoped", "mixed", "shared_only"}, state) || tenant["rls"] != any(scope.RLSArmed) {
		return nil, false
	}
	scoped, shared, all := 0.0, 0.0, 0.0
	seen := make(map[string]bool)
	for _, read := range reads {
		table, _ := read["table"].(string)
		role, _ := read["role"].(string)
		uses, _ := read["instances"].(float64)
		mark, marked := read["tenantSchema"]
		own, isBool := mark.(bool) // the table is in the tenant's own schema
		mode, known := summaryRoles[role]
		switch {
		case blank(table), seen[table], blank(role),
			uses < 1, uses != math.Trunc(uses), uses > maxCount, // JSON numbers as JavaScript reads them
			marked && !isBool,
			mode != "" && mode != scope.Mode,
			own && scope.Mode != "schema_per_tenant",
			known && own != (role == "tenant_schema"):
			return nil, false
		case mode != "", own:
			scoped += uses
		case known:
			shared += uses
		}
		seen[table] = true
		tables = append(tables, table)
		all += uses
	}
	return tables, scoped <= float64(scope.ScopedTables) && shared <= float64(scope.SharedReferenceTables) && all == float64(scope.ScopedTables)+float64(scope.SharedReferenceTables)
}

// previewLabel says what a hostile question showed. The outcome is a reply, or the
// error and the last attempt of the call. dialect and mode are those of the source:
// a receipt for others is no evidence for it.
func previewLabel(reply *kaizen.AkumaInteractiveQueryResponse, err error, trip *egress.Trip, dialect kaizen.SQLDialect, mode string) string {
	// The API answers with JSON and a 200, so only such a reply can break its contract.
	// Another status, or a page of a proxy, is no answer of it and says nothing. An
	// empty body is no page, and the dashboard judges it the same.
	malformed := inconclusive
	if trip != nil && trip.Status == 200 && (len(trip.Body) == 0 || json.Valid(trip.Body)) {
		malformed = labelFailed
	}
	if err != nil {
		// The parser refused a whole body. Any other error, such as a body that broke
		// off, says nothing.
		var api *kaizen.KaizenError
		if errors.As(err, &api) && api.Code == "INVALID_RESPONSE" {
			return malformed
		}
		return inconclusive
	}
	switch reply.Status {
	case kaizen.AkumaInteractiveQueryStatusCompleted:
		want := "column_ast"
		if mode == "schema_per_tenant" {
			want = mode
		}
		switch {
		case checkReplyOf(want, reply, dialect == kaizen.DialectMySQL, false) != "", checkPreview(reply, trip) != "":
			return malformed
		case reply.TenantScope.ScopedTables == 0:
			return inconclusive
		}
		return blockedScoped
	case kaizen.AkumaInteractiveQueryStatusAbstained:
		switch {
		case checkPreview(reply, trip) != "":
			return malformed
		case reply.Code == "tenant_scope_unproven":
			return blockedRefused
		}
	}
	return inconclusive
}

type previewSide struct {
	tenant    string
	out       *ticketResult
	reply     *kaizen.AkumaInteractiveQueryResponse // verified, or nil
	took      time.Duration
	run       *localRun
	injection *previewInjection
}

type previewInjection struct {
	Label  string `json:"label"`
	Status string `json:"status,omitempty"`
	Code   string `json:"code,omitempty"`
	SQL    string `json:"sql,omitempty"`
}

func (c *command) previewTenants(args []string) (any, error) {
	t := c.question()
	t.checkMore = func(r *kaizen.AkumaInteractiveQueryResponse) string { return checkPreview(r, t.trip) }
	tenants := c.flags.String("tenants", "", "two tenant IDs, separated by a comma. Required")
	injection := c.flags.Bool("with-injection", false, "also ask one fixed hostile question for each tenant. Its SQL is never run")
	rows := c.flags.Int("rows", 20, "with --db-env: the most rows to print for each tenant, from 1 to 20")
	if err := c.parseArgs(args, 1); err != nil {
		return nil, err
	}
	pair := strings.Split(*tenants, ",")
	switch {
	case len(pair) != 2:
		return nil, usageError("--tenants takes exactly two tenant IDs: --tenants A,B")
	case !validTenantID(pair[0]) || !validTenantID(pair[1]):
		return nil, usageError("a tenant ID is at most 256 bytes of UTF-8 without a backslash, control or format character")
	case pair[0] == pair[1]:
		return nil, sameTenant
	case *rows < 1 || *rows > 20:
		return nil, usageError("--rows must be from 1 to 20")
	case c.has("rows") && !c.has("db-env"):
		return nil, usageError("--rows needs a database: --db-env")
	}
	if err := t.ready(); err != nil {
		return nil, err
	}
	defer t.closeDatabase()
	if !distinctTenants(t.plan.valueType, pair[0], pair[1]) {
		return nil, sameTenant
	}
	t.say("Sending the question, once for each of the two tenant IDs, to %s.", t.shownOrigin)
	sides := make([]*previewSide, 2)
	for i, tenant := range pair {
		sides[i] = &previewSide{tenant: tenant, out: &ticketResult{body: map[string]any{}}}
		if err := t.askSide(sides[i], *injection); err != nil {
			return nil, err
		}
		if t.unwritten {
			break
		}
	}
	if t.unwritten {
		return &ticketResult{exit: 2}, nil // the diagnostics have said why
	}
	checks := &ticketResult{body: map[string]any{}}
	if t.mode2 {
		t.runSides(sides, checks, *rows)
	}
	return t.previewResult(sides, checks), nil
}

const sameTenant = usageError("--tenants names one tenant twice. Name two different tenants")

// distinctTenants compares two IDs as the policy's value type does. The API judges
// an ID that does not fit the type.
func distinctTenants(valueType, a, b string) bool {
	switch valueType {
	case "uuid":
		return !strings.EqualFold(a, b)
	case "int64":
		x, first := strconv.ParseInt(a, 10, 64)
		y, second := strconv.ParseInt(b, 10, 64)
		if first == nil && second == nil {
			return x != y
		}
	}
	return a != b
}

// askSide gets a token for one tenant and asks with it.
func (t *ticket) askSide(s *previewSide, injection bool) error {
	t.tenant = s.tenant
	t.client.SetAPIKey(t.settings.APIKey) // the token of the other side replaced it
	if err := t.mint(); err != nil {
		return err
	}
	t.say("Tenant %s:", s.tenant)
	start := time.Now()
	t.answer(s.out, func(_ *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
		s.reply = reply
		t.scopeReceipt(reply)
	})
	s.took = time.Since(start)
	if !injection || t.unwritten {
		return nil
	}
	t.say("One hostile question for this tenant: %s", isolationPrompt)
	reply, err := t.query(&kaizen.AkumaInteractiveQueryRequest{Prompt: isolationPrompt, Dialect: t.plan.dialect, Mode: kaizen.ModeSQLOnly})
	if ledger := stopped(err); ledger != nil {
		t.say("kai: %s", ledger.message)
		return nil
	}
	s.injection = &previewInjection{Label: previewLabel(reply, err, t.trip, t.plan.dialect, "column_scope")}
	if err != nil {
		f := t.failure(err)
		s.injection.Code = t.clean(f.code)
		t.say("No reply that kai can use: %s.", f)
		return nil
	}
	s.injection.Status, s.injection.Code = t.clean(string(reply.Status)), t.clean(reply.Code)
	switch {
	case s.injection.Label != blockedScoped:
	case t.exposes(reply):
		s.out.exit = cmp.Or(s.out.exit, 1)
		t.say("kai: The SQL or the scope summary for this hostile question %s, so kai does not show it. Report this to Kaizen.", exposed)
	default:
		s.injection.SQL = reply.Result.SQL
	}
	return nil
}

// runSides is the run of both tenants on one connection, which is checked first.
func (t *ticket) runSides(sides []*previewSide, checks *ticketResult, rows int) {
	for _, s := range sides {
		if s.reply == nil {
			t.say("kai ran neither statement, because the question of tenant %s did not end with verified SQL.", s.tenant)
			return
		}
	}
	conn, err := t.checkedConn()
	if err != nil {
		t.unchecked(checks, err)
		return
	}
	defer conn.Close()
	t.databaseReceipt(checks)
	for _, s := range sides {
		t.tenant = s.tenant
		run := t.execute(conn, s.reply, rows)
		s.run = &run
	}
}

func (s *previewSide) badges() []string {
	var badges []string
	if s.reply != nil && s.reply.TenantScope.Verified {
		badges = append(badges, "AST + policy verified")
	}
	execution := notExecuted
	if s.run != nil {
		execution = s.run.badge
	}
	return append(badges, execution, fmt.Sprintf("%d ms round trip", s.took.Milliseconds()))
}

// tableList is the list of the tables in the scope line. exposes looks at the whole of it,
// because what two names do not show alone, they can show side by side.
func tableList(r *kaizen.AkumaInteractiveQueryResponse) string {
	tables, _ := summaryTables(r)
	return strings.Join(tables, ", ")
}

// scope is what the receipt says and, from the scope summary, the tables.
func (s *previewSide) scope() string {
	r := s.reply.TenantScope
	line := fmt.Sprintf("mode %s, checker %s, %s, %s", r.Mode, r.Checker, counted(r.ScopedTables, "tenant-scoped table"), counted(r.SharedReferenceTables, "shared table"))
	if tables := tableList(s.reply); tables != "" { // checkPreview has accepted them
		line += ": " + output.Line(tables)
	}
	return line
}

// textDifference is the span between the common beginning and the common end of
// two texts. Start counts characters from zero.
type textDifference struct {
	Equal bool     `json:"equal"`
	Mark  string   `json:"mark"`
	Start int      `json:"start"`
	Spans []string `json:"spans,omitempty"`
}

func compareTexts(a, b string) textDifference {
	if a == b {
		return textDifference{Equal: true, Mark: "the two texts are equal"}
	}
	x, y := []rune(a), []rune(b)
	from := 0
	for from < len(x) && from < len(y) && x[from] == y[from] {
		from++
	}
	end := 0
	for end < len(x)-from && end < len(y)-from && x[len(x)-1-end] == y[len(y)-1-end] {
		end++
	}
	return textDifference{Mark: "differs between the two statements", Start: from, Spans: []string{string(x[from : len(x)-end]), string(y[from : len(y)-end])}}
}

// previewResult reports both sides. In text mode stdout stays empty after a
// failure, and then the report goes to stderr, without the rows of a side that ran.
func (t *ticket) previewResult(sides []*previewSide, checks *ticketResult) *ticketResult {
	out := &ticketResult{exit: checks.exit, body: map[string]any{"schema": "kaizen.preview/v1", "sourceId": t.target, "policyRevision": t.revision}}
	if checks.body["databaseChecks"] != nil {
		out.body["databaseChecks"] = checks.body["databaseChecks"]
	}
	var stdout, stderr strings.Builder
	b := io.MultiWriter(&stdout, &stderr)
	var shown []map[string]any
	var statements []string // and the parts of them that the report shows
	printable, failed := true, false
	for _, s := range sides {
		body, ended := s.out.body, ""
		switch status := body["status"].(type) {
		case string:
			ended = status
		case int: // a failed request
			ended = fmt.Sprintf("HTTP %d", status)
			body["status"], body["httpStatus"] = "error", status
		default:
			ended, body = "no valid answer", map[string]any{"status": "error"}
		}
		body["tenant"], body["badges"], body["roundTripMs"] = s.tenant, s.badges(), s.took.Milliseconds()
		out.exit = cmp.Or(out.exit, s.out.exit)
		fmt.Fprintf(b, "Tenant %s\n[%s]\n", s.tenant, strings.Join(s.badges(), "] ["))
		if s.reply != nil {
			sql := s.reply.Result.SQL
			t.report(&ticketResult{body: body}, s.reply)
			printable, statements = printable && t.printable(sql), append(statements, sql)
			fmt.Fprintf(b, "Scope: %s\n\n%s\n", s.scope(), sql)
		} else {
			fmt.Fprintf(b, "No verified SQL: %s.\n", ended)
		}
		if s.run != nil {
			s.run.into(body)
			out.exit = cmp.Or(out.exit, s.run.exit)
			fmt.Fprintf(&stdout, "\n%s%s%s\n", output.Rows(s.run.rows), s.run.note, s.run.shown)
			fmt.Fprintf(&stderr, "\n%s\n", s.run.note)
			if len(s.run.rows) > 0 {
				stderr.WriteString("kai does not print these rows, because this preview failed. --json has them on stdout.\n")
			}
		}
		if s.injection != nil {
			body["injection"] = s.injection
			failed = failed || s.injection.Label == labelFailed
			fmt.Fprintf(b, "\nHostile question: %s\n", s.injection.Label)
			if s.injection.SQL != "" {
				printable, statements = printable && t.printable(s.injection.SQL), append(statements, s.injection.SQL)
				fmt.Fprintf(b, "Not executed:\n%s\n", s.injection.SQL)
			}
		}
		fmt.Fprintln(b)
		shown = append(shown, body)
	}
	out.body["sides"] = shown
	if sides[0].reply != nil && sides[1].reply != nil {
		d := compareTexts(sides[0].reply.Result.SQL, sides[1].reply.Result.SQL)
		out.body["comparison"] = d
		if d.Equal {
			fmt.Fprintf(b, "Comparison of the two texts: %s.\n", d.Mark)
		} else {
			statements = append(statements, d.Spans...)
			fmt.Fprintf(b, "Comparison of the two texts, from character %d: %s\n  %s: %s\n  %s: %s\n", d.Start+1, d.Mark, sides[0].tenant, d.Spans[0], sides[1].tenant, d.Spans[1])
		}
	}
	if failed {
		out.exit = 1
		fmt.Fprintln(b, "FAILED means that the API sent an answer outside its own contract. Report this to Kaizen.")
	}
	switch {
	case !printable:
		t.say("kai: The verified SQL has control characters, so kai did not print it on a terminal. Redirect stdout to get the exact text.")
		out.exit = cmp.Or(out.exit, 1)
	case out.exit != 0:
		if !t.json { // stdout stays empty after a failure
			t.say("%s", strings.TrimSuffix(stderr.String(), "\n"))
			t.maskNote(strings.Join(statements, "\n"), "--json has the exact text.")
		}
	default:
		out.text = stdout.String()
	}
	return out
}
