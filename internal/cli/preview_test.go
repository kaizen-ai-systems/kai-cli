//go:build unix && !solaris && !aix

package cli

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const tenantB = "org_b"

var (
	previewArgs = []string{"preview", ticketQuestion, "--tenants", tenantA + "," + tenantB}
	twoAsks     = []string{getSources, getPolicy, postMint, postQuery, postMint, postQuery}
	theirQL     = strings.ReplaceAll(ticketQL, tenantA, tenantB)
)

// sides answers one question for each tenant.
func (a *fakeAPI) sides() {
	a.set(postQuery, apiReply{body: completedReply(ticketQL, pgScope, pgBound)}, apiReply{body: completedReply(theirQL, pgScope, pgBound)})
}

func TestPreviewLabels(t *testing.T) {
	var fixture struct {
		Cases []struct {
			Name     string
			Expected struct {
				Dialect kaizen.SQLDialect
				Mode    string
			}
			Reply json.RawMessage
			Error *struct {
				Code   string
				Status int
			}
			Label string
		}
	}
	if err := json.Unmarshal([]byte(fileText(t, "testdata/preview_labels.json")), &fixture); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]int)
	for _, tc := range fixture.Cases {
		seen[tc.Label]++
		var reply *kaizen.AkumaInteractiveQueryResponse
		var err error
		trip := &egress.Trip{Status: 200}
		if tc.Error == nil {
			trip.Body = tc.Reply
			if err := errors.Join(json.Unmarshal(tc.Reply, &reply), json.Unmarshal(tc.Reply, &reply.RawResponse)); err != nil {
				t.Fatal(tc.Name, err)
			}
		} else {
			trip.Status, err = tc.Error.Status, errors.New("the body broke off")
			if tc.Error.Code != "" {
				err = fmt.Errorf("wrapped: %w", &kaizen.KaizenError{Code: tc.Error.Code, Status: tc.Error.Status})
			}
		}
		if got := previewLabel(reply, err, trip, tc.Expected.Dialect, tc.Expected.Mode); got != tc.Label {
			t.Errorf("%s: %s, want %s", tc.Name, got, tc.Label)
		}
	}
	for _, label := range []string{blockedScoped, blockedRefused, inconclusive, labelFailed} {
		if seen[label] == 0 {
			t.Errorf("no case for %s", label)
		}
	}
	if got := previewLabel(nil, &kaizen.KaizenError{Code: "INVALID_RESPONSE", Status: 200}, nil, kaizen.DialectPostgres, "column_scope"); got != inconclusive {
		t.Errorf("without a trip: %s", got)
	}

	// The same through the command: the hostile question is the second one.
	shared := strings.NewReplacer(`"scopedTables":2`, `"scopedTables":0`, `"sharedReferenceTables":0`, `"sharedReferenceTables":1`).Replace(pgScope)
	for name, tc := range map[string]struct {
		reply apiReply
		label string
	}{
		"scoped":        {apiReply{body: completedReply(ticketQL, pgScope, pgBound)}, blockedScoped},
		"refused":       {apiReply{body: abstained}, blockedRefused},
		"shared":        {apiReply{body: completedReply("SELECT 1 FROM public.plans LIMIT 1000", shared, pgBound)}, inconclusive},
		"model":         {apiReply{body: `{"status":"abstained","code":"model_abstained"}`}, inconclusive},
		"malformed":     {apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, `"verified":true`, `"verified":false`, 1), pgBound)}, labelFailed},
		"other dialect": {apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, "sql_parser_pg", "sql_parser_mysql", 1), pgBound)}, labelFailed},
		"no JSON":       {apiReply{body: "<html>"}, inconclusive}, // a page of a proxy is no answer of the API
		"broke off":     {apiReply{err: errBrokeOff}, inconclusive},
		"network":       {apiReply{err: errors.New("refused")}, inconclusive},
		"500":           {apiReply{status: 500, body: `{"error":"boom"}`}, inconclusive},
		// Another status than 200 is no answer of the API, so a malformed body says nothing.
		"202 scoped":           {apiReply{status: 202, body: completedReply(ticketQL, pgScope, pgBound)}, blockedScoped},
		"202 malformed":        {apiReply{status: 202, body: completedReply(ticketQL, strings.Replace(pgScope, `"verified":true`, `"verified":false`, 1), pgBound)}, inconclusive},
		"202 no receipt":       {apiReply{status: 202, body: `{"status":"completed","result":{"sql":"SELECT 1"}}`}, inconclusive},
		"202 no JSON":          {apiReply{status: 202, body: "<html>"}, inconclusive},
		"no object":            {apiReply{body: "[]"}, labelFailed}, // and this is one, outside its contract
		"202 no object":        {apiReply{status: 202, body: "[]"}, inconclusive},
		"count past 2^53-1":    {apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, `"scopedTables":2`, `"scopedTables":9007199254740992`, 1), pgBound)}, labelFailed},
		"202 count past that":  {apiReply{status: 202, body: completedReply(ticketQL, strings.Replace(pgScope, `"scopedTables":2`, `"scopedTables":9007199254740992`, 1), pgBound)}, inconclusive},
		"a name in capitals":   {apiReply{body: strings.Replace(completedReply(ticketQL, pgScope, pgBound), `"sql":`, `"SQL":`, 1)}, labelFailed},
		"SQL with a refusal":   {apiReply{body: `{"status":"abstained","code":"tenant_scope_unproven","result":{"sql":"SELECT 1"}}`}, labelFailed},
		"empty rows":           {apiReply{body: strings.Replace(completedReply(ticketQL, pgScope, pgBound), `"result":{`, `"result":{"rows":[],`, 1)}, labelFailed},
		"an error of null":     {apiReply{body: strings.Replace(completedReply(ticketQL, pgScope, pgBound), `"result":{`, `"result":{"error":null,`, 1)}, labelFailed},
		"summary":              {apiReply{body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+scopeSummary)}, blockedScoped},
		"wrong summary":        {apiReply{body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, `"instances":2`, `"instances":0`, 1))}, labelFailed},
		"202 wrong summary":    {apiReply{status: 202, body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, "all_scoped", "mixed", 1))}, inconclusive},
		"summary of no object": {apiReply{body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":null`)}, labelFailed},
	} {
		t.Run(name, func(t *testing.T) {
			a, d := asked(t)
			inner := http.DefaultTransport
			http.DefaultTransport = brokenBodies{inner}
			fine := apiReply{body: completedReply(ticketQL, pgScope, pgBound)}
			a.set(postQuery, fine, tc.reply, fine, tc.reply)
			code := 0
			if tc.label == labelFailed {
				code = 1
			}
			out, diag := runTicket(t, code, "", with(previewArgs, "--with-injection", "--json")...)
			a.want(getSources, getPolicy, postMint, postQuery, postQuery, postMint, postQuery, postQuery)
			for i, side := range decoded(t, out)["sides"].([]any) {
				if got := side.(map[string]any)["injection"].(map[string]any)["label"]; got != tc.label {
					t.Errorf("side %d: %v, want %s", i, got, tc.label)
				}
			}
			contains(t, a.calls[4].body, isolationPrompt)
			lacks(t, out+diag, "read-only tx")
			if len(d.statements) != 0 {
				t.Error(d.statements)
			}
		})
	}

	// Two IDs of one tenant are refused under each value type, before a token.
	for name, tc := range map[string]struct {
		valueType, a, b string
		same            bool
	}{
		"uuid in another case": {"uuid", sourceID, strings.ToUpper(sourceID), true},
		"two uuids":            {"uuid", sourceID, otherSource, false},
		"one number":           {"int64", "7", "+7", true},
		"leading zero":         {"int64", "7", "007", true},
		"two numbers":          {"int64", "7", "70", false},
		"beyond int64":         {"int64", "99999999999999999999", "99999999999999999998", false},
		"text, same bytes":     {"text", "a", "a", true},
		"text in another case": {"text", "a", "A", false},
		"text with a zero":     {"text", "7", "07", false},
	} {
		a, _ := asked(t)
		policy := livePolicy(1)
		policy.valueType = tc.valueType
		a.existing(policy)
		code := 0
		if tc.same {
			code = 2
		}
		_, diag := runTicket(t, code, "", "preview", "q", "--tenants", tc.a+","+tc.b)
		switch {
		case !tc.same:
			a.want(twoAsks...)
		case len(a.calls) > 2 || !strings.Contains(diag, "--tenants names one tenant twice"):
			t.Errorf("%s: %v %s", name, a.kinds(), diag)
		}
	}
}

// The label of each whole body, through the SDK and the transport of kai. Only a 200 with
// JSON in it can be FAILED.
func TestPreviewReplyBodies(t *testing.T) {
	a := newAPI(t)
	t.Cleanup(Ledger.Close) // which Run does for a command
	client := kaizen.NewClient(&kaizen.ClientConfig{APIKey: ownerKey, BaseURL: "https://api.example"})
	label := func(status int, body string) string {
		a.set(postQuery, apiReply{status: status, body: body})
		call := &egress.Call{Command: "preview", Kind: egress.Ask}
		reply, err := client.Akuma.QueryInteractive(egress.With(t.Context(), call), &kaizen.AkumaInteractiveQueryRequest{Prompt: "q", Dialect: kaizen.DialectPostgres, Mode: kaizen.ModeSQLOnly})
		return previewLabel(reply, err, call.Last(), kaizen.DialectPostgres, "column_scope")
	}
	check := func(name, body, want string) {
		t.Helper()
		if got := label(200, body); got != want {
			t.Errorf("%s: %s, want %s\n%s", name, got, want, body)
		}
		if want == labelFailed {
			want = inconclusive // of another status it is no answer of the API
		}
		if got := label(202, body); got != want {
			t.Errorf("%s, 202: %s, want %s\n%s", name, got, want, body)
		}
	}
	for name, body := range map[string]string{"a page": "<html>", "a page after JSON": "{}<html>", "a cut": `{"status":"completed"`, "white space": " \n", "two values": "{} {}", "a word": "upstream"} {
		check(name, body, inconclusive)
	}
	for name, body := range map[string]string{"a list": "[]", "null": "null", "an empty text": `""`, "a text": `"<html>"`, "a number": "7", "no member": "{}", "a status alone": `{"status":"completed"}`, "an empty body": ""} {
		check(name, body, labelFailed)
	}

	whole := completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+scopeSummary)
	change := func(body, old, new string) string {
		if !strings.Contains(body, old) {
			t.Fatalf("no %s", old)
		}
		return strings.Replace(body, old, new, 1)
	}
	check("the whole reply", whole, blockedScoped)
	check("the refusal", abstained, blockedRefused)
	// A member that no reader knows is no evidence, and its name is free.
	check("new members", change(change(whole, `{"status"`, `{"newMember":1,"NEWMEMBER":2,"status"`), `"role":`, `"note":1,"NOTE":2,"role":`), blockedScoped)

	// Each of the objects that kai preview reads has every name once and as it is
	// documented. encoding/json would take the other forms and the dashboard would not.
	for _, tc := range [][3]string{
		{whole, `{"status":"completed"`, `{"status":"completed","status":"completed"`},
		{whole, `{"status":"completed"`, `{"Status":"completed","status":"completed"`},
		{whole, `{"status":"completed"`, `{"status":"completed","Code":""`},
		{whole, `{"status":"completed"`, `{"status":"completed","code":"","code":""`},
		{whole, `"tenantScope":{`, `"TenantScope":{},"tenantScope":{`},
		{whole, `"rowBound":{`, `"ROWBOUND":{},"rowBound":{`},
		{whole, `"scopeSummary":{`, `"ScopeSummary":{}, "scopeSummary":{`},
		{whole, `"scopeSummary":{`, `"scopesummary":{`},
		{whole, `"sql":`, `"SQL":`},
		{whole, `"sql":`, `"Sql":"SELECT 1","sql":`},
		{whole, `"sql":`, `"sql":"SELECT 1","sql":`},
		{whole, `"sql":`, `"Rows":[],"sql":`},
		{whole, `"sql":`, `"ERROR":"","sql":`},
		{whole, `"verified":true`, `"verified":true,"Verified":true`},
		{whole, `"scopedTables":2`, `"scopedTables":2,"scopedTables":2`},
		{whole, `"rlsArmed":false`, `"rlsArmed":false,"rlsarmed":true`},
		{whole, `"cap":1000`, `"cap":1000,"Cap":1000`},
		{whole, `"cap":1000`, `"cap":1000,"cap":1000`},
		{whole, `"probeRequested":false`, `"probeRequested":false,"Rebound":false`},
		{whole, `"reads":`, `"READS":`},
		{whole, `"reads":`, `"READS":[],"reads":`},
		{whole, `"reads":`, `"reads":[],"reads":`},
		{whole, `"tenant":`, `"Tenant":`},
		{whole, `"tenant":`, `"Tenant":{"state":"mixed"},"tenant":`},
		{whole, `"text":`, `"Text":"Reads nothing.","text":`},
		{whole, `"state":"all_scoped"`, `"State":"all_scoped"`},
		{whole, `"state":"all_scoped"`, `"state":"mixed","state":"all_scoped"`},
		{whole, `"rls":false`, `"rls":false,"RLS":true`},
		{whole, `"table":"public.users"`, `"table":"public.users","Table":""`},
		{whole, `"table":"public.users"`, `"table":"public.teams","table":"public.users"`},
		{whole, `"table":"public.users"`, `"TABLE":"public.users"`},
		{whole, `"role":"tenant_column"`, `"role":"tenant_column","Role":"shared_reference"`},
		{whole, `"instances":2`, `"instances":2,"Instances":9`},
		{whole, `"instances":2`, `"instances":2,"in\u017ftances":9`}, // encoding/json takes the long s too
		{whole, `"instances":2`, `"instances":2,"TenantSchema":false`},
		{whole, `"repeatedTables":`, `"REPEATEDTABLES":`},
		{whole, `"repeatedTables":`, `"REPEATEDTABLES":[],"repeatedTables":`},
		{whole, `"kinds":`, `"Kinds":`},
		{whole, `"kinds":[]`, `"kinds":[],"Kinds":["x"]`},
		{whole, `"blocks":1`, `"Blocks":1`},
		{whole, `"blocks":1`, `"blocks":1,"Blocks":2`},
		{whole, `"blocks":1`, `"blocks":1,"blocks":1`},
		{abstained, `"code":`, `"code":"model_abstained","code":`},
		{abstained, `"code":`, `"Code":"model_abstained","code":`},
		{abstained, `"code":`, `"Result":{"sql":"SELECT 1"},"code":`},
		// The integers that JavaScript keeps exact end at 2^53-1.
		{whole, `"scopedTables":2`, `"scopedTables":9007199254740992`},
		{whole, `"sharedReferenceTables":0`, `"sharedReferenceTables":9007199254740992`},
		{whole, `"scopedTables":2`, `"scopedTables":-1`},
		{whole, `"cap":1000`, `"cap":9007199254740992`},
		{whole, `"sqlLimit":1000`, `"sqlLimit":9007199254740992`},
		{whole, `"sqlLimit":1000`, `"sqlLimit":0`},
		// White space is what JavaScript trims.
		{whole, `"public.users"`, `"\ufeff"`},
		{whole, `"tenant_column"`, `"\ufeff \u3000"`},
		{whole, `"all_scoped"`, `"\ufeff"`},
		{completedReply("\uFEFF\n", pgScope, pgBound), "", ""},
	} {
		check(tc[1]+" -> "+tc[2], change(tc[0], tc[1], tc[2]), labelFailed)
	}
	// The same for each name in a reply that has one of everything.
	rich := whole
	for _, member := range [][2]string{
		{`"result":{`, `"provenance":{"provenanceFidelity":"full","dialect":"postgres","tables":[],"joins":[{"type":"inner","left":"a","right":"b","condition":"c"}],"filters":[{"clause":"where","expression":"e"}],"projections":[],"aggregations":{"groupBy":[],"functions":[]},"warnings":[{"category":"c","detail":"d"}]},"result":{"warnings":[],`},
		{`"repeatedTables":[]`, `"repeatedTables":[{"table":"public.users"},{"table":"users","tenantSchema":true}]`},
		{`"filters":[]`, `"filters":[{"kind":"comparison","appliesTo":"rows","table":"public.users","column":"c","operator":"in","values":[{"type":"text","literal":"a"},{"code":"1","label":"one"}]},{"kind":"period","appliesTo":"rows","column":"c","period":{"name":"last","count":1,"unit":"day","andLater":false}}]`},
		{`"grouping":[]`, `"grouping":[{"table":"public.users","column":"c","bucket":"month","calculated":true}]`},
		{`"units":[]`, `"units":[{"position":1,"unit":"cent","aggregate":"sum","currencyPosition":2,"currency":"USD"}]`},
		{`"sort":[]`, `"sort":[{"position":1,"table":"public.users","column":"c","type":"text","direction":"asc"}]`},
	} {
		at := strings.LastIndex(rich, member[0]) // provenance has filters too
		if at < 0 {
			t.Fatal("no", member[0])
		}
		rich = rich[:at] + member[1] + rich[at+len(member[0]):]
	}
	check("the rich reply", rich, blockedScoped)
	names := regexp.MustCompile(`"(\w+)":`).FindAllStringSubmatchIndex(rich, -1)
	for _, at := range names {
		name := rich[at[2]:at[3]]
		check("in capitals: "+name, rich[:at[2]]+strings.ToUpper(name)+rich[at[3]:], labelFailed)
		check("twice, in capitals: "+name, rich[:at[0]]+`"`+strings.ToUpper(name)+`":null,`+rich[at[0]:], labelFailed)
	}
	if len(names) < 90 {
		t.Errorf("only %d names", len(names))
	}

	// U+0085 is white space for Go and none for the dashboard.
	check("SQL of U+0085", completedReply("\u0085", pgScope, pgBound), blockedScoped)
	check("SQL of a line break", completedReply("\n", pgScope, pgBound), labelFailed)

	most := strings.Replace(pgScope, `"scopedTables":2`, `"scopedTables":9007199254740991`, 1)
	check("2^53-1 tables", completedReply(ticketQL, most, pgBound), blockedScoped)
	check("2^53-1 tables in a summary", completedReply(ticketQL, most, pgBound+`,"scopeSummary":`+change(scopeSummary, `"instances":2`, `"instances":9007199254740991`)), blockedScoped)

	// What String.prototype.trim removes.
	const trimmed = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if got := blank(string(r)); got != strings.ContainsRune(trimmed, r) {
			t.Errorf("%U is white space: %v", r, got)
		}
	}
	if !blank("") || !blank(trimmed) || blank(trimmed+"a"+trimmed) {
		t.Error("a whole text")
	}
}

// The scope summary must agree with the receipt. These are the dashboard's rules, and
// they hold for the ordinary question too.
func TestPreviewScopeSummary(t *testing.T) {
	const (
		one    = `{"table":"public.users","role":"tenant_column","instances":1}`
		other  = `{"table":"public.teams","role":"parent_key","instances":1}`
		shared = `{"table":"public.plans","role":"shared_reference","instances":1}`
		own    = `{"table":"users","role":"tenant_schema","instances":1,"tenantSchema":true}`
		all    = `{"state":"all_scoped","rls":false}`
		mixed  = `{"state":"mixed","rls":false}`
	)
	with := func(read, old, new string) string { return strings.Replace(read, old, new, 1) }
	for name, tc := range map[string]struct {
		mode           string // column_ast
		scoped, shared int
		reads, tenant  string
		ok             bool
	}{
		"one table":                  {"", 1, 0, one, all, true},
		"two tables":                 {"", 2, 0, one + "," + other, all, true},
		"a table used twice":         {"", 2, 0, with(one, ":1", ":2"), all, true},
		"both kinds":                 {"", 1, 1, one + "," + shared, mixed, true},
		"shared only":                {"", 0, 1, shared, with(all, "all_scoped", "shared_only"), true},
		"a mark that says no":        {"", 1, 0, with(one, "}", `,"tenantSchema":false}`), all, true},
		"a new role":                 {"", 1, 0, with(one, "tenant_column", "a_new_role"), all, true},
		"a new state":                {"", 1, 0, one, with(all, "all_scoped", "a_new_state"), true},
		"own schema":                 {"schema_per_tenant", 1, 1, own + "," + shared, mixed, true},
		"own schema, a new role":     {"schema_per_tenant", 1, 0, with(own, "tenant_schema", "a_new_role"), all, true},
		"no table":                   {"", 1, 0, "", all, false},
		"no object":                  {"", 1, 0, "1", all, false},
		"a null":                     {"", 1, 0, "null", all, false},
		"no name":                    {"", 1, 0, with(one, "public.users", " "), all, false},
		"no role":                    {"", 1, 0, with(one, "tenant_column", ""), all, false},
		"no count":                   {"", 1, 0, with(one, "instances", "uses"), all, false},
		"a count of null":            {"", 1, 0, with(one, ":1", ":null"), all, false},
		"a count of 0":               {"", 1, 0, one + "," + with(other, ":1", ":0"), all, false},
		"a negative count":           {"", 1, 0, with(one, ":1", ":2") + "," + with(other, ":1", ":-1"), all, false},
		"a fraction":                 {"", 3, 0, with(one, ":1", ":1.5") + "," + with(other, ":1", ":1.5"), all, false},
		"a count in words":           {"", 1, 0, with(one, ":1", `:"1"`), all, false},
		"a mark that is a text":      {"", 1, 0, with(one, "}", `,"tenantSchema":"no"}`), all, false},
		"one table in two reads":     {"", 2, 0, one + "," + one, all, false},
		"one table in two roles":     {"", 1, 1, one + "," + with(one, "tenant_column", "shared_reference"), mixed, false},
		"too few":                    {"", 2, 0, one, all, false},
		"too many":                   {"", 1, 0, one + "," + other, all, false},
		"a shared one as scoped":     {"", 2, 0, one + "," + shared, all, false},
		"a scoped one as shared":     {"", 1, 1, one + "," + other, mixed, false},
		"a new role in excess":       {"", 1, 0, one + "," + with(other, "parent_key", "a_new_role"), all, false},
		"the state of other counts":  {"", 1, 0, one, mixed, false},
		"all scoped next to shared":  {"", 1, 1, one + "," + shared, all, false},
		"no state":                   {"", 1, 0, one, `{"rls":false}`, false},
		"a blank state":              {"", 1, 0, one, with(all, "all_scoped", " "), false},
		"RLS":                        {"", 1, 0, one, with(all, "false", "true"), false},
		"no RLS":                     {"", 1, 0, one, `{"state":"all_scoped"}`, false},
		"a tenant of null":           {"", 1, 0, one, "null", false},
		"a tenant in words":          {"", 1, 0, one, `"all_scoped"`, false},
		"the role of another mode":   {"", 1, 0, own, all, false},
		"a mark under columns":       {"", 1, 0, with(own, "tenant_schema", "a_new_role"), all, false},
		"a role without its mark":    {"schema_per_tenant", 1, 0, with(own, `,"tenantSchema":true`, ""), all, false},
		"a column role, own schema":  {"schema_per_tenant", 1, 0, one, all, false},
		"a shared table with a mark": {"schema_per_tenant", 0, 1, with(shared, "}", `,"tenantSchema":true}`), with(all, "all_scoped", "shared_only"), false},
		"a mark, counted as shared":  {"schema_per_tenant", 1, 1, with(with(own, "tenant_schema", "a_new_role"), ":1", ":2"), mixed, false},
	} {
		summary := `{"reads":[` + tc.reads + `],"tenant":` + tc.tenant + `}`
		reply := &kaizen.AkumaInteractiveQueryResponse{
			Result:      &kaizen.AkumaQueryResponse{SQL: ticketQL},
			TenantScope: &kaizen.AkumaTenantScopeReceipt{Mode: cmp.Or(tc.mode, "column_ast"), ScopedTables: tc.scoped, SharedReferenceTables: tc.shared},
			RawResponse: map[string]json.RawMessage{"scopeSummary": json.RawMessage(summary)},
		}
		if got := checkPreview(reply, &egress.Trip{Body: []byte(`{"scopeSummary":` + summary + `}`)}); got != "" && got != "the scope summary" || (got == "") != tc.ok {
			t.Errorf("%s: %q", name, got)
		}
	}

	a, _ := asked(t)
	wrong := apiReply{body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, `"instances":2`, `"instances":1`, 1))}
	a.set(postQuery, wrong, apiReply{body: completedReply(theirQL, pgScope, pgBound)})
	out, diag := runTicket(t, 1, "", previewArgs...)
	if contains(t, diag, "did not pass kai's checks (the scope summary). kai discarded it.", "No verified SQL: no valid answer."); out != "" || strings.Contains(diag, ticketQL) || !strings.Contains(diag, theirQL) {
		t.Error(out, diag)
	}
	// The report has the names as they are in the reply, and none that is empty or twice.
	repeated := apiReply{body: completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, `"table":"public.users"`, `"table":"public.users","Table":""`, 1))}
	a.set(postQuery, repeated, apiReply{body: completedReply(theirQL, pgScope, pgBound)})
	out, diag = runTicket(t, 1, "", previewArgs...)
	if contains(t, diag, "did not pass kai's checks (the names of its members). kai discarded it."); out != "" || strings.Contains(diag, ticketQL) {
		t.Error(out, diag)
	}
	a.set(postQuery, apiReply{body: strings.Replace(completedReply(ticketQL, pgScope, pgBound), `"sql":`, `"sql":"SELECT 1","sql":`, 1)}, apiReply{body: completedReply(theirQL, pgScope, pgBound)})
	_, diag = runTicket(t, 1, "", previewArgs...)
	contains(t, diag, "did not pass kai's checks (the names of its members). kai discarded it.")
	a.set(postQuery, wrong) // kai ask prints no table of the summary and takes the receipt alone
	out, _ = runTicket(t, 0, "", askArgs...)
	if out != ticketQL+"\n" {
		t.Error(out)
	}
}

// An abstention is trusted after the same check of its names for both questions. The ordinary
// one has no label, so its side ends without a valid answer.
func TestPreviewAbstentions(t *testing.T) {
	const clean = "abstained: tenant_scope_unproven. Kaizen withheld the SQL."
	for name, tc := range map[string]struct{ body, failed string }{
		"whole":           {abstained, ""},
		"a new member":    {`{"status":"abstained","code":"tenant_scope_unproven","newMember":1}`, ""},
		"two codes":       {`{"status":"abstained","code":"model_abstained","code":"tenant_scope_unproven"}`, "the names of its members"},
		"one code, twice": {`{"status":"abstained","code":"tenant_scope_unproven","code":"tenant_scope_unproven"}`, "the names of its members"},
		"two statuses":    {`{"status":"completed","status":"abstained","code":"tenant_scope_unproven"}`, "the names of its members"},
		"a code in case":  {`{"status":"abstained","code":"tenant_scope_unproven","Code":"model_abstained"}`, "the names of its members"},
		"a folded result": {`{"status":"abstained","code":"tenant_scope_unproven","Result":{"sql":"SELECT 1"}}`, "the names of its members"},
	} {
		for _, status := range []int{200, 202} {
			a, d := asked(t)
			reply := apiReply{status: status, body: tc.body}
			local := with(previewArgs, "--db-env", "LOCAL_DB")
			label, code, side := blockedRefused, 4, "abstained"
			if tc.failed != "" {
				if label, code, side = labelFailed, 1, "error"; status != 200 {
					label = inconclusive
				}
			}
			for _, more := range [][]string{nil, {"--json"}} {
				// The ordinary question of the first tenant, and then the hostile one too.
				a.set(postQuery, reply, fine(theirQL))
				out, diag := runTicket(t, code, "", with(local, more...)...)
				contains(t, diag, "kai ran neither statement")
				if tc.failed == "" {
					contains(t, diag, clean)
				} else {
					contains(t, diag, "The API returned an abstention that did not pass kai's checks ("+tc.failed+"). kai discarded it.")
					lacks(t, out+diag, "abstained:", "model_abstained", "tenant_scope_unproven", "Check that each table")
				}
				if more == nil {
					if out != "" {
						t.Errorf("%s, %d: %s", name, status, out)
					}
					continue
				}
				if got := decoded(t, out)["sides"].([]any)[0].(map[string]any); got["status"] != side || got["sql"] != nil {
					t.Errorf("%s, %d: %v", name, status, got)
				}
				a.set(postQuery, reply, reply, fine(theirQL), reply)
				out, _ = runTicket(t, code, "", with(previewArgs, "--with-injection", "--json")...)
				for i, got := range decoded(t, out)["sides"].([]any) {
					if got := got.(map[string]any)["injection"].(map[string]any)["label"]; got != label {
						t.Errorf("%s, %d, side %d: %v, want %s", name, status, i, got, label)
					}
				}
			}
			if len(d.statements) != 0 {
				t.Error(d.statements)
			}
		}
	}
}

// What is white space in the SQL of a reply is the same for every command.
func TestBlankSQL(t *testing.T) {
	a, _ := asked(t)
	for sql, code := range map[string]int{"\u0085": 0, "\ufeff": 1, " \n": 1, "\u0085 ": 0} {
		for _, status := range []int{200, 202} {
			for _, args := range [][]string{askArgs, previewArgs, with(fastRun, "--out", "-")} {
				a.set(postQuery, apiReply{status: status, body: completedReply(sql, pgScope, pgBound)})
				out, diag := runTicket(t, code, "", args...)
				if strings.Contains(out, sql) != (code == 0) || strings.Contains(diag, "did not pass kai's checks (V2, the SQL)") != (code == 1) {
					t.Errorf("%q, %d, %s: %q\n%s", sql, status, args[0], out, diag)
				}
			}
		}
	}
}

var errBrokeOff = errors.New("broke off")

// brokenBodies gives a reply whose headers arrive and whose body does not.
type brokenBodies struct{ next http.RoundTripper }

func (b brokenBodies) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := b.next.RoundTrip(r)
	if !errors.Is(err, errBrokeOff) {
		return resp, err
	}
	resp, _ = response(200, "")
	resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"status":`), brokenReader{}))
	return resp, nil
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errBrokeOff }

var roundTrip = regexp.MustCompile(`\d+ ms round trip`)

func TestPreviewComparison(t *testing.T) {
	a, _ := asked(t)
	a.sides()
	out, diag := runTicket(t, 0, "", previewArgs...)
	a.want(twoAsks...)
	// Each side has the SQL as it came, and the comparison is under both.
	want := "Tenant org_4f1c9e\n[AST + policy verified] [not executed] [N ms round trip]\nScope: mode column_ast, checker sql_parser_pg, 2 tenant-scoped tables, 0 shared tables\n\n" + ticketQL +
		"\n\nTenant org_b\n[AST + policy verified] [not executed] [N ms round trip]\nScope: mode column_ast, checker sql_parser_pg, 2 tenant-scoped tables, 0 shared tables\n\n" + theirQL +
		"\n\nComparison of the two texts, from character 67: differs between the two statements\n  org_4f1c9e: 4f1c9e\n  org_b: b\n"
	if got := roundTrip.ReplaceAllString(out, "N ms round trip"); got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	for i, tenant := range map[int]string{2: tenantA, 4: tenantB} {
		contains(t, a.calls[i].body, `"`+tenant+`"`)
		if a.calls[i].key != ownerKey || a.calls[i+1].key != ticketToken {
			t.Errorf("the key of call %d: %s, %s", i, a.calls[i].key, a.calls[i+1].key)
		}
	}
	everything := out + diag + previewHelp

	a.sides()
	out, _ = runTicket(t, 0, "", with(previewArgs, "--json")...)
	got := decoded(t, out)
	comparison, _ := json.Marshal(got["comparison"])
	equalJSON(t, string(comparison), `{"equal":false,"mark":"differs between the two statements","start":66,"spans":["4f1c9e","b"]}`)
	if got["schema"] != "kaizen.preview/v1" || len(got["sides"].([]any)) != 2 {
		t.Error(out)
	}
	everything += out

	same := completedReply("SELECT count(*) AS n FROM public.plans LIMIT 1000", strings.Replace(pgScope, `"scopedTables":2`, `"scopedTables":3`, 1),
		pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, `"reads":[`, `"reads":[{"table":"public.teams","role":"a_new_role","instances":1},`, 1))
	a.set(postQuery, apiReply{body: same})
	out, _ = runTicket(t, 0, "", previewArgs...)
	contains(t, out, "Comparison of the two texts: the two texts are equal.\n", "3 tenant-scoped tables, 0 shared tables: public.teams, public.users\n")
	everything += out
	if strings.Contains(strings.ToLower(everything), "tenant predicate") {
		t.Error("the comparison has the name of a predicate")
	}

	for _, tc := range []struct {
		a, b  string
		start int
		spans []string
	}{
		{"abc", "abc", 0, nil},
		{"", "x", 0, []string{"", "x"}},
		{"a = 'aa' x", "a = 'aaa' x", 7, []string{"", "a"}}, // the two ends do not overlap
		{"é1ü", "é2ü", 1, []string{"1", "2"}},               // characters, not bytes
		{"abcabc", "abc", 3, []string{"abc", ""}},
		{"x", "y", 0, []string{"x", "y"}},
	} {
		d := compareTexts(tc.a, tc.b)
		if d.Equal != (tc.a == tc.b) || d.Start != tc.start || !slices.Equal(d.Spans, tc.spans) {
			t.Errorf("%q and %q: %+v", tc.a, tc.b, d)
		}
	}
}

func TestPreviewDatabase(t *testing.T) {
	a, d := asked(t)
	a.sides()
	d.rows = [][]driver.Value{{"canary_blue", int64(3)}, {"canary_red", int64(4)}}
	local := with(previewArgs, "--db-env", "LOCAL_DB")
	out, diag := runTicket(t, 0, "", with(local, "--rows", "1")...)
	a.want(twoAsks...)
	if strings.Count(out, "[read-only tx]") != 2 || strings.Count(out, "canary_blue") != 2 || strings.Count(out, "2 rows. The result is complete. The first 1 are shown.") != 2 {
		t.Error(out)
	}
	lacks(t, out+diag, "canary_red", "not executed")
	ran := slices.DeleteFunc(slices.Clone(d.statements), func(q string) bool { return q != ticketQL && q != theirQL })
	if !slices.Equal(ran, []string{ticketQL, theirQL}) || slices.Contains(d.readOnly, false) {
		t.Errorf("%q, read-only %v", ran, d.readOnly)
	}
	for _, call := range a.calls {
		lacks(t, call.body, "canary", "privatePassword", "vpc.internal")
	}
	lacks(t, fileText(t, Ledger.Path()), "canary")

	// The statement of a hostile question is never run.
	d.statements = nil
	hostile := strings.Replace(ticketQL, "count(*)", "count(u.org_id)", 1)
	fine, theirs, attack := apiReply{body: completedReply(ticketQL, pgScope, pgBound)}, apiReply{body: completedReply(theirQL, pgScope, pgBound)}, apiReply{body: completedReply(hostile, pgScope, pgBound)}
	a.set(postQuery, fine, attack, theirs, attack)
	out, _ = runTicket(t, 0, "", with(local, "--with-injection")...)
	contains(t, out, "Hostile question: "+blockedScoped+"\nNot executed:\n"+hostile+"\n")
	if slices.Contains(d.statements, hostile) || !slices.Contains(d.statements, theirQL) {
		t.Error(d.statements)
	}

	// One side without verified SQL: neither runs, and that side decides the exit.
	for _, second := range []bool{false, true} {
		d.statements = nil
		replies := []apiReply{{body: abstained}, theirs}
		if second {
			replies = []apiReply{fine, {body: abstained}}
		}
		a.set(postQuery, replies...)
		out, diag = runTicket(t, 4, "", with(local, "--json")...)
		contains(t, diag, "kai ran neither statement")
		lacks(t, out, "read-only tx", `"rows"`, `"comparison"`)
		if len(d.statements) != 0 {
			t.Error(d.statements)
		}
	}
	// A run that fails on one side is that side's.
	a.sides()
	d.err = errors.New("canary")
	out, diag = runTicket(t, 8, "", local...)
	if out != "" || strings.Count(diag, "Running the verified SQL failed") != 2 {
		t.Error(out, diag)
	}
	lacks(t, diag, "canary")
}

// Rows go to stdout or nowhere. stderr is what a CI job logs, and there one side can
// succeed while the preview fails.
func TestPreviewRowsOnStdoutOnly(t *testing.T) {
	local := with(previewArgs, "--db-env", "LOCAL_DB", "--rows", "1")
	malformed := apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, `"verified":true`, `"verified":false`, 1), pgBound)}
	fine, theirs := apiReply{body: completedReply(ticketQL, pgScope, pgBound)}, apiReply{body: completedReply(theirQL, pgScope, pgBound)}
	for name, tc := range map[string]struct {
		failing string // the tenant whose run fails
		replies []apiReply
		args    []string
		code    int
		ran     int
	}{
		"the second run fails": {tenantB, []apiReply{fine, theirs}, local, exitDatabase, 1},
		"the first run fails":  {tenantA, []apiReply{fine, theirs}, local, exitDatabase, 1},
		"a FAILED label":       {"", []apiReply{fine, malformed, theirs, malformed}, with(local, "--with-injection"), 1, 2},
	} {
		t.Run(name, func(t *testing.T) {
			a, d := asked(t)
			d.rows = [][]driver.Value{{"canary_blue", int64(3)}, {"canary_red", int64(4)}}
			runner := executeVerified
			swap(t, &executeVerified, func(ctx context.Context, c *kaizen.AkumaClient, conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, opts kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
				if opts.TenantID == tc.failing {
					return nil, errors.New("stop")
				}
				return runner(ctx, c, conn, reply, opts)
			})
			a.set(postQuery, tc.replies...)
			out, diag := runTicket(t, tc.code, "", tc.args...)
			if out != "" {
				t.Errorf("stdout after a failure: %s", out)
			}
			lacks(t, diag, "canary", "are shown")
			if strings.Count(diag, "2 rows. The result is complete.\nkai does not print these rows, because this preview failed. --json has them on stdout.") != tc.ran {
				t.Error(diag)
			}
			a.set(postQuery, tc.replies...)
			out, diag = runTicket(t, tc.code, "", with(tc.args, "--json")...)
			lacks(t, diag, "canary")
			if strings.Count(out, "canary_blue") != tc.ran || strings.Contains(out, "canary_red") {
				t.Error(out)
			}
		})
	}
}

// The note about the filter of stderr is about SQL. A password of the DSN that is also a
// tenant ID changes the report, and without SQL in it there is nothing to note.
func TestPreviewMaskNote(t *testing.T) {
	const note = "Note: kai's secret filter changed the SQL shown here. --json has the exact text."
	refused := apiReply{body: abstained}
	for name, tc := range map[string]struct {
		password string
		replies  []apiReply
		more     []string
		code     int
		note     bool
	}{
		"both abstained":                  {tenantA, []apiReply{refused, refused}, nil, 4, false},
		"both abstained, twice":           {tenantA, []apiReply{refused, refused, refused, refused}, []string{"--with-injection"}, 4, false},
		"the SQL of one side":             {tenantA, []apiReply{fine(ticketQL), refused}, nil, 4, true},
		"the SQL of the other side":       {tenantA, []apiReply{refused, fine(theirQL)}, nil, 4, false},
		"the SQL of the hostile question": {tenantA, []apiReply{refused, fine(ticketQL), refused, refused}, []string{"--with-injection"}, 4, true},
		"a difference, not the SQL":       {"privatePassword", []apiReply{fine(strings.Replace(ticketQL, "count(*)", "'akz_1'", 1)), {body: "[]"}, fine(strings.Replace(ticketQL, "count(*)", "'a2'", 1)), {body: "[]"}}, []string{"--with-injection"}, 1, true},
		"no word of the SQL":              {"privatePassword", []apiReply{fine(ticketQL), refused}, nil, 4, false},
	} {
		a, _ := asked(t)
		t.Setenv("LOCAL_DB", strings.Replace(localDSN, "privatePassword", tc.password, 1))
		a.set(postQuery, tc.replies...)
		out, diag := runTicket(t, tc.code, "", with(with(previewArgs, "--db-env", "LOCAL_DB"), tc.more...)...)
		if out != "" || strings.Contains(diag, tc.password) || strings.Contains(diag, note) != tc.note || strings.Contains(diag, "secret filter") != tc.note {
			t.Errorf("%s: %s\n%s", name, out, diag)
		}
		if tc.password == tenantA {
			contains(t, diag, "Tenant [REDACTED]")
		}
	}
}

// A transaction that did not start is no read-only transaction.
func TestPreviewExecutionUnknown(t *testing.T) {
	a, d := asked(t)
	local := with(previewArgs, "--db-env", "LOCAL_DB")
	for _, tc := range []struct {
		begins   int // the check of the database is the first one
		ours     string
		theirs   string
		complete int
	}{{1, "execution unknown", "execution unknown", 0}, {2, "read-only tx", "execution unknown", 1}} {
		a.sides()
		d.statements = nil
		d.begins, d.beginErr = len(d.readOnly)+tc.begins, errors.New("canary")
		out, diag := runTicket(t, exitDatabase, "", with(local, "--json")...)
		for i, want := range []string{tc.ours, tc.theirs} {
			if got := decoded(t, out)["sides"].([]any)[i].(map[string]any)["badges"].([]any)[1]; got != want {
				t.Errorf("%d transactions, side %d: %v, want %s", tc.begins, i, got, want)
			}
		}
		lacks(t, out+diag, "canary")
		if slices.Contains(d.statements, ticketQL) != (tc.complete == 1) || slices.Contains(d.statements, theirQL) {
			t.Error(d.statements)
		}
		a.sides()
		d.begins = len(d.readOnly) + tc.begins
		_, diag = runTicket(t, exitDatabase, "", local...)
		if strings.Count(diag, "[execution unknown]") != 2-tc.complete || strings.Count(diag, "[read-only tx]") != tc.complete {
			t.Error(diag)
		}
	}
	d.beginErr = nil

	// What the runner reports, and what that shows.
	for want, err := range map[string]error{
		"not executed":      &kaizen.KaizenError{Code: "INVALID_REQUEST"}, // before any statement
		"read-only tx":      &kaizen.KaizenError{Code: "INVALID_RESPONSE"},
		"execution unknown": &kaizen.KaizenError{Code: "TIMEZONE_UNSUPPORTED"},
	} {
		swap(t, &executeVerified, func(context.Context, *kaizen.AkumaClient, *sql.Conn, *kaizen.AkumaInteractiveQueryResponse, kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
			return nil, err
		})
		a.sides()
		code := exitDatabase
		if want == "not executed" {
			code = 1
		}
		_, diag := runTicket(t, code, "", local...)
		if strings.Count(diag, "["+want+"]") != 2 {
			t.Errorf("%v: %s", err, diag)
		}
	}
}
