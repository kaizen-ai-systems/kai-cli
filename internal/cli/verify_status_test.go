package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const (
	verifySQL     = "SELECT 1"
	verifyReceipt = `"tenantScope":{"mode":"column_ast","verified":true,"scopedTables":1,"sharedReferenceTables":0,"rlsArmed":false,"checker":"sql_parser_pg"},` +
		`"rowBound":{"cap":1000,"sqlLimit":1000,"source":"saved","probe":false,"probeRequested":false},` +
		`"scopeSummary":{"version":1,"detail":"outline","complete":true,"text":"Reads one table.","reads":[],"tenant":{"state":"all_scoped","rls":false},"structure":{"repeatedTables":[]},"filters":[],"unlisted":{"kinds":[]},"grouping":[],"units":[],"sort":[]}`
)

// provenReply is a completed reply with these members in its result.
func provenReply(result string) string {
	return `{"status":"completed","result":{` + result + `},` + verifyReceipt + `}`
}

// serverRules are rules that the CLI has a copy of. A test of the server in the
// root module gives the same verdicts on the same file.
type serverRules struct {
	SQLValidation struct {
		Status                       int
		ContentType, RequestID, Body string
	}
	ProofCodes []string
	EnumKeys   []struct {
		Type, Key string
		Valid     bool
	}
	SessionSettings []struct {
		Setting string
		Valid   bool
	}
}

func readServerRules(t *testing.T) (rules serverRules) {
	t.Helper()
	data, err := os.ReadFile(packageDir + "/testdata/server_rules.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rules); err != nil || len(rules.ProofCodes) == 0 || len(rules.EnumKeys) < 40 || len(rules.SessionSettings) < 15 {
		t.Fatalf("testdata/server_rules.json: %v", err)
	}
	return rules
}

func TestServerRules(t *testing.T) {
	rules := readServerRules(t)
	if !slices.Equal(rules.ProofCodes, proofCodes) {
		t.Errorf("proof codes %v, want %v", proofCodes, rules.ProofCodes)
	}
	for _, tc := range rules.SessionSettings {
		if got := config.ValidTicketSetting(tc.Setting); got != tc.Valid {
			t.Errorf("the setting %q is valid: %t", tc.Setting, got)
		}
	}
}

// The CLI refuses a key in a file exactly when the server refuses it in a
// contract, whether the file has it with quotes or without.
func TestMeaningsKeyRulesPinned(t *testing.T) {
	for _, tc := range readServerRules(t).EnumKeys {
		if got := validMeaningsKey(tc.Type, tc.Key); got != tc.Valid {
			t.Errorf("the %s key %q is valid: %t", tc.Type, tc.Key, got)
		}
		key := tc.Key
		if tc.Type == "integer" && strings.TrimSpace(key) != key {
			continue // no part of an unquoted scalar
		}
		if tc.Type == "string" {
			var err error
			if key, err = kyaml.Quote(tc.Key); err != nil {
				if tc.Valid {
					t.Errorf("%q cannot be written: %v", tc.Key, err)
				}
				continue
			}
		}
		f, err := compileMeanings([]byte("version: 1\ntables:\n  s:\n    t:\n      columns:\n        c:\n          enum:\n            type: " + tc.Type + "\n            values: {" + key + ": x}\n"))
		if (err == nil) != tc.Valid {
			t.Errorf("a file with the %s key %q: %v", tc.Type, tc.Key, err)
		}
		if err == nil && f.contract.Tables["s"]["t"].Columns["c"].Enum.Values[tc.Key] != "x" {
			t.Errorf("the key %q came out as %v", tc.Key, f.contract)
		}
	}
}

type wireReply struct {
	status  int
	body    string
	header  map[string]string
	broken  error // of the body, after its bytes
	nothing error // no response
}

func jsonReply(status int, body string) wireReply {
	return wireReply{status: status, body: body, header: map[string]string{"Content-Type": "application/json", "X-Request-ID": "req-1"}}
}

type brokenBody struct{ err error }

func (b brokenBody) Read([]byte) (int, error) { return 0, b.err }

// observe sends one case through the SDK and the transport.
func observe(t *testing.T, sql string, replies ...wireReply) (class verifyClass, sdk *kaizen.AkumaInteractiveQueryResponse, call *egress.Call, waited time.Duration) {
	t.Helper()
	setup(t)
	ledger := egress.NewLedger(t.TempDir())
	t.Cleanup(ledger.Close)
	http.DefaultTransport = egress.New(transport(func(*http.Request) (*http.Response, error) {
		r := replies[0]
		if len(replies) > 1 {
			replies = replies[1:]
		}
		if r.nothing != nil {
			return nil, r.nothing
		}
		resp := &http.Response{StatusCode: r.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(r.body))}
		if r.broken != nil {
			resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(r.body), brokenBody{r.broken}))
		}
		for name, value := range r.header {
			resp.Header.Set(name, value)
		}
		return resp, nil
	}), ledger)
	client := kaizen.NewClient(&kaizen.ClientConfig{APIKey: "kzt_v1.a.b", BaseURL: "https://api.example"})
	call = &egress.Call{Command: "verify", Kind: egress.Verify}
	retries := verifyRetries{sleep: func(_ context.Context, d time.Duration) error { waited += d; return nil }}
	class, err := retries.send(t.Context(), call, sql, func(ctx context.Context) (err error) {
		sdk, err = client.Akuma.VerifyTenantSQL(ctx, &kaizen.AkumaVerifyTenantSQLRequest{SQL: sql, Dialect: kaizen.DialectPostgres})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return class, sdk, call, waited
}

func TestTransportObservesStatus(t *testing.T) {
	refusal := readServerRules(t).SQLValidation
	server := wireReply{status: refusal.Status, body: refusal.Body, header: map[string]string{"Content-Type": refusal.ContentType, "X-Request-ID": refusal.RequestID}}
	with := func(r wireReply, name, value string) wireReply {
		header := map[string]string{name: value}
		for k, v := range r.header {
			if k != name {
				header[k] = v
			}
		}
		r.header = header
		return r
	}
	const ok = `"sql":"SELECT 1"`
	const other = `"sql":"SELECT 2"`
	abstained := func(more string) wireReply { return jsonReply(200, `{"status":"abstained"`+more+`}`) }
	busy := with(jsonReply(503, `{}`), "Retry-After", "1")

	for name, tc := range map[string]struct {
		replies []wireReply
		want    verifyClass
		trips   int
		sdk     bool // the SDK's whole call returns a reply, which a check of it could count
	}{
		"verified":                {[]wireReply{jsonReply(200, provenReply(ok))}, verified, 1, true},
		"tenant scope":            {[]wireReply{abstained(`,"code":"tenant_scope_unproven"`)}, notVerified, 1, true},
		"row bound":               {[]wireReply{abstained(`,"code":"row_bound_unproven"`)}, notVerified, 1, true},
		"reporting contract":      {[]wireReply{abstained(`,"code":"reporting_contract_unproven"`)}, notVerified, 1, true},
		"join fan-out":            {[]wireReply{abstained(`,"code":"join_fanout_unproven","result":null`)}, notVerified, 1, true},
		"placeholder result":      {[]wireReply{abstained(`,"code":"tenant_scope_unproven","result":{"sql":"","warnings":["cut"]}`)}, notVerified, 1, true},
		"sql_validation":          {[]wireReply{server}, notVerified, 1, false},
		"202 with a completed":    {[]wireReply{jsonReply(202, provenReply(ok))}, unresolved, 1, true},
		"503, then verified":      {[]wireReply{busy, jsonReply(200, provenReply(ok))}, verified, 2, true},
		"503, then refused":       {[]wireReply{busy, busy, busy, server}, notVerified, 4, false},
		"four times 503":          {[]wireReply{busy, busy, busy, busy, jsonReply(200, provenReply(ok))}, unresolved, 4, false},
		"503 without the header":  {[]wireReply{jsonReply(503, `{}`), jsonReply(200, provenReply(ok))}, unresolved, 1, false},
		"503 with a date":         {[]wireReply{with(busy, "Retry-After", "Fri, 01 Jan 2027 00:00:00 GMT"), server}, unresolved, 1, false},
		"503 with a fraction":     {[]wireReply{with(busy, "Retry-After", "1.5"), server}, unresolved, 1, false},
		"429":                     {[]wireReply{with(jsonReply(429, `{}`), "Retry-After", "1"), jsonReply(200, provenReply(ok))}, unresolved, 1, false},
		"302":                     {[]wireReply{jsonReply(302, ``)}, unresolved, 1, false},
		"401":                     {[]wireReply{jsonReply(401, `{"error":"sql_validation","request_id":"req-1"}`)}, unresolved, 1, false},
		"404":                     {[]wireReply{jsonReply(404, `{"error":"sql_validation","request_id":"req-1"}`)}, unresolved, 1, false},
		"500":                     {[]wireReply{jsonReply(500, `{}`)}, unresolved, 1, false},
		"network error":           {[]wireReply{{nothing: errors.New("reset")}}, unresolved, 1, false},
		"network error, then 200": {[]wireReply{{nothing: errors.New("reset")}, jsonReply(200, provenReply(ok))}, unresolved, 1, false},

		// A 400 that is not exactly the server's envelope.
		"400 plain text":            {[]wireReply{with(jsonReply(400, `sql_validation`), "Content-Type", "text/plain")}, unresolved, 1, false},
		"400 JSON as text":          {[]wireReply{with(server, "Content-Type", "text/plain")}, unresolved, 1, false},
		"400 without a media type":  {[]wireReply{with(server, "Content-Type", "")}, unresolved, 1, false},
		"400 malformed":             {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":"req-1"`)}, unresolved, 1, false},
		"400 and a second value":    {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":"req-1"} {}`)}, unresolved, 1, false},
		"400 array":                 {[]wireReply{jsonReply(400, `[{"error":"sql_validation","request_id":"req-1"}]`)}, unresolved, 1, false},
		"400 with a code":           {[]wireReply{jsonReply(400, `{"error":"sql_validation","code":"x","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 with a third member":   {[]wireReply{jsonReply(400, `{"error":"sql_validation","detail":"x","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 with a detail":         {[]wireReply{jsonReply(400, `{"error":"sql_validation: detail","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 error twice":           {[]wireReply{jsonReply(400, `{"error":"other","error":"sql_validation","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 error twice, reversed": {[]wireReply{jsonReply(400, `{"error":"sql_validation","error":"other","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 error twice, escaped":  {[]wireReply{jsonReply(400, `{"\u0065rror":"other","error":"sql_validation","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 request_id twice":      {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":"req-1","request_id":"req-1"}`)}, unresolved, 1, false},
		"400 empty request_id":      {[]wireReply{with(jsonReply(400, `{"error":"sql_validation","request_id":""}`), "X-Request-ID", "")}, unresolved, 1, false},
		"400 odd request_id":        {[]wireReply{with(jsonReply(400, `{"error":"sql_validation","request_id":"a b"}`), "X-Request-ID", "a b")}, unresolved, 1, false},
		"400 other request_id":      {[]wireReply{with(server, "X-Request-ID", "req-2")}, unresolved, 1, false},
		"400 request_id a number":   {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":1}`)}, unresolved, 1, false},
		"400 nested":                {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":{"a":"b"}}`)}, unresolved, 1, false},
		"400 over 1 KiB":            {[]wireReply{jsonReply(400, `{"error":"sql_validation","request_id":"req-1"}`+strings.Repeat(" ", 1<<10))}, unresolved, 1, false},

		// An abstention that no failed proof gave.
		"no code":                   {[]wireReply{abstained("")}, unresolved, 1, true},
		"empty code":                {[]wireReply{abstained(`,"code":""`)}, unresolved, 1, true},
		"model_abstained":           {[]wireReply{abstained(`,"code":"model_abstained"`)}, unresolved, 1, true},
		"decode_unproven":           {[]wireReply{abstained(`,"code":"decode_unproven"`)}, unresolved, 1, true},
		"unknown code":              {[]wireReply{abstained(`,"code":"later_unproven"`)}, unresolved, 1, true},
		"code beside a receipt":     {[]wireReply{abstained(`,"code":"tenant_scope_unproven",` + verifyReceipt)}, unresolved, 1, false},
		"code beside SQL":           {[]wireReply{abstained(`,"code":"tenant_scope_unproven","result":{"sql":"SELECT 1"}`)}, unresolved, 1, false},
		"SQL in the placeholder":    {[]wireReply{abstained(`,"code":"tenant_scope_unproven","result":{"SQL":"","warnings":["cut"]}`)}, unresolved, 1, false},
		"rejected":                  {[]wireReply{jsonReply(200, `{"status":"rejected","result":{"sql":"","error":"no"}}`)}, unresolved, 1, true},
		"Code beside code":          {[]wireReply{abstained(`,"code":"tenant_scope_unproven","Code":""`)}, unresolved, 1, true},
		"Status beside status":      {[]wireReply{abstained(`,"code":"tenant_scope_unproven","Status":"completed"`)}, unresolved, 1, true},
		"a later member of a reply": {[]wireReply{abstained(`,"code":"tenant_scope_unproven","later":1`)}, notVerified, 1, true},

		// A completed reply that is not bound to the statement by its exact bytes.
		"another statement":          {[]wireReply{jsonReply(200, provenReply(other))}, unresolved, 1, false},
		"sql other, SQL sent":        {[]wireReply{jsonReply(200, provenReply(other+`,"SQL":"SELECT 1"`))}, unresolved, 1, true},
		"SQL other, sql sent":        {[]wireReply{jsonReply(200, provenReply(`"SQL":"SELECT 2",`+ok))}, unresolved, 1, true},
		"SQL sent, sql other":        {[]wireReply{jsonReply(200, provenReply(`"SQL":"SELECT 1",`+other))}, unresolved, 1, false},
		"sql sent, SQL other":        {[]wireReply{jsonReply(200, provenReply(ok+`,"SQL":"SELECT 2"`))}, unresolved, 1, false},
		"Sql alone":                  {[]wireReply{jsonReply(200, provenReply(`"Sql":"SELECT 1"`))}, unresolved, 1, true},
		"long s alone":               {[]wireReply{jsonReply(200, provenReply("\"\u017fql\":\"SELECT 1\""))}, unresolved, 1, true},
		"empty code of a completed":  {[]wireReply{jsonReply(200, `{"code":"",`+provenReply(ok)[1:])}, unresolved, 1, true},
		"null code of a completed":   {[]wireReply{jsonReply(200, `{"code":null,`+provenReply(ok)[1:])}, unresolved, 1, false},
		"Code of a completed":        {[]wireReply{jsonReply(200, `{"Code":"x",`+provenReply(ok)[1:])}, unresolved, 1, true},
		"error, then an empty ERROR": {[]wireReply{jsonReply(200, provenReply(ok+`,"error":"failed","ERROR":""`))}, unresolved, 1, true},
		"empty ERROR, then error":    {[]wireReply{jsonReply(200, provenReply(ok+`,"ERROR":"","error":"failed"`))}, unresolved, 1, false},
		"ERROR, then an empty error": {[]wireReply{jsonReply(200, provenReply(ok+`,"ERROR":"failed","error":""`))}, unresolved, 1, true},
		"empty error, then ERROR":    {[]wireReply{jsonReply(200, provenReply(ok+`,"error":"","ERROR":"failed"`))}, unresolved, 1, false},
		"empty Error alone":          {[]wireReply{jsonReply(200, provenReply(ok+`,"Error":""`))}, unresolved, 1, true},
		"ERROR alone":                {[]wireReply{jsonReply(200, provenReply(ok+`,"ERROR":"failed"`))}, unresolved, 1, false},
		"error alone":                {[]wireReply{jsonReply(200, provenReply(ok+`,"error":"failed"`))}, unresolved, 1, false},
		"empty error alone":          {[]wireReply{jsonReply(200, provenReply(ok+`,"error":""`))}, unresolved, 1, true},
		"null error":                 {[]wireReply{jsonReply(200, provenReply(ok+`,"error":null`))}, unresolved, 1, true},
		"blank error":                {[]wireReply{jsonReply(200, provenReply(ok+`,"error":"  "`))}, unresolved, 1, true},
		"no scope summary":           {[]wireReply{jsonReply(200, strings.Replace(provenReply(ok), `"scopeSummary"`, `"later"`, 1))}, unresolved, 1, false},

		// A 200 that says two things, or breaks off.
		"status twice":            {[]wireReply{jsonReply(200, `{"status":"completed","status":"abstained","code":"tenant_scope_unproven"}`)}, unresolved, 1, true},
		"status twice, reversed":  {[]wireReply{jsonReply(200, `{"status":"abstained","status":"completed","code":"tenant_scope_unproven"}`)}, unresolved, 1, false},
		"status twice, escaped":   {[]wireReply{jsonReply(200, `{"\u0073tatus":"completed","status":"abstained","code":"tenant_scope_unproven"}`)}, unresolved, 1, true},
		"code twice":              {[]wireReply{abstained(`,"code":"model_abstained","code":"tenant_scope_unproven"`)}, unresolved, 1, true},
		"code twice, reversed":    {[]wireReply{abstained(`,"code":"tenant_scope_unproven","code":"model_abstained"`)}, unresolved, 1, true},
		"repeat in the result":    {[]wireReply{jsonReply(200, provenReply(other+`,`+ok))}, unresolved, 1, true},
		"breaks off":              {[]wireReply{{status: 200, body: provenReply(ok), broken: errors.New("reset"), header: server.header}}, unresolved, 1, false},
		"over 1 MiB":              {[]wireReply{jsonReply(200, provenReply(ok)+strings.Repeat(" ", 1<<20))}, unresolved, 1, true},
		"an array":                {[]wireReply{jsonReply(200, `[`+provenReply(ok)+`]`)}, unresolved, 1, false},
		"abstained, then garbage": {[]wireReply{jsonReply(200, `{"status":"abstained","code":"tenant_scope_unproven"} x`)}, unresolved, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			class, sdk, call, _ := observe(t, verifySQL, tc.replies...)
			if class != tc.want || len(call.Trips) != tc.trips {
				t.Errorf("class %s after %d trips, want %s after %d", class, len(call.Trips), tc.want, tc.trips)
			}
			if (sdk != nil) != tc.sdk {
				t.Errorf("the SDK returns a reply: %t", sdk != nil)
			}
			if sdk != nil && sdk.Status == "completed" && sdk.Result.SQL != verifySQL {
				t.Errorf("the SDK reads the statement %q", sdk.Result.SQL)
			}
			if call.Last().Unique && (strings.Contains(name, "twice") && call.Last().Status == 200 || name == "repeat in the result" || name == "breaks off" || name == "over 1 MiB") {
				t.Error("the bytes count as unique")
			}
		})
	}

	// encoding/json reads a broken byte and half of a surrogate pair as U+FFFD.
	for name, text := range map[string]string{"byte": "SELECT '\xff'", "surrogate": `SELECT '\ud800'`} {
		class, sdk, _, _ := observe(t, "SELECT '\ufffd'", jsonReply(200, provenReply(`"sql":"`+text+`"`)))
		if class != unresolved || sdk == nil {
			t.Errorf("%s: %s, SDK %v", name, class, sdk)
		}
	}
	if classifyVerify(nil, verifySQL, nil) != unresolved {
		t.Error("a call without a trip has a class")
	}
}

func TestVerifyRetryBudget(t *testing.T) {
	reply := func(after string) wireReply {
		r := jsonReply(503, `{}`)
		r.header["Retry-After"] = after
		return r
	}
	for after, want := range map[string]time.Duration{"0": 3 * time.Second, "1": 3 * time.Second, "7": 21 * time.Second, "999999": 90 * time.Second} {
		if _, _, call, waited := observe(t, verifySQL, reply(after)); waited != want || len(call.Trips) != 4 {
			t.Errorf("Retry-After %s: waited %v in %d trips", after, waited, len(call.Trips))
		}
	}
	// The budget is one for all cases of a run.
	setup(t)
	ledger := egress.NewLedger(t.TempDir())
	defer ledger.Close()
	http.DefaultTransport = egress.New(transport(func(*http.Request) (*http.Response, error) {
		resp, _ := response(503, "{}")
		resp.Header.Set("Retry-After", "30")
		return resp, nil
	}), ledger)
	client := kaizen.NewClient(&kaizen.ClientConfig{APIKey: "kzt_v1.a.b", BaseURL: "https://api.example"})
	retries := verifyRetries{sleep: func(context.Context, time.Duration) error { return nil }}
	for i, want := range []int{4, 2, 1} {
		call := &egress.Call{Kind: egress.Verify}
		class, err := retries.send(t.Context(), call, verifySQL, func(ctx context.Context) error {
			_, err := client.Akuma.VerifyTenantSQL(ctx, &kaizen.AkumaVerifyTenantSQLRequest{SQL: verifySQL, Dialect: kaizen.DialectPostgres})
			return err
		})
		if err != nil || class != unresolved || len(call.Trips) != want {
			t.Errorf("case %d: %s %v after %d trips, want %d", i, class, err, len(call.Trips), want)
		}
	}
	if retries.waited != maxVerifyWait {
		t.Errorf("waited %v", retries.waited)
	}
	// An interrupt ends the wait.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
