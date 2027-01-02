//go:build unix && !solaris && !aix

package cli

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

const (
	interactivePath = "/v1/akuma/queries/interactive"
	question        = `{"status":"needs_clarification","clarification":{"question":"Which count?","clarificationToken":"opaque","expiresAt":"later","options":[{"id":"items","label":"Items"},{"id":"orders","label":"Orders"}]}}`
	completed       = `{"status":"completed","result":{"sql":"SELECT 1","rows":[{"total":1}]},"confirmedSemantics":[{"id":"c1","version":3,"sourceSchema":"public","sourceTable":"orders","sourceColumn":"status_code","proofKind":"proven_join","confirmedBy":"u1","confirmedAt":"2026-12-01T00:00:00Z","promotionRecordDigest":"sha256:p"}],"driftedSemantics":[],"tenantScope":{"mode":"column_ast","verified":true,"scopedTables":1,"sharedReferenceTables":0,"rlsArmed":false,"checker":"sql_parser_pg"}}`
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestQueryStatuses(t *testing.T) {
	setup(t)
	for _, tc := range []struct {
		body    string
		code    int
		message string
	}{
		{completed, 0, "public.orders.status_code"},
		{question, 3, "Which count?"},
		{`{"status":"unmatched","code":"source_probe_only","refusal":{"kind":"source_probe_only"}}`, 3, "source_probe_only"},
		{`{"status":"abstained","code":"tenant_scope_unproven"}`, 4, "withheld"},
		{`{"status":"abstained","result":{"sql":"","warnings":["truncated"]}}`, 4, "withheld"},
		{`{"status":"rejected","result":{"sql":"","error":"rejected kz_secret"}}`, 1, "rejected"},
		{`{"status":"future","Error":"kz_secret"}`, 1, "future"},
		{`{"status":"future","extension":1}`, 1, "future"},
	} {
		http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
			checkRequest(t, r, "POST", interactivePath, "kz_ownersecret", `{"prompt":"How many?","sourceId":"s","dialect":"postgres","mode":"sql-and-results"}`)
			return response(200, tc.body)
		})
		args := []string{"query", "How many?", "--source", "s"}
		out, diag := run(t, tc.code, "", args...)
		if !strings.Contains(diag+out, tc.message) || strings.Contains(diag, "kz_secret") || strings.Contains(diag, "opaque") {
			t.Fatalf("out %q err %q", out, diag)
		}
		if tc.code == 0 && (!strings.Contains(out, "Tenant scope") || !strings.Contains(out, "total") || !strings.Contains(out, "SQL: SELECT 1")) {
			t.Fatal(out)
		}
		out, diag = run(t, tc.code, "", append(args, "--json")...)
		equalJSON(t, out, strings.ReplaceAll(tc.body, "kz_secret", "[REDACTED]"))
		if diag != "" {
			t.Fatal(diag)
		}
	}
}

func TestInvalidSDKResponsesStayOffStdout(t *testing.T) {
	setup(t)
	for _, tc := range []struct{ cmd, body string }{
		{"query x --source s", `{"status":"abstained","result":{"sql":"SELECT private"}}`},
		{"query x --source s", `{"status":"completed","result":{"sql":"SELECT private"},"confirmedSemantics":[{}]}`},
		{"query x --source s", `{"status":"completed","result":{},"tenantScope":{"verified":false}}`},
		{"query x --source s", `{"status":"needs_clarification"}`},
		{"tenant-policy get s", `{"mode":"column_scope"}`},
		{"tenant-policy delete s", ""},
		{"unanswered s", `{"sourceId":"s","window":"7d","totalUnanswered":1,"questions":[{"promptSha256":"x","count":1,"distinctTenantCount":1,"reason":"r","scoped":true,"lastSeenAt":"now","samplePrompt":"private"}]}`},
		{"meanings list s", `{"active":[]}`},
		{"meanings suggest s", `{"mode":"discover"}`},
		{"mint-token s --tenant-value v", `{"token":"private"}`},
	} {
		http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) { return response(200, tc.body) })
		out, diag := run(t, 1, "", strings.Fields("--json "+tc.cmd)...)
		if out != "" || diag == "" || strings.Contains(diag, "private") {
			t.Errorf("%s: %q %q", tc.cmd, out, diag)
		}
	}
}

func TestTenantQuery(t *testing.T) {
	setup(t)
	t.Setenv("TENANT", "kzt_v1.tenant")
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		checkRequest(t, r, "POST", interactivePath, "kzt_v1.tenant", `{"prompt":"count","dialect":"postgres","mode":"sql-and-results"}`)
		return response(200, completed)
	})
	for _, flag := range []string{"--tenant-token-env TENANT", "--tenant-token kzt_v1.tenant"} {
		args := strings.Fields("query count " + flag)
		run(t, 0, "", args...)
		for _, extra := range []string{"--source s", "--max-rows 7", "--max-rows 0"} {
			_, diag := run(t, 2, "", append(args, strings.Fields(extra)...)...)
			if !strings.Contains(diag, "tenant-scoped queries cannot include --source or --max-rows") {
				t.Fatalf("%s %s: %s", flag, extra, diag)
			}
		}
		run(t, 2, "", strings.Fields("query "+flag)...)
	}
}

// Manual MySQL and MariaDB sources both use dialect mysql and return SQL only.
func TestMySQLTenantQuery(t *testing.T) {
	setup(t)
	t.Setenv("TENANT", "kzt_v1.tenant")
	args := strings.Fields("query count --tenant-token-env TENANT --dialect mysql --mode sql-only")
	for mode, sql := range map[string]string{
		"column_ast":        "SELECT COUNT(*) FROM billing.invoices i WHERE i.tenant_id = CAST('acme' AS BINARY)",
		"schema_per_tenant": "SELECT COUNT(*) FROM org_a.invoices",
	} {
		body := `{"status":"completed","result":{"sql":"` + sql + `"},"tenantScope":{"mode":"` + mode + `","verified":true,"scopedTables":1,"sharedReferenceTables":0,"rlsArmed":false,"checker":"sql_parser_mysql"}}`
		http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
			checkRequest(t, r, "POST", interactivePath, "kzt_v1.tenant", `{"prompt":"count","dialect":"mysql","mode":"sql-only"}`)
			return response(200, body)
		})
		out, diag := run(t, 0, "", args...)
		receipt := "Tenant scope: verified=true mode=" + mode + " scopedTables=1 sharedReferenceTables=0 rlsArmed=false checker=sql_parser_mysql\n"
		if !strings.Contains(out, "SQL: "+sql+"\n") || !strings.Contains(out, receipt) || diag != "" {
			t.Fatalf("%s: out %q err %q", mode, out, diag)
		}
		out, diag = run(t, 0, "", append(args, "--json")...)
		equalJSON(t, out, body)
		if diag != "" {
			t.Fatal(diag)
		}
	}
}

func TestInteractiveAndExplicitConsumption(t *testing.T) {
	setup(t)
	t.Setenv("KAIZEN_API_KEY", "")
	t.Setenv("TENANT", "kzt_v1.tenant")
	var keys []string
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			checkRequest(t, r, "POST", interactivePath, "kzt_v1.tenant", `{"prompt":"count","dialect":"mysql","mode":"sql-only"}`)
			return response(200, question)
		}
		keys = append(keys, key)
		checkRequest(t, r, "POST", interactivePath, "kzt_v1.tenant", `{"clarificationToken":"opaque","optionId":"orders"}`)
		return response(200, completed)
	})
	args := strings.Fields("query count --interactive --tenant-token-env TENANT --dialect mysql --mode sql-only")
	out, diag := run(t, 0, "2\n", append(args, "--json")...)
	equalJSON(t, out, completed)
	if !strings.Contains(diag, "Orders") || strings.Contains(diag, "opaque") {
		t.Fatal(diag)
	}
	run(t, 0, "", "query", "--clarification-token", "opaque", "--option", "orders", "--tenant-token", "kzt_v1.tenant")
	run(t, 3, "", args...)
	run(t, 2, "unknown\n", args...)
	if len(keys) != 2 || keys[0] == keys[1] || !uuidV4.MatchString(keys[0]) || !uuidV4.MatchString(keys[1]) {
		t.Fatal(keys)
	}
	t.Setenv("TENANT", "")
	run(t, 1, "", args...)
}

func TestClarificationFlagsAndIdempotency(t *testing.T) {
	setup(t)
	const follow = "query --clarification-token opaque --option orders"
	const confirm = "meanings confirm s --verification-id v --expected-version 0"
	const key = "2367de47-b6de-4c51-8075-16d6aa74a324"
	for _, extra := range []string{"prompt", "--source s", "--mode sql-only", "--dialect postgres", "--interactive", "--interactive=false", "--max-rows 1"} {
		run(t, 2, "", strings.Fields(follow+" "+extra)...)
	}
	run(t, 2, "", "query", "prompt", "--source", "s", "--idempotency-key", key)
	for _, cmd := range []string{follow, confirm} {
		for _, bad := range []string{"bad", "2367de47-b6de-1c51-8075-16d6aa74a324", "2367de47-b6de-4c51-c075-16d6aa74a324"} {
			run(t, 2, "", strings.Fields(cmd+" --idempotency-key "+bad)...)
		}
	}
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		checkRequest(t, r, "POST", interactivePath, "kz_ownersecret", `{"clarificationToken":"opaque","optionId":"orders"}`)
		if r.Header.Get("Idempotency-Key") != key {
			t.Fatal("missing supplied key")
		}
		return response(200, completed)
	})
	run(t, 0, "", strings.Fields(follow+" --idempotency-key "+key)...)
}

func TestNumericOptionIDAndDescription(t *testing.T) {
	setup(t)
	const q = `{"status":"needs_clarification","clarification":{"question":"\u001b[31mWhich?\u001b[0m","clarificationToken":"opaque","expiresAt":"later","options":[{"id":"2","label":"Items","description":"Order\u0007 line items"},{"id":"orders","label":"Orders"}]}}`
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Idempotency-Key") == "" {
			return response(200, q)
		}
		checkRequest(t, r, "POST", interactivePath, "kz_ownersecret", `{"clarificationToken":"opaque","optionId":"2"}`)
		return response(200, completed)
	})
	_, diag := run(t, 0, "2\n", "query", "count", "--source", "s", "--interactive")
	if !strings.Contains(diag, "Order line items") || !strings.Contains(diag, "Choose a number") || strings.ContainsAny(diag, "\x1b\a") || strings.Contains(diag, "[31m") {
		t.Fatal(diag)
	}
}

func TestQueryPrecisionAndTerminalControls(t *testing.T) {
	setup(t)
	const body = `{"status":"completed","result":{"sql":"\u001b[31mSELECT id\u001b[0m","rows":[{"\u001b[2Jid":9223372036854775807,"name":"A\u0007B\u009b34mC"}],"explanation":"ok\u0008","warnings":["\u001b]0;hidden\u0007warning"]}}`
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return response(200, body)
	})
	out, _ := run(t, 0, "", "query", "ids", "--source", "s")
	if !strings.Contains(out, "9223372036854775807") || !strings.Contains(out, "ABC") || strings.ContainsAny(out, "\x1b\a\b\u009b[") || strings.Contains(out, "hidden") {
		t.Fatal(out)
	}
	out, _ = run(t, 0, "", "query", "ids", "--source", "s", "--json")
	equalJSON(t, out, body)
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return response(200, `{"sql":"SELECT 1","explanation":"\u001b[2Jone\u001b[0m\u0007"}`)
	})
	out, _ = run(t, 0, "", "explain", "SELECT 1")
	if out != "one\n" {
		t.Fatal(out)
	}
}

func TestJSONQueryDiagnosticOnly(t *testing.T) {
	setup(t)
	const body = `{"status":"rejected","result":{"sql":"","error":"failure password=private Basic dXNlcjpwYXNz kz_hidden","rows":[{"id":9223372036854775807,"error":"kz_row"}]},"extension":"kzt_v1.keep"}`
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return response(200, body)
	})
	out, diag := run(t, 1, "", "--json", "query", "prompt", "--source", "s")
	equalJSON(t, out, strings.Replace(body, "password=private Basic dXNlcjpwYXNz kz_hidden", "[REDACTED] [REDACTED] [REDACTED]", 1))
	if !strings.Contains(out, "9223372036854775807") || diag != "" {
		t.Fatalf("out=%s diag=%s", out, diag)
	}
	const variants = `{"status":"completed","error":"kz_secret","Error":"","result":{"sql":"SELECT 1","error":"kz_secret","Error":"","rows":[{"error":"kz_row"}]},"eRRor":"kz_secret"}`
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return response(200, variants)
	})
	out, _ = run(t, 0, "", "--json", "query", "prompt", "--source", "s")
	equalJSON(t, out, strings.ReplaceAll(variants, "kz_secret", "[REDACTED]"))
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return response(200, strings.Replace(question, "opaque", "kz_keep", 1))
	})
	out, _ = run(t, 3, "", "--json", "query", "prompt", "--source", "s")
	if !strings.Contains(out, "kz_keep") {
		t.Fatal(out)
	}
}
