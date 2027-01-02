//go:build unix && !solaris && !aix

package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	setup(t)
	const (
		base           = "/v1/akuma/"
		src            = base + "sources"
		decodes        = src + "/s/confirmed-decodes"
		policy         = src + "/s/tenant-policy"
		tokenPath      = src + "/s/tenant-tokens"
		policyInput    = `{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text"}`
		policyResponse = `{"sourceId":"s","policyRevision":2,"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text","rlsSessionSetting":null,"tenantSchemaPrefix":null,"allowedTables":[],"sharedReferenceTables":[],"sharedReferenceSchemas":[],"createdAt":"now","updatedAt":"now"}`
		mint           = `{"sourceId":"s","mode":"column_scope","policyRevision":1,"expiresAt":"later","token":"kzt_v1.Ex_am-ple.S1g_-"}`
		inline         = `{"kind":"inline_dictionary","sourceSchema":"public","sourceTable":"orders","sourceColumn":"status","codeToMeaning":{"a":"Active","c":"Closed"}}`
		unicodeInline  = `{"kind":"inline_dictionary","sourceSchema":"public","sourceTable":"orders","sourceColumn":"status","codeToMeaning":{"\uD83D\uDE00":"Active","codecolumn":"\\uD800","\uFFFD":"Closed"}}`
		lookup         = `{"sourceSchema":"public","sourceTable":"orders","sourceColumn":"status","lookupSchema":"public","lookupTable":"statuses","codeColumn":"code","labelColumn":"label"}`
		refused        = `{"verdict":"Inconclusive","reason":"missing","failedCheck":"","checks":[]}`
		questions      = `{"sourceId":"s","window":"7d","totalUnanswered":0,"questions":[]}`
	)
	cases := []struct{ cmd, method, path, body, reply string }{
		{"sources list", "GET", src, "", `{"sources":[],"sampleAvailable":true}`},
		{"sources sample", "POST", src + "/sample", "{}", `{"status":"ok","sourceId":"s"}`},
		{"sources sync s", "POST", src + "/s/sync", "{}", `{"status":"ok"}`},
		{"sources delete s", "DELETE", src + "/s", "", `{"status":"ok"}`},
		{"explain --file " + inputFile(t, "SELECT 1"), "POST", base + "explain", `{"sql":"SELECT 1"}`, `{"sql":"SELECT 1","explanation":"one"}`},
		{"explain SELECT", "POST", base + "explain", `{"sql":"SELECT"}`, `{"sql":"SELECT","explanation":"select"}`},
		{"metrics list s", "GET", base + "metric-definitions?sourceId=s", "", `{"definitions":[]}`},
		{"metrics forget m", "DELETE", base + "metric-definitions/m", "", `{"definition":{"id":"m"}}`},
		{"tenant-policy get s", "GET", policy, "", policyResponse},
		{"tenant-policy set s --file " + inputFile(t, policyInput), "PUT", policy, policyInput, policyResponse},
		{"tenant-policy set s --file " + inputFile(t, strings.TrimSuffix(policyInput, "}")+`,"rlsSessionSetting":null}`), "PUT", policy, policyInput, policyResponse},
		{"tenant-policy delete s", "DELETE", policy, "", ""},
		{"mint-token s --tenant-value v", "POST", tokenPath, `{"tenantValue":"v","ttlSeconds":3600}`, mint},
		{"mint-token s --ttl 90 --tenant-schema org_a", "POST", tokenPath, `{"tenantSchema":"org_a","ttlSeconds":90}`, strings.Replace(mint, "column_scope", "schema_per_tenant", 1)},
		{"unanswered s", "GET", src + "/s/unanswered-questions?limit=50&scope=all&window=7d", "", questions},
		{"unanswered s --window 24h --limit 5 --scope scoped", "GET", src + "/s/unanswered-questions?limit=5&scope=scoped&window=24h", "", strings.Replace(questions, "7d", "24h", 1)},
		{"meanings list s", "GET", decodes, "", `{"active":[],"drifted":[]}`},
		{"meanings suggest s", "POST", decodes + "/suggest", "{}", `{"mode":"discover","lookupCandidates":[],"inlineCandidates":[]}`},
		{"meanings check s --lookup-file " + inputFile(t, lookup), "POST", decodes + "/check", strings.Replace(lookup, "{", `{"kind":"lookup_table",`, 1), refused},
		{"meanings check s --lookup-file " + inputFile(t, strings.TrimSuffix(lookup, "}")+`,"categoryOrScope":null}`), "POST", decodes + "/check", strings.Replace(lookup, "{", `{"kind":"lookup_table",`, 1), refused},
		{"meanings check s --inline-file " + inputFile(t, inline), "POST", decodes + "/check", inline, refused},
		{"meanings check s --inline-file " + inputFile(t, unicodeInline), "POST", decodes + "/check", unicodeInline, refused},
		{"meanings check s --source-schema public --source-table orders --source-column status --pair a=Active --pair c=Closed", "POST", decodes + "/check", inline, refused},
		{"meanings check s --source-schema public --source-table orders --source-column status --lookup-schema public --lookup-table statuses --code-column code --label-column label", "POST", decodes + "/check", lookup, refused},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			calls := 0
			http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
				calls++
				checkRequest(t, r, tc.method, tc.path, "kz_ownersecret", tc.body)
				if tc.reply == "" {
					return response(204, "")
				}
				return response(200, tc.reply)
			})
			out, diag := run(t, 0, "", strings.Fields("--json "+tc.cmd)...)
			if calls != 1 || diag != "" || !json.Valid([]byte(out)) {
				t.Fatalf("calls=%d out=%q diag=%q", calls, out, diag)
			}
			if tc.reply != "" && !strings.HasPrefix(tc.cmd, "metrics forget") {
				equalJSON(t, out, tc.reply)
			}
		})
	}
}

func TestSourceDSN(t *testing.T) {
	path := setup(t)
	const dsn = "postgres://private:secret@db/source?x=1&y=2"
	t.Setenv("MY_DSN", dsn)
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		checkRequest(t, r, "POST", "/v1/akuma/sources", "kz_ownersecret", `{"name":"db","dialect":"postgres","connectionString":"`+dsn+`"}`)
		return response(201, `{"status":"ok","source":{"lastError":"`+dsn+`"}}`)
	})
	args := strings.Fields("sources create --name db --dialect postgres")
	for _, flags := range [][]string{{"--dsn-env", "MY_DSN"}, {"--dsn-stdin"}} {
		out, diag := run(t, 0, dsn+"\n", append(append(args, flags...), "--json")...)
		if !json.Valid([]byte(out)) || strings.Contains(out+diag, "private") {
			t.Fatalf("%q %q", out, diag)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected config write")
	}
	const opaque = "user:secret@tcp(db:3306)/private"
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		return response(400, `{"error":"failed to open `+opaque+`"}`)
	})
	for _, flags := range [][]string{{"--dsn-stdin"}, {"--dsn-stdin", "--json"}} {
		out, diag := run(t, 1, opaque, append(args, flags...)...)
		if strings.Contains(out+diag, "secret") || strings.Contains(out+diag, "private") {
			t.Fatalf("%q %q", out, diag)
		}
	}
	run(t, 1, "", append(args, "--dsn-stdin")...)
}

func TestSourceDiagnosticsOnly(t *testing.T) {
	setup(t)
	const source = `{"name":"kz_inventory","status":"ready","lastError":"user:secret@/db"}`
	for _, tc := range []struct{ command, reply string }{
		{"sources list", `{"sources":[` + source + `]}`},
		{"sources sync s", `{"status":"kz_status","source":` + source + `}`},
	} {
		http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
			return response(200, tc.reply)
		})
		out, _ := run(t, 0, "", strings.Fields("--json "+tc.command)...)
		if !strings.Contains(out, `"name":"kz_inventory"`) || !strings.Contains(out, `"lastError":"[REDACTED]"`) ||
			strings.HasPrefix(tc.command, "sources sync") && !strings.Contains(out, `"status":"kz_status"`) {
			t.Fatalf("%s: %s", tc.command, out)
		}
	}
}

func TestMintTokenRejectsInvalidUTF8(t *testing.T) {
	setup(t)
	out, diag := run(t, 2, "", "--json", "mint-token", "s", "--tenant-value", "org_\xff")
	if out != "" || !strings.Contains(diag, "--tenant-value") || !strings.Contains(diag, "UTF-8") {
		t.Fatalf("out=%q diag=%q", out, diag)
	}
}

func TestMintTokenResponse(t *testing.T) {
	setup(t)
	const valid = "kzt_v1.header.sig"
	tokens := []string{valid, "", "kzt_v1.private", "kzt_v1..sig", "kzt_v1.private.", "kzt_v1.private.sig.extra", "kzt_v1.private.sig=", "kzt_v2.private.sig"}
	for _, control := range []string{`\u0000`, `\t`, `\n`, `\r`, `\u001b`, `\u001f`, `\u007f`, `\u009b`, `\u2028`, `\u2029`, `\u202e`} {
		tokens = append(tokens, "kzt_v1.private"+control+"tail.sig")
	}
	for _, token := range tokens {
		body := `{"sourceId":"s","mode":"column_scope","policyRevision":1,"expiresAt":"later","token":"` + token + `"}`
		http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
			return response(200, body)
		})
		for _, args := range []string{"mint-token s --tenant-value v", "--json mint-token s --tenant-value v"} {
			if token == valid {
				out, diag := run(t, 0, "", strings.Fields(args)...)
				if strings.HasPrefix(args, "--json") {
					equalJSON(t, out, body)
				} else if out != valid+"\n" {
					t.Fatalf("unexpected token output: %q", out)
				}
				if diag != "" {
					t.Fatal(diag)
				}
				continue
			}
			out, diag := run(t, 1, "", strings.Fields(args)...)
			if out != "" || !strings.Contains(diag, "invalid tenant token") || strings.Contains(diag, "private") {
				t.Fatalf("%s with %q: %q %q", args, token, out, diag)
			}
		}
	}
}

func TestConfirmRevoke(t *testing.T) {
	setup(t)
	const (
		path     = "/v1/akuma/sources/s/confirmed-decodes/"
		summary  = `{"confirmedDecode":{"id":"d","sourceId":"s","version":1,"supersededVersion":null,"state":"human_confirmed","replayed":false,"target":{"sourceSchema":"public","sourceTable":"orders","sourceColumn":"status"},"confirmedAt":"now","digests":{"evidenceDigest":"e","proposalDigest":"p","verificationDigest":"v","objectSchemaFingerprint":"o","targetBindingDigest":"t","promotionRecordDigest":"r"}}}`
		supplied = "2367de47-b6de-4c51-8075-16d6aa74a324"
	)
	var keys []string
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if strings.HasSuffix(r.URL.Path, "/revoke") {
			checkRequest(t, r, "POST", path+"d/revoke", "kz_ownersecret", `{"expectedActiveVersion":1}`)
		} else {
			checkRequest(t, r, "POST", path+"confirm", "kz_ownersecret", `{"verificationId":"v","expectedActiveVersion":0}`)
		}
		return response(200, summary)
	})
	args := strings.Fields("meanings confirm s --verification-id v --expected-version 0")
	run(t, 0, "", args...)
	run(t, 0, "", args...)
	run(t, 0, "", append(args, "--idempotency-key", supplied)...)
	run(t, 0, "", "meanings", "revoke", "s", "d", "--expected-version", "1")
	if len(keys) != 4 || keys[0] == keys[1] || !uuidV4.MatchString(keys[0]) || !uuidV4.MatchString(keys[1]) || keys[2] != supplied || keys[3] != "" {
		t.Fatal(keys)
	}
}

func TestSuggestTable(t *testing.T) {
	setup(t)
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		checkRequest(t, r, "POST", "/v1/akuma/sources/s/confirmed-decodes/suggest", "kz_ownersecret", "{}")
		return response(200, `{"mode":"discover","lookupCandidates":[{"sourceSchema":"public","sourceTable":"orders","sourceColumn":"status","lookupSchema":"public","lookupTable":"statuses","codeColumn":"id","labelColumn":"name","reason":"foreign_key","alreadyConfirmed":true}],"inlineCandidates":[{"sourceSchema":"public","sourceTable":"products","sourceColumn":"status","sourceType":"integer","estimatedDistinct":0,"alreadyConfirmed":false}]}`)
	})
	out, _ := run(t, 0, "", "meanings", "suggest", "s", "--table", "public.orders", "--json")
	if !strings.Contains(out, "orders") || !strings.Contains(out, `"inlineCandidates":[]`) {
		t.Fatal(out)
	}
}

func TestStrictRequestFiles(t *testing.T) {
	setup(t)
	const policy = `{"mode":"column_scope","tenantColumn":"org","tenantValueType":"text",`
	const binding = `{"sourceSchema":"public","sourceTable":"orders","sourceColumn":"status",`
	const lookup = binding + `"lookupSchema":"public","lookupTable":"statuses","codeColumn":"id","labelColumn":"name",`
	for _, tc := range []struct{ command, data string }{
		{"tenant-policy set s --file", policy + `"allowedTables":["public.orders"],"allowedTables":[]}`},
		{"tenant-policy set s --file", policy + `"allowedTables":["public.orders"],"AllowedTables":[]}`},
		{"tenant-policy set s --file", policy + `"allowedTables":["public.orders"],"allowedTable\u017f":[]}`},
		{"tenant-policy set s --file", policy + `"allowedTables":null}`},
		{"tenant-policy set s --file", policy + `"allowedTables":[null]}`},
		{"tenant-policy set s --file", policy + `"sharedReferenceTables":[null]}`},
		{"tenant-policy set s --file", policy + `"sharedReferenceTables":null}`},
		{"tenant-policy set s --file", policy + `"sharedReferenceSchemas":null}`},
		{"tenant-policy set s --file", policy + `"allowedTables":["public.\uD800"]}`},
		{"tenant-policy set s --file", policy + `"allowedTables":["public.` + "\xff" + `"]}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":"` + "\xff" + `","b":"two"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"\uD800":"one","b":"two"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":"\uDFFF","b":"two"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":"\uD800\u0041","b":"two"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":"\uD800x\uDC00","b":"two"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":"one","\u0061":"two","b":"other"}}`},
		{"meanings check s --inline-file", binding + `"codeToMeaning":{"a":null,"b":"other"}}`},
		{"meanings check s --inline-file", binding + `"categoryOrScope":null,"codeToMeaning":{"a":"one","b":"two"}}`},
		{"meanings check s --lookup-file", lookup + `"guardrails":{"maxRows":1,"maxRows":2}}`},
		{"meanings check s --lookup-file", lookup + `"guardrails":{"allowTables":null}}`},
		{"meanings check s --lookup-file", lookup + `"guardrails":null}`},
		{"meanings check s --lookup-file", lookup + `"scopeColumn":null}`},
		{"meanings check s --lookup-file", lookup + `"codeToMeaning":null}`},
	} {
		run(t, 2, "", append(strings.Fields(tc.command), inputFile(t, tc.data))...)
	}
	for _, field := range []string{"lookupSchema", "lookupTable", "codeColumn", "labelColumn", "scopeColumn", "LookupTable", `code\u0043olumn`} {
		data := binding + `"` + field + `":"","codeToMeaning":{"a":"one","b":"two"}}`
		run(t, 2, "", "meanings", "check", "s", "--inline-file", inputFile(t, data))
	}
}
