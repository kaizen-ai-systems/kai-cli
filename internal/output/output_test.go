package output

import (
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func TestRedactingWriter(t *testing.T) {
	var b strings.Builder
	w := RedactingWriter{W: &b, Secrets: []string{"opaque-credential", "host=db password=private"}}
	s := "failed kz_ABC-12._xy kzt_v1.Tok-_en.sig Bearer\topaque/@+ bEaReR  Q=9 postgres://user:p%40ss@db/path opaque-credential host=db password=private\n"
	n, err := w.Write([]byte(s))
	if err != nil || n != len(s) {
		t.Fatalf("n=%d %v", n, err)
	}
	if strings.Count(b.String(), "[REDACTED]") != 7 || !strings.Contains(b.String(), "db/path") {
		t.Fatalf("redaction: %s", b.String())
	}
	for _, part := range []string{"kz_", "kzt_v1", "ABC", "Tok", "opaque", "Q=9", "user", "p%40ss", "private"} {
		if strings.Contains(b.String(), part) {
			t.Errorf("leaked %q", part)
		}
	}
}

func TestKeyPrefix(t *testing.T) {
	key := "kz_live_" + strings.Repeat("0123456789abcdef", 4)
	if got := KeyPrefix(key); got != "kz_live_01234567…" {
		t.Errorf("issued key prefix = %q", got)
	}
	if got := KeyPrefix("kz_mint_" + key[8:]); got != "kz_mint_01234567…" {
		t.Errorf("restricted key prefix = %q", got)
	}
	for _, invalid := range []string{
		"short", "0123456789abcdef", "kz_123456789012界secret", key[:16], key[:len(key)-1], key + "a",
		"kz_live_g" + key[9:], "kz_mint_" + key[9:], "kz_mint_g" + key[9:], "kz_test_" + key[8:], "KZ_MINT_" + key[8:], "kzt_v1.tenant.signature", "user:secret@tcp(db)/test", "host=db password=secret",
	} {
		if KeyPrefix(invalid) != "***" {
			t.Errorf("unrecognized key %q was not masked", invalid)
		}
	}
}

func TestOverlappingCredentials(t *testing.T) {
	const dsn = "postgres://user:pass@host/private"
	w := RedactingWriter{Secrets: []string{"kz_prefix", dsn}}
	if got := w.Redact("kz_prefix-suffix " + dsn); got != "[REDACTED] [REDACTED]" {
		t.Fatal(got)
	}
	if got := w.Redact("prefixkz_prefix"); got != "prefix[REDACTED]" {
		t.Fatal(got)
	}
}

func TestRedactionBoundaries(t *testing.T) {
	var w RedactingWriter
	const ordinary = "Basic CRM Basic Plan Basic salary Basic secret== bypass=1 password_hint=2 flagBearer value nonBasic dXNlcjpwYXNz workz_123"
	if got := w.Redact(ordinary); got != ordinary {
		t.Fatalf("changed ordinary text: %q", got)
	}
	for _, input := range []string{
		"Basic dXNlcjpwYXNz", "Basic YTo=", "bAsIc\tYTo", "Bearer value", "pass=one", "PaSsWd=two", "kz_123",
		"user:pass phrase@tcp(db)/test", "user: pass phrase@tcp(db)/test", "user:pass\tphrase@unix(/tmp/db)/test",
		"sslpassword=secret",
		"DB_PASSWORD=secret", "db_passwd='a secret'", `"db_password":"secret"`, `"DB_PASSWD":"secret"`,
		"compasswd=2", "notpassword=x",
	} {
		if got := w.Redact("failed: " + input); got != "failed: [REDACTED]" {
			t.Errorf("redaction of %q: %q", input, got)
		}
	}
}

func TestQueryTableAndProofs(t *testing.T) {
	got := Query(&kaizen.AkumaInteractiveQueryResponse{
		Result:             &kaizen.AkumaQueryResponse{SQL: "SELECT x", Rows: []map[string]any{{"b": "two", "a": 1}, {"c": "new\nline", "a": nil}}, Warnings: []string{"limited"}},
		ConfirmedSemantics: []kaizen.AkumaConfirmedSemantic{{SourceSchema: "public", SourceTable: "orders", SourceColumn: "state", Version: 3, ProofKind: "proven_join", ID: "c1"}},
		DriftedSemantics:   []kaizen.AkumaConfirmedDecodeDrift{{Reason: "row_unreadable"}},
		TenantScope:        &kaizen.AkumaTenantScopeReceipt{Mode: "column_ast", Verified: true, ScopedTables: 1, Checker: "sql_parser_pg"},
	})
	if !strings.HasPrefix(strings.Join(strings.Fields(got), " "), "a b c 1 two NULL NULL NULL new line SQL: SELECT x") {
		t.Fatal(got)
	}
	for _, part := range []string{"limited", "public.orders.state", "proven_join", "row_unreadable", "verified=true", "column_ast", "scopedTables=1", "sql_parser_pg"} {
		if !strings.Contains(got, part) {
			t.Errorf("missing %q in %s", part, got)
		}
	}
}

func TestSplitRedaction(t *testing.T) {
	for _, secret := range []string{
		"kz_private", "kzt_v1.private.sig", "bEaReR private", "Basic dXNlcjpwYXNz",
		"postgres://user:p@ss/priVate@db/mydb", "mysql://user:private/path@host",
		"postgres://user:p?private@db/mydb", "mysql://user:p#private@host",
		"postgres://host/db?password=private&x=1", "postgres://host/?x=1&Pass=private", "db?PWD=private",
		"user:private@tcp(localhost:3306)/db", "user:private@unix(/tmp/mysql.sock)/db", "user:private phrase@tcp(db)/test",
		"user:private@/db", "user:private@tcp4(db:3306)/db", "user:private@tcp6([::1]:3306)/db",
		"passwd=private", `{"password":"private"}`, `{"Password" : "quote\" and private"}`,
		"host=db password=private", "host=db password = 'abc private'", `password=abc\ private`, "opaque-private",
	} {
		for i := 1; i < len(secret); i++ {
			var b strings.Builder
			w := RedactingWriter{W: &b, Secrets: []string{"opaque-private"}}
			for _, chunk := range []string{"first line\nfailed " + secret[:i], secret[i:]} {
				if _, err := w.Write([]byte(chunk)); err != nil {
					t.Fatal(err)
				}
				if b.String() != "first line\n" {
					t.Fatal("partial diagnostic escaped")
				}
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(b.String()), "private") || !strings.Contains(b.String(), "[REDACTED]") {
				t.Fatalf("split %d of %q: %q", i, secret, b.String())
			}
		}
	}
}

func TestRedactionChanges(t *testing.T) {
	w := &RedactingWriter{Secrets: []string{"hunter22"}}
	for s, want := range map[string]int{
		"":                                    0,
		"plain text\n":                        0,
		"already [redacted]":                  0,
		"one hunter22":                        1,
		"hunter22 and hunter22":               2,
		"[redacted] hunter22":                 1,
		"kz_live_abc":                         1,
		"a\x1b[31mb":                          1,
		"\x1b]0;x\x07 kz_live_abc hunter22 x": 3,
	} {
		if got := w.Changes(s); got != want {
			t.Errorf("%q: %d, want %d", s, got, want)
		}
	}
}
