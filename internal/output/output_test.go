package output

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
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

// Plain keeps the order of what was written before it, and strips controls.
func TestPlain(t *testing.T) {
	key := "kz_live_" + strings.Repeat("0123456789abcdef", 4)
	var b strings.Builder
	w := RedactingWriter{W: &b, Secrets: []string{key, "e"}}
	fmt.Fprint(&w, "unfinished ", key)
	if err := w.Plain("The key " + KeyPrefix(key) + "\x1b[2J works\n"); err != nil {
		t.Fatal(err)
	}
	if b.String() != "unfinish[REDACTED]d [REDACTED]The key kz_live_01234567… works\n" {
		t.Fatalf("%q", &b)
	}
}

// Value masks credentials by their form and knows no registered secret, so it
// shows a value in the same way before and after something was typed.
func TestValue(t *testing.T) {
	key := "kz_live_" + strings.Repeat("0123456789abcdef", 4)
	for _, tc := range [][2]string{
		{"https://api.example.com/v2", "https://api.example.com/v2"},
		{"https://api.example.com/kz_live_secret1234567890", "https://api.example.com/[REDACTED]"},
		{"https://api.example.com/t/kzt_v1.a.b/v2", "https://api.example.com/t/[REDACTED]"},
		{"kz_mint_secret", "[REDACTED]"},
		{"/home/kz_live_secret1234567890/kai/config.json", "/home/[REDACTED]"},
		{"a profile\x1b[2J", "a profile"},
		// A key inside a word.
		{"my_" + key, "my_[REDACTED]"},
		{"my" + key, "my[REDACTED]"},
		{"mykz_live_secret", "my[REDACTED]"},
		{"https://api.example.com/foo_" + key + "/v2", "https://api.example.com/foo_[REDACTED]"},
		{"/srv/foo_kz_test_secret/kai/config.json", "/srv/foo_[REDACTED]"},
		{"foo_KZ_secret", "foo_[REDACTED]"},
		{"fookzt_v1.a.b", "foo[REDACTED]"},
		{"foo_k\x1b[0mz_live_secret", "foo_[REDACTED]"},
		{"workz_123", "workz_123"},
		{"https://api.example.com/workz_123", "https://api.example.com/workz_123"},
		// Only the part before the path of an http URL can hold user information.
		{"https://api.example.com/@team/v2", "https://api.example.com/@team/v2"},
		{"https://api.example.com/team@/v2", "https://api.example.com/team@/v2"},
		{"http://localhost:8080/a:b@c/@tcp/v2", "http://localhost:8080/a:b@c/@tcp/v2"},
		{"https://user:pass@api.example.com/v2", "https[REDACTED]api.example.com/v2"},
		{"HTTPS://user:p@ss@api.example.com/@team/v2", "HTTPS[REDACTED]api.example.com/@team/v2"},
		{"https://api.example.com/@team/password=secret", "https://api.example.com/@team/[REDACTED]"},
		// The password of a DSN can hold a raw slash.
		{"postgres://user:p/ss@host/db", "postgres[REDACTED]host/db"},
		{"user:p/ss@tcp(host)/db", "[REDACTED]"},
		{"/home/me/@team/kai/config.json", "/home/me/@team/kai/config.json"},
		// A key inside a password does not hide the end of the credential.
		{"https://alice:private_kz_live_example@api.example.com/v2", "https[REDACTED]api.example.com/v2"},
		{"https://alice:private_kz_live_example@api.example.com/@team/foo_kz_live_x", "https[REDACTED]api.example.com/@team/foo_[REDACTED]"},
		{"https://private_kzt_v1.a.b@api.example.com", "https[REDACTED]api.example.com"},
		{"postgres://alice:pri/vate_" + key + "@db/app", "postgres[REDACTED]db/app"},
		{"alice:private_kz_live_example@tcp(db)/app", "[REDACTED]"},
		{"alice:private phrase_kz_live_example@unix(/tmp/db)/app", "[REDACTED]"},
		{"password='private phrase_kz_live_example' host=db", "[REDACTED] host=db"},
		{`{"password":"private_kz_live_example"}`, "{[REDACTED]}"},
	} {
		if got := MaskCredentials(tc[0]); got != tc[1] {
			t.Errorf("%q: %q, want %q", tc[0], got, tc[1])
		}
		for _, secrets := range [][]string{
			nil,
			{"e", "api", "@", "", "https://api.example.com"},
			{"kz_123", "kz_live_secret", "password=secret", "\x1b[200~" + key, key},
		} {
			var b strings.Builder
			w := RedactingWriter{W: &b, Secrets: secrets}
			if err := w.Plain("<"); err != nil {
				t.Fatal(err)
			}
			if err := w.Value(tc[0]); err != nil {
				t.Fatal(err)
			}
			if err := w.Plain(">"); err != nil {
				t.Fatal(err)
			}
			if b.String() != "<"+tc[1]+">" {
				t.Errorf("%q with %q: %q, want %q", tc[0], secrets, &b, tc[1])
			}
		}
	}
}

func TestErrnoName(t *testing.T) {
	for want, err := range map[string]error{
		"EIO":           fmt.Errorf("sync: %w", &os.PathError{Op: "sync", Path: "x", Err: syscall.EIO}),
		"ENOTTY":        syscall.ENOTTY,
		"EDQUOT":        syscall.EDQUOT,
		"unknown error": errors.New("canary"),
		fmt.Sprintf("errno %d", int(syscall.EPIPE)): syscall.EPIPE,
	} {
		if got := ErrnoName(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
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
	// A key inside a password, also one that is a registered secret.
	w.Secrets = append(w.Secrets, "kz_live_example", "private_kz_live_example")
	key := "kz_live_" + strings.Repeat("0123456789abcdef", 4)
	for input, want := range map[string]string{
		"https://alice:private_kz_live_example@api.example.com/v2": "https[REDACTED]api.example.com/v2",
		"https://alice:private_" + key + "@api.example.com/v2":     "https[REDACTED]api.example.com/v2",
		"postgres://alice:private_kz_live_example@db/app":          "postgres[REDACTED]db/app",
		"alice:private_kz_live_example@tcp(db)/app":                "[REDACTED]",
		"alice:private phrase_" + key + "@tcp(db)/app":             "[REDACTED]",
		"password='private phrase_" + key + "' host=db":            "[REDACTED] host=db",
		"https://api.example.com/workz_123/v2":                     "https://api.example.com/workz_123/v2",
	} {
		if got := w.Redact(input); got != want {
			t.Errorf("%q: %q, want %q", input, got, want)
		}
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
		"compasswd=2", "notpassword=x", "kz_live_" + strings.Repeat("a", 64) + "/x",
	} {
		if got := w.Redact("failed: " + input); got != "failed: [REDACTED]" {
			t.Errorf("redaction of %q: %q", input, got)
		}
	}
	for _, kind := range []string{"live", "mint"} {
		key := "kz_" + kind + "_" + strings.Repeat("a", 64)
		if got := w.Redact("open /foo_" + key + "/x: foo" + key); got != "open /foo_[REDACTED] foo[REDACTED]" {
			t.Errorf("a key inside a word: %q", got)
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

func TestLine(t *testing.T) {
	if got := Line("a\tb\nc\r\n\x1b[31md\x00"); got != "a b c d" {
		t.Errorf("%q", got)
	}
}

func TestSQLBlock(t *testing.T) {
	got, err := SQLBlock("SELECT 'a  b' FROM t\nWHERE "+strings.Repeat("x", 25), 2, 12)
	if want := "  SELECT 'a \n  b' FROM t\n  WHERE\n  xxxxxxxxxx\n  xxxxxxxxxx\n  xxxxx"; err != nil || got != want {
		t.Errorf("%q, %v", got, err)
	}
	for _, sql := range []string{"", "SELECT\t1", "SELECT 1\x1b[2J", "SELECT '\u00e9'", "SELECT 1\r"} {
		if got, err := SQLBlock(sql, 2, 100); err == nil || got != "" {
			t.Errorf("%q was not refused: %q", sql, got)
		}
	}
}
