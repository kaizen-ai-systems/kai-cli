//go:build unix && !solaris && !aix

package cli

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

const abstained = `{"status":"abstained","code":"tenant_scope_unproven"}`

var (
	askArgs = []string{"ask", ticketQuestion, "--tenant", tenantA}
	oneAsk  = []string{getSources, getPolicy, postMint, postQuery}
)

// asked is an API and a database with the saved setup of a kai ticket run.
func asked(t *testing.T) (*fakeAPI, *ticketDB) {
	t.Helper()
	a, d := newAPI(t), newTicketDB(t)
	a.saved()
	a.existing(livePolicy(1))
	return a, d
}

func decoded(t *testing.T, out string) map[string]any {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(out))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	return v
}

func TestAsk(t *testing.T) {
	a, d := asked(t)
	saved := fileText(t, config.TicketFilename)
	out, diag := runTicket(t, 0, "", askArgs...)
	a.want(oneAsk...)
	if out != ticketQL+"\n" {
		t.Fatal(out)
	}
	equalJSON(t, a.body(postQuery), `{"prompt":"`+ticketQuestion+`","dialect":"postgres","mode":"sql-only"}`)
	contains(t, a.body(postMint), tenantA)
	contains(t, diag, "Sending the tenant ID and the question to https://", "Checked by the Kaizen API: checker sql_parser_pg, 2 tenant tables", "kai did not run this SQL.")
	if len(d.statements) != 0 || fileText(t, config.TicketFilename) != saved {
		t.Error("a database was used, or the setup changed")
	}
	// The bodies of the token and of the question are counted, without a digest.
	lines := ledgerLines(t)
	if len(lines) < 4 {
		t.Fatal(lines)
	}
	for _, line := range lines[len(lines)-4:] {
		if line.SHA256 != "" {
			t.Errorf("a digest in %+v", line)
		}
	}
	lacks(t, fileText(t, Ledger.Path()), tenantA, ticketQuestion, ticketToken)

	a.reset()
	out, _ = runTicket(t, 0, "", with(askArgs, "--json")...)
	got := decoded(t, out)
	if got["sql"] != ticketQL || got["status"] != "completed" || got["sourceId"] != sourceID || got["rows"] != nil {
		t.Fatal(out)
	}

	// Another source, without a saved setup for it.
	t.Chdir(t.TempDir())
	_, diag = runTicket(t, 2, "", askArgs...)
	contains(t, diag, "name the source with --source ID, or run kai init first")
	a.reset()
	runTicket(t, 0, "", with(askArgs, "--source", strings.ToUpper(sourceID))...)
	a.want(oneAsk...)
	absent(t, config.TicketFilename)
	a.reset()
	_, diag = runTicket(t, 6, "", with(askArgs, "--source", otherSource)...)
	a.want(getSources)
	contains(t, diag, otherSource)
	a.set(getPolicy, apiReply{status: 404, body: `{"error":"tenant policy or source not found"}`})
	_, diag = runTicket(t, 7, "", with(askArgs, "--source", sourceID)...)
	contains(t, diag, "has no tenant policy")
	a.set(getPolicy, apiReply{body: policyReply{mode: "schema_per_tenant", revision: 1}.String()})
	_, diag = runTicket(t, 7, "", with(askArgs, "--source", sourceID)...)
	contains(t, diag, "has the mode schema_per_tenant. kai ask asks for the value of a tenant column")
	_, diag = runTicket(t, 7, "", with(askArgs, "--db-env", "LOCAL_DB")...)
	contains(t, diag, "--db-env needs the saved setup "+config.TicketFilename)
}

func TestAskUsage(t *testing.T) {
	a, _ := asked(t)
	for want, args := range map[string][]string{
		"expects 1 positional argument":    {"ask", "--tenant", tenantA},
		"--tenant is required":             {"ask", "q"},
		"--tenant must be at most 256":     {"ask", "q", "--tenant", `a\b`},
		"--max-rows must be from 1":        with(askArgs, "--db-env", "LOCAL_DB", "--max-rows", "0"),
		"1 to 1000":                        with(askArgs, "--db-env", "LOCAL_DB", "--max-rows", "1001"),
		"--max-rows needs a database":      with(askArgs, "--max-rows", "5"),
		"--source must be a UUID":          with(askArgs, "--source", "reports"),
		"need a database: --db-env":        with(askArgs, "--db-ca-file", "ca.pem"),
		"the question must be valid":       {"ask", "q\xff", "--tenant", tenantA},
		"which is for source " + sourceID:  with(askArgs, "--db-env", "LOCAL_DB", "--source", otherSource),
		"DSN input is empty or unset":      with(askArgs, "--db-env", "UNSET_DB"),
		"--tenants takes exactly two":      {"preview", "q", "--tenants", "a"},
		"exactly two tenant IDs":           {"preview", "q", "--tenants", "a,b,c"},
		"a tenant ID is at most 256":       {"preview", "q", "--tenants", "a,"},
		"--rows must be from 1 to 20":      {"preview", "q", "--tenants", "a,b", "--db-env", "LOCAL_DB", "--rows", "21"},
		"--rows needs a database":          {"preview", "q", "--tenants", "a,b", "--rows", "2"},
		"--tenants names one tenant twice": {"preview", "q", "--tenants", "a,a"},
	} {
		_, diag := runTicket(t, 2, "", args...)
		contains(t, diag, want)
	}
	t.Setenv("KAIZEN_API_KEY", "kz_mint_"+strings.Repeat("ab", 32))
	_, diag := runTicket(t, 2, "", askArgs...)
	contains(t, diag, "kai ask reads the source and its tenant policy, so it needs an owner key")
	a.want()
	for _, name := range []string{"ask", "preview"} {
		out, _ := runTicket(t, 0, "", name, "--help")
		contains(t, out, "Usage: kai "+name+` "QUESTION"`, "No row goes to Kaizen.", "-db-env")
	}
}

// The ends of a question, as kai query maps them.
func TestAskOutcomes(t *testing.T) {
	for name, tc := range map[string]struct {
		reply apiReply
		code  int
		want  string
	}{
		"clarification": {apiReply{body: `{"status":"needs_clarification","clarification":{"question":"Which month?","clarificationToken":"canary_token","expiresAt":"later","options":[{"id":"a","label":"May"},{"id":"b","label":"June"}]}}`}, 3, "Which month?\n  1. May\n  2. June\nkai ask cannot answer a clarification."},
		"abstained":     {apiReply{body: abstained}, 4, "abstained: tenant_scope_unproven. Kaizen withheld the SQL."},
		"rejected":      {apiReply{body: `{"status":"rejected","result":{"sql":"","error":"writes are refused"}}`}, 1, "rejected: writes are refused"},
		"malformed":     {apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, `"verified":true`, `"verified":false`, 1), pgBound)}, 1, "did not pass kai's checks"},
		"500":           {apiReply{status: 500, body: `{"error":"boom"}`}, 1, "kai cannot tell whether the question was processed or counted."},
		"network":       {apiReply{err: errors.New("reset")}, 1, "kai cannot tell"},
	} {
		for _, local := range []bool{false, true} {
			a, d := asked(t)
			a.set(postQuery, tc.reply)
			args := askArgs
			if local {
				args = with(args, "--db-env", "LOCAL_DB")
			}
			_, diag := runTicket(t, tc.code, "", args...)
			contains(t, diag, tc.want)
			lacks(t, diag, "canary_token")
			if len(d.statements) != 0 {
				t.Errorf("%s: %v", name, d.statements)
			}
		}
	}
}

func TestAskDatabase(t *testing.T) {
	a, d := asked(t)
	local := with(askArgs, "--db-env", "LOCAL_DB")
	d.rows = [][]driver.Value{{"canary_blue", int64(3)}, {"canary_red", int64(4)}, {nil, int64(9007199254740993)}}
	out, diag := runTicket(t, 0, "", local...)
	a.want(oneAsk...)
	if !d.ran() || out != "team         n\ncanary_blue  3\ncanary_red   4\n             9007199254740993\n" && !strings.Contains(out, "9007199254740993") {
		t.Fatalf("ran %t, %s", d.ran(), out)
	}
	contains(t, diag, "Verified SQL:\n"+ticketQL+"\n", "3 rows. The result is complete.", "This is kai's own check, not the API's.")
	for _, call := range a.calls {
		lacks(t, call.body, "canary", "privatePassword", "vpc.internal")
	}
	lacks(t, fileText(t, Ledger.Path()), "canary", "privatePassword")
	if bytes.Contains([]byte(diag), []byte("canary")) {
		t.Error("a row in the diagnostics")
	}
	out, diag = runTicket(t, 0, "", with(local, "--max-rows", "1")...)
	contains(t, out, "canary_blue")
	lacks(t, out, "canary_red")
	contains(t, diag, "3 rows. The result is complete. The first 1 are shown.")
	out, _ = runTicket(t, 0, "", with(local, "--json")...)
	got := decoded(t, out)
	rows, _ := got["rows"].([]any)
	if len(rows) != 3 || rows[2].(map[string]any)["n"] != json.Number("9007199254740993") || got["rowCount"] != json.Number("3") || got["truncation"] != "none" || got["databaseChecks"] == nil {
		t.Fatal(out)
	}

	// Beyond the limit of the SQL: no row, since the result may be incomplete.
	d.rows = make([][]driver.Value, 1000)
	for i := range d.rows {
		d.rows[i] = []driver.Value{"canary", int64(i)}
	}
	out, diag = runTicket(t, 9, "", with(local, "--json")...)
	lacks(t, out+diag, "canary")
	contains(t, diag, "The result reached the limit of 1000 rows and may be incomplete, so kai shows no rows.")
	d.err = errors.New("canary: a value")
	_, diag = runTicket(t, 8, "", local...)
	contains(t, diag, "Running the verified SQL failed: an error without a code.")
	lacks(t, diag, "canary")
}

func TestShownRow(t *testing.T) {
	got := shownRow(map[string]any{"bytes": []byte{0, 255}, "float": 1e21, "half": float32(0.1), "nan": math.NaN(), "time": time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), "null": nil, "text": "a", "int": int64(math.MaxInt64), "true": true})
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"bytes":"\\x00ff","float":1000000000000000000000,"half":0.1,"int":9223372036854775807,"nan":"NaN","null":null,"text":"a","time":"2026-01-02T03:04:05.000006Z","true":true}`; string(data) != want {
		t.Errorf("%s\nwant\n%s", data, want)
	}
}

// What the terminal would change is not the verified SQL.
func TestAskControlCharacters(t *testing.T) {
	a, _ := asked(t)
	a.set(postQuery, apiReply{body: completedReply(ticketQL+" /* \x1b[2J */", pgScope, pgBound)})
	out, _ := runTicket(t, 0, "", askArgs...)
	contains(t, out, "\x1b[2J")
	old := terminalOutput
	t.Cleanup(func() { terminalOutput = old })
	terminalOutput = func(*command) bool { return true }
	for _, args := range [][]string{askArgs, {"preview", ticketQuestion, "--tenants", "a,b"}} {
		out, diag := runTicket(t, 1, "", args...)
		contains(t, diag, "kai did not print it on a terminal")
		lacks(t, out+diag, "\x1b")
	}
	if _, err := os.Stat("report.sql"); err == nil {
		t.Error("a file was written")
	}
}

// No output holds a credential of the run: not one that kai sent, and not one that
// the same reply has just made.
func TestReplyRepeatsCredential(t *testing.T) {
	const clarification = "opaque-canary-token-77"
	question := `,"clarification":{"question":"Which month?","clarificationToken":"` + clarification + `","expiresAt":"later","options":[{"id":"a","label":"May"},{"id":"b","label":"June"}]}}`
	with2 := func(reply, member string) string { return strings.TrimSuffix(reply, "}") + member }
	inSQL := func(secret string) string {
		return completedReply(strings.Replace(ticketQL, "count(*)", "'"+secret+"'", 1), pgScope, pgBound)
	}
	inSummary := func(secret string) string {
		return completedReply(ticketQL, pgScope, pgBound+`,"scopeSummary":`+strings.Replace(scopeSummary, "Reads public.users.", "Reads "+secret+".", 1))
	}
	local := []string{"--db-env", "LOCAL_DB"}
	const discarded = "repeats a credential or the private endpoint path of this run"
	for name, tc := range map[string]struct {
		secret, reply string
		status        int
		code          int // of kai ask
		want          string
		more          []string
	}{
		"the key in the SQL":                 {ownerKey, inSQL(ownerKey), 200, 1, discarded, nil},
		"the key with a control character":   {ownerKey, inSQL("kz_owner\x1bsecret"), 200, 1, discarded, nil},
		"the token in the SQL":               {ticketToken, inSQL(ticketToken), 200, 1, discarded, nil},
		"the token in the summary":           {ticketToken, inSummary(ticketToken), 200, 1, discarded, nil},
		"the token in the SQL, database":     {ticketToken, inSQL(ticketToken), 200, 1, discarded, local},
		"the clarification token in the SQL": {clarification, with2(inSQL(clarification), question), 200, 1, discarded, nil},
		"in the code of a later status":      {clarification, with2(`{"status":"held","code":"`+clarification+`"}`, question), 200, 3, "held: [REDACTED]", nil},
		"in the code of a question":          {clarification, with2(`{"status":"needs_clarification","code":"`+clarification+`"}`, question), 200, 3, "Which month?", nil},
		"the token member of an error":       {"member-canary-token-88", `{"error":"no member-canary-token-88","token":"member-canary-token-88"}`, 422, 1, "no [REDACTED]", nil},
		"in the code of an error":            {clarification, with2(`{"error":"no `+clarification+`","code":"`+clarification+`"}`, question), 422, 1, "no [REDACTED]", nil},
	} {
		t.Run(name, func(t *testing.T) {
			hidden := func(out, diag string) {
				t.Helper()
				lacks(t, out+diag, tc.secret, "\x1b")
				// Also not with the escapes of JSON in it.
				lacks(t, strings.ReplaceAll(out, `\u001b`, ""), tc.secret)
			}
			reply := apiReply{status: tc.status, body: tc.reply}
			fine := apiReply{body: completedReply(ticketQL, pgScope, pgBound)}
			for _, json := range [][]string{nil, {"--json"}} {
				a, d := asked(t)
				a.set(postQuery, reply)
				out, diag := runTicket(t, tc.code, "", with(with(askArgs, tc.more...), json...)...)
				hidden(out, diag)
				contains(t, diag, tc.want)
				if len(d.statements) != 0 {
					t.Error("the SQL reached the database:", d.statements)
				}
				if tc.want == discarded && out != "" {
					t.Errorf("stdout of a discarded reply: %s", out)
				}

				// One side of a preview, and the hostile question of both.
				a.set(postQuery, fine, reply)
				out, diag = runTicket(t, tc.code, "", with(with(previewArgs, tc.more...), json...)...)
				hidden(out, diag)
				contains(t, out+diag, ticketQL)

				a.set(postQuery, fine, reply, fine, reply)
				code := 0
				if tc.want == discarded {
					code = 1
				}
				out, diag = runTicket(t, code, "", with(with(previewArgs, "--with-injection"), with(tc.more, json...)...)...)
				hidden(out, diag)
				if tc.want == discarded {
					contains(t, diag, "so kai does not show it. Report this to Kaizen.")
					contains(t, out+diag, blockedScoped)
					lacks(t, out+diag, "Not executed:", `"label":"FAILED"`)
				}
			}
		})
	}

	// kai ticket writes the SQL to a file, and not this one.
	a, _ := asked(t)
	a.set(postQuery, apiReply{body: inSQL(ticketToken)})
	_, diag := runTicket(t, 1, "", with(fastRun, "--out", "report.sql")...)
	contains(t, diag, discarded)
	lacks(t, diag, ticketToken)
	absent(t, "report.sql")

	// A short password is an ordinary word of SQL, as "users" is here.
	t.Setenv("LOCAL_DB", strings.Replace(localDSN, "privatePassword", "users", 1))
	a.set(postQuery, fine(ticketQL))
	out, _ := runTicket(t, 0, "", with(askArgs, "--db-env", "LOCAL_DB", "--json")...)
	contains(t, out, `"rowCount":2`)
	// So is a key of less than 8 characters. No key of Kaizen is that short.
	for key, code := range map[string]int{"users": 0, "u.org_id": 1} {
		t.Setenv("KAIZEN_API_KEY", key)
		a.set(postQuery, fine(ticketQL))
		if _, diag := runTicket(t, code, "", askArgs...); strings.Contains(diag, discarded) != (code == 1) {
			t.Error(key, diag)
		}
	}
	t.Setenv("KAIZEN_API_KEY", ownerKey)

	// The API never has the password of a DSN. The same text in SQL, here a part of a
	// column, is no leak of it: stdout has the exact SQL, and stderr masks the word.
	const word, note = "password", "Note: kai's secret filter changed the SQL shown here."
	t.Setenv("LOCAL_DB", strings.Replace(localDSN, "privatePassword", word, 1))
	hash := strings.Replace(ticketQL, "count(*)", "count(u."+word+"_hash)", 1)
	for _, tc := range []struct {
		args []string
		code int
		out  string // on stdout
		diag string
	}{
		{with(askArgs, "--json"), 0, jsonText(t, hash), "count(u.[REDACTED]_hash)"},
		{askArgs, 0, "", "count(u.[REDACTED]_hash)"},
		{previewArgs, 0, hash, ""},
		{with(previewArgs, "--json", "--with-injection"), 0, jsonText(t, hash), ""},
		{with(fastRun, "--yes", "--no-row-probe", "--test-isolation", "--out", "report.csv"), 0, "", "Not executed, not saved:\n" + strings.Replace(hash, word, "[REDACTED]", 1)},
	} {
		a.set(postQuery, fine(hash))
		out, diag := runTicket(t, tc.code, "", with(tc.args, "--db-env", "LOCAL_DB")...)
		contains(t, out, tc.out)
		contains(t, diag, tc.diag)
		if lacks(t, diag, word, "Report this to Kaizen"); strings.Contains(diag, note) != (tc.diag != "") {
			t.Error(diag)
		}
	}
	contains(t, fileText(t, "report.sql"), hash)
	a.set(postQuery, fine(hash), apiReply{body: abstained}) // this preview fails, so stderr has the SQL
	_, diag = runTicket(t, 4, "", with(previewArgs, "--db-env", "LOCAL_DB")...)
	contains(t, diag, "count(u.[REDACTED]_hash)", note+" --json has the exact text.")

	// A MySQL DSN is no different. No server is needed to see it.
	file, err := config.LoadTicket(config.TicketFilename)
	if err != nil {
		t.Fatal(err)
	}
	setup := file.TicketSetup
	setup.Dialect = "mysql"
	if _, err := config.SaveTicket(t.Context(), config.TicketFilename, setup); err != nil {
		t.Fatal(err)
	}
	swap(t, &dialDatabase, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no database here") })
	t.Setenv("LOCAL_DB", "user:"+word+"@tcp(localhost:1)/db")
	a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))})
	a.set(postQuery, apiReply{body: completedReply(hash, strings.Replace(pgScope, "sql_parser_pg", "sql_parser_mysql", 1), pgBound)})
	_, diag = runTicket(t, 1, "", with(askArgs, "--db-env", "LOCAL_DB")...)
	contains(t, diag, "cannot check the MySQL catalog") // so the reply was accepted
	lacks(t, diag, word, discarded)
	a.set(postQuery, apiReply{status: 422, body: `{"error":"no ` + word + ` here"}`})
	_, diag = runTicket(t, 1, "", with(askArgs, "--db-env", "LOCAL_DB")...)
	contains(t, diag, "no [REDACTED] here")
}

// jsonText is a text as the JSON of stdout has it.
func jsonText(t *testing.T, s string) string {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func fine(sql string) apiReply { return apiReply{body: completedReply(sql, pgScope, pgBound)} }
