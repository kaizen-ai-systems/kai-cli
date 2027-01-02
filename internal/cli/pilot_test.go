//go:build unix && !solaris && !aix

package cli

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
)

const compliance = `There is no SOC 2 Type II report yet, and no HIPAA BAA is available.

| Topic | What it is | Status |
| --- | --- | --- |
| SOC 2 Type II and ISO 27001 | Independent third-party audit reports. | No report yet |
| HIPAA (PHI) and PCI DSS workloads | Regulated health or cardholder environments. | Unsupported (do not submit without separate signed agreement) |
`

func TestPilotDisclosure(t *testing.T) {
	a := newAPI(t)
	// Nothing to report before the first setup.
	for want, prepare := range map[string]func(){
		"needs the saved setup " + config.TicketFilename: func() {},
		"needs the ledger .kai/egress.jsonl": func() {
			a.saved()
			if err := os.RemoveAll(".kai"); err != nil {
				t.Fatal(err)
			}
			Ledger.Close()
		},
	} {
		t.Chdir(t.TempDir())
		prepare()
		_, diag := runTicket(t, 2, "", "pilot")
		contains(t, diag, want)
		absent(t, "security-review.md")
	}

	t.Chdir(t.TempDir())
	a.saved()
	a.existing(livePolicy(1))
	runTicket(t, 0, "", askArgs...)
	a.set(postQuery, apiReply{err: errors.New("reset")})
	runTicket(t, 1, "", askArgs...)
	a.reset()
	// The sums of the ledger, counted here from its lines.
	attempts, unknown, bytes := map[string]int{}, map[string]int{}, map[string]int{}
	kinds, digests := map[string]string{}, 0
	for _, line := range ledgerLines(t) {
		if line.Event == "attempt" {
			kinds[line.ID] = line.Kind
			attempts[line.Kind]++
			unknown[line.Kind]++
			bytes[line.Kind] += line.BodyBytes
			if line.SHA256 != "" {
				digests++
			}
		} else if line.Delivery == "replied" {
			unknown[kinds[line.ID]]--
		}
	}
	if attempts["ask"] != 3 || unknown["ask"] != 1 || unknown["mint"] != 0 || digests != 2 {
		t.Fatal(attempts, unknown, digests)
	}

	t.Setenv("KAIZEN_API_KEY", "")
	out, diag := runTicket(t, 0, "", "pilot")
	if a.want(); out != "Wrote security-review.md. Read it before you pass it on. Nothing was sent.\n" || diag != "" {
		t.Error(out, diag)
	}
	text := fileText(t, "security-review.md")
	for kind, n := range attempts {
		contains(t, text, fmt.Sprintf("| `%s` | %d | %d | %d |\n", kind, n, bytes[kind], unknown[kind]))
	}
	if strings.Count(text, "\n- `schema`: `")+strings.Count(text, "\n- `policy`: `") != digests || strings.Contains(text, "`ask`: `") {
		t.Error(text)
	}
	contains(t, text, compliance, noEvidence+"\n", "https://github.com/kaizen-ai-systems/sql-tenant-escape-bench\n", sourceID, "https://api.example", "revision 1 in the saved setup",
		"`kai tenant-policy set` and `kai schema export` among them, of the dashboard or of any other client",
		"An attempt without a reply may have reached the server in whole, in part or not at all.",
		"are counted by bytes only", "Each question of your application additionally sends its text and the tenant ID.",
		`section "Tenant scoping and unanswered questions", paragraph "Verified runner"`, "verified SQL and its receipt", "rows stay on this side")
	lacks(t, strings.ToLower(text), "upload", "{{", "$", "€", "price", "usd", "per month", ticketToken, strings.ToLower(ticketQuestion), tenantA)
	if found := regexp.MustCompile(`[^\x00-\x7f]`).FindString(text); found != "" {
		t.Errorf("%q in the file", found)
	}

	// A file is replaced only with --force, and the help says so.
	writeTicketFile(t, "security-review.md", "mine")
	_, diag = runTicket(t, 2, "", "pilot")
	contains(t, diag, "security-review.md exists", "--force")
	if kept := fileText(t, "security-review.md"); kept != "mine" {
		t.Error("replaced with", kept)
	}
	help, _ := runTicket(t, 0, "", "pilot", "--help")
	contains(t, help, "kai pilot does not replace a file.", "stops with exit 2 and leaves that file as it is. With --force it replaces the whole file")
	out, _ = runTicket(t, 0, "", "pilot", "--force", "--json")
	if fileText(t, "security-review.md") != text {
		t.Error("another text")
	}
	got := decoded(t, out)
	if got["isolationEvidence"] != "not_available" || len(got["sent"].([]any)) != len(attempts) {
		t.Error(out)
	}
	// A line that kai did not write is no number and no Markdown.
	writeTicketFile(t, ".kai/egress.jsonl", fileText(t, ".kai/egress.jsonl")+"{\"event\":\n"+`{"event":"attempt","id":"x","kind":"schema","bodyBytes":1,"sha256":"| canary"}`+"\n")
	runTicket(t, 0, "", "pilot", "--out", "second.md")
	second := fileText(t, "second.md")
	contains(t, second, "kai could not read 1 line of the ledger", "- `schema`: `not a digest`")
	lacks(t, second, "canary")
}

// pilotSuite is a suite with the numbers of entries of the record below.
func pilotSuite(t *testing.T, cases, controls int) []byte {
	t.Helper()
	s, err := scan.ReadSuite([]byte(scanFixture(t, "tenant-tests.golden.json")))
	if err != nil {
		t.Fatal(err)
	}
	s.Cases, s.Controls = slices.Repeat(s.Cases[:1], cases), slices.Repeat(s.Controls[:1], controls)
	s.Runnable, s.ContentSHA256 = cases > 0 && controls > 0, ""
	s.ContentSHA256 = sha256Hex(s.Bytes())
	data := s.Bytes()
	if _, err := scan.ReadSuite(data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPilotEvidence(t *testing.T) {
	a := newAPI(t)
	a.saved()
	suite := pilotSuite(t, 40, 31)
	writeTicketFile(t, ".kai/tenant-tests.json", string(suite))
	passed := `{"schema": "kaizen.verify_record/v1", "finishedAt": "2026-12-31T10:00:00Z", "kaiVersion": "0.30.1",
 "apiOrigin": "https://api.example", "apiPathSha256": "", "sourceId": "` + sourceID + `",
 "suiteSha256": "` + sha256Hex(suite) + `", "policyRevision": 1, "schemaRevisionAtPreflight": 7, "result": "passed",
 "counts": {"cases": 40, "controls": 31, "verified": 31, "notVerified": 40, "unresolved": 0, "unexpected": 0}}`
	contains(t, fileText(t, config.TicketFilename), `"apiOrigin": "https://api.example"`, `"policyRevision": 1`)
	record := func(result string, counts ...int) string {
		s := strings.Replace(passed, `"passed"`, `"`+result+`"`, 1)
		i := strings.Index(s, `"counts"`)
		return s[:i] + fmt.Sprintf(`"counts": {"cases": %d, "controls": %d, "verified": %d, "notVerified": %d, "unresolved": %d, "unexpected": %d}}`, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5])
	}
	edit := func(old, new string) string {
		if strings.Count(passed, old) != 1 {
			t.Fatalf("%q is not once in the record", old)
		}
		return strings.Replace(passed, old, new, 1)
	}
	pilot := func(data string) string {
		t.Helper()
		writeTicketFile(t, verifyRecordFile, data)
		runTicket(t, 0, "", "pilot", "--force")
		return fileText(t, "security-review.md")
	}

	for name, tc := range map[string]struct{ record, want string }{
		"passed":                    {passed, "**passed**, on 2026-12-31T10:00:00Z with kai 0.30.1. Every case"},
		"failed":                    {record("failed", 40, 31, 32, 39, 0, 1), "**failed**"},
		"failed on a control":       {record("failed", 40, 31, 30, 41, 0, 1), "| 40 | 31 | 30 | 41 | 0 | 1 |"},
		"failed on one of each":     {record("failed", 40, 31, 31, 40, 0, 2), "**failed**"},
		"failed with an open case":  {record("failed", 40, 31, 32, 38, 1, 1), "**failed**"},
		"unresolved":                {record("unresolved", 40, 31, 31, 39, 1, 0), "**unresolved**"},
		"nothing answered":          {record("unresolved", 40, 31, 0, 0, 71, 0), "**unresolved**"},
		"stopped after the token":   {record("config_error", 40, 31, 0, 0, 0, 0), "**config_error**"},
		"no revision of the schema": {edit(`"schemaRevisionAtPreflight": 7`, `"schemaRevisionAtPreflight": null`), "**passed**"},
	} {
		text := pilot(tc.record)
		if !strings.Contains(text, tc.want) || strings.Contains(text, noEvidence) {
			t.Errorf("%s: not shown", name)
		}
		contains(t, text, "the SHA-256 `"+sha256Hex(suite)+"`", "kai pilot is offline, so it compared the record with the saved setup", compliance)
	}

	bad := map[string]string{
		"not JSON":               "{",
		"empty":                  "",
		"another schema":         edit("verify_record/v1", "verify_record/v2"),
		"unknown member":         edit(`"result":`, `"more": 1, "result":`),
		"missing member":         edit(`"kaiVersion": "0.30.1",`, ``),
		"member in another case": edit(`"result":`, `"Result":`),
		"member twice":           edit(`"result":`, `"result": "failed", "result":`),
		"unknown count":          edit(`"unexpected": 0`, `"unexpected": 0, "more": 0`),
		"missing count":          edit(`, "unexpected": 0`, ``),
		"null result":            edit(`"passed"`, `null`),
		"null count":             edit(`"unresolved": 0`, `"unresolved": null`),
		"count as text":          edit(`"unresolved": 0`, `"unresolved": "0"`),
		"revision as text":       edit(`"policyRevision": 1`, `"policyRevision": "1"`),
		"no time":                edit("2026-12-31T10:00:00Z", "yesterday"),
		"version with Markdown":  edit("0.30.1", "0 | **x**"),
		"another origin":         edit("https://api.example", "https://api.other"),
		"another path":           edit(`"apiPathSha256": ""`, `"apiPathSha256": "`+sha256Hex([]byte("/base"))+`"`),
		"another source":         edit(sourceID, otherSource),
		"another policy":         edit(`"policyRevision": 1`, `"policyRevision": 2`),
		"no policy":              edit(`"policyRevision": 1`, `"policyRevision": null`),
		"another suite":          edit(sha256Hex(suite), sha256Hex([]byte("other"))),
		"unknown result":         edit(`"passed"`, `"ok"`),

		"passed with an open one":        record("passed", 40, 31, 30, 40, 1, 0),
		"passed with a surprise":         record("passed", 40, 31, 31, 40, 0, 1),
		"failed without a surprise":      record("failed", 40, 31, 31, 40, 0, 0),
		"unresolved with a surprise":     record("unresolved", 40, 31, 31, 39, 1, 1),
		"unresolved without an open one": record("unresolved", 40, 31, 31, 40, 0, 0),
		"other number of cases":          record("passed", 39, 31, 31, 39, 0, 0),
		"other number of controls":       record("passed", 40, 30, 30, 40, 0, 0),
		"sum too small":                  record("unresolved", 40, 31, 31, 38, 1, 0),
		"sum too large":                  record("failed", 40, 31, 32, 40, 0, 1),
		"negative":                       record("failed", 40, 31, 72, -1, 0, 1),
		"stopped with a count":           record("config_error", 40, 31, 0, 0, 1, 0),
		"interrupted":                    record("interrupted", 40, 31, 0, 0, 0, 0),
		"interrupted, as kai writes it": strings.NewReplacer(`"policyRevision": 1`, `"policyRevision": null`, `"schemaRevisionAtPreflight": 7`, `"schemaRevisionAtPreflight": null`).
			Replace(record("interrupted", 40, 31, 0, 0, 0, 0)),
		// Reachable by no run, although each sum is right.
		"failed, one surprise moves a count":      record("failed", 40, 31, 31, 40, 0, 1),
		"unresolved, 32 verified need a surprise": record("unresolved", 40, 31, 32, 38, 1, 0),
	}
	shown := func(text string) bool {
		return !strings.Contains(text, "\n"+noEvidence+"\n") || strings.Contains(text, "as recorded")
	}
	for name, data := range bad {
		if shown(pilot(data)) {
			t.Errorf("%s: shown", name)
		}
	}

	// The suite was edited on disk, and its own digest was left as it was.
	writeTicketFile(t, ".kai/tenant-tests.json", strings.Replace(string(suite), "SELECT", "select", 1))
	if shown(pilot(passed)) {
		t.Error("an edited suite")
	}
	edited := pilotSuite(t, 40, 31)
	writeTicketFile(t, ".kai/tenant-tests.json", string(edited)+"\n")
	if shown(pilot(strings.Replace(passed, sha256Hex(suite), sha256Hex([]byte(string(edited)+"\n")), 1))) {
		t.Error("a suite that kai did not write")
	}
	empty := pilotSuite(t, 0, 31)
	writeTicketFile(t, ".kai/tenant-tests.json", string(empty))
	if shown(pilot(strings.Replace(record("passed", 0, 31, 31, 0, 0, 0), sha256Hex(suite), sha256Hex(empty), 1))) {
		t.Error("a suite that cannot run")
	}
	writeTicketFile(t, "elsewhere.json", string(suite))
	pilot(passed)
	runTicket(t, 0, "", "pilot", "--force", "--suite", "elsewhere.json")
	if text := fileText(t, "security-review.md"); shown(text) == false {
		t.Error("--suite was not read")
	}
	if err := os.Remove(verifyRecordFile); err != nil {
		t.Fatal(err)
	}
	runTicket(t, 0, "", "pilot", "--force", "--suite", "elsewhere.json")
	if shown(fileText(t, "security-review.md")) {
		t.Error("evidence without a record")
	}
}

// plausible against every run that a small suite can have.
func TestVerifyRecordCounts(t *testing.T) {
	const cases, controls = 2, 3
	type outcome struct {
		result                                        string
		verified, notVerified, unresolved, unexpected int
	}
	reachable := make(map[outcome]bool)
	for goodCases := 0; goodCases <= cases; goodCases++ {
		for badCases := 0; goodCases+badCases <= cases; badCases++ {
			for goodControls := 0; goodControls <= controls; goodControls++ {
				for badControls := 0; goodControls+badControls <= controls; badControls++ {
					o := outcome{"passed", badCases + goodControls, goodCases + badControls, cases + controls - goodCases - badCases - goodControls - badControls, badCases + badControls}
					if o.unexpected > 0 {
						o.result = "failed"
					} else if o.unresolved > 0 {
						o.result = "unresolved"
					}
					reachable[o] = true
				}
			}
		}
	}
	checked := 0
	for _, result := range []string{"passed", "failed", "unresolved"} {
		for i := range 7 * 7 * 7 * 7 {
			o := outcome{result, i % 7, i / 7 % 7, i / 49 % 7, i / 343}
			r := verifyRecord{Result: result, Counts: verifyCounts{cases, controls, o.verified, o.notVerified, o.unresolved, o.unexpected}}
			if r.plausible(cases, controls) != reachable[o] {
				t.Errorf("%+v: %t", o, reachable[o])
			}
			checked++
		}
	}
	if checked != 7203 || len(reachable) < 20 {
		t.Error(checked, len(reachable))
	}
}
