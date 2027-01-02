//go:build unix && !solaris && !aix

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

const (
	getContract  = "GET contract"
	putContract  = "PUT contract"
	postValidate = "POST validate"

	noContract = `{"error":"reporting contract or source not found"}`

	meaningsYAML = `version: 1
tables:
  public:
    invoices:
      requiredFilters:
        - deleted_at IS NULL
      columns:
        status:
          enum:
            type: integer
            values: {0: draft, 1: open}
`
	meaningsJSON = `{"version":1,"tables":{"public":{"invoices":{"requiredFilters":["deleted_at IS NULL"],"columns":{"status":{"enum":{"type":"integer","values":{"0":"draft","1":"open"}}}}}}}}`
)

func contractReply(contract string, revision int, more string) string {
	return contractOf(sourceID, contract, revision, more)
}

func contractOf(source, contract string, revision int, more string) string {
	return fmt.Sprintf(`{"sourceId":%q,"dialect":"postgres","formatVersion":1,"contractRevision":%d,"contractHash":"%s","contract":%s,"warnings":[],"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"%s}`,
		source, revision, strings.Repeat("a", 64), contract, more)
}

// meaningsAPI is a source with a saved setup and the file above.
func meaningsAPI(t *testing.T) *fakeAPI {
	a := newAPI(t)
	a.created()
	writeTicketFile(t, meaningsFilename, meaningsYAML)
	a.set(getContract, apiReply{status: 404, body: noContract})
	a.set(putContract, apiReply{body: contractReply(meaningsJSON, 1, "")})
	a.set(postValidate, apiReply{body: fmt.Sprintf(`{"valid":true,"contractHash":%q,"contract":%s,"warnings":[]}`, strings.Repeat("a", 64), meaningsJSON)})
	return a
}

var pushArgs = []string{"meanings", "push", "--approve"}

func TestMeaningsPushBody(t *testing.T) {
	t.Run("the body", func(t *testing.T) {
		a := meaningsAPI(t)
		out, diag := runTicket(t, 0, "", pushArgs...)
		a.want(getContract, putContract)
		if want := `{"contract":` + meaningsJSON + `,"expectedRevision":0}`; a.body(putContract) != want {
			t.Errorf("body %s, want %s", a.body(putContract), want)
		}
		contains(t, out, "Stored the reporting contract of source "+sourceID+" as revision 1.")
		contains(t, diag, "The source has no reporting contract.", "Uploads: reporting contract (", "0 rows, 0 credentials.", `"deleted_at IS NULL"`)

		a.reset()
		stored := strings.Replace(meaningsJSON, `"draft"`, `"Draft"`, 1)
		a.set(getContract, apiReply{body: contractReply(stored, 4, "")})
		a.set(putContract, apiReply{body: contractReply(meaningsJSON, 5, `,"unchanged":false`)})
		out, diag = runTicket(t, 0, "", append([]string{"--json"}, pushArgs...)...)
		if want := `{"contract":` + meaningsJSON + `,"expectedRevision":4}`; a.body(putContract) != want {
			t.Errorf("body %s", a.body(putContract))
		}
		contains(t, diag, "The source has contract revision 4. This file changes it:\n  ~ public.invoices.status enum \"0\": \"Draft\" -> \"draft\"\n")
		equalJSON(t, out, `{"status":"stored","sourceId":"`+sourceID+`","contractRevision":5,"contractHash":"`+strings.Repeat("a", 64)+`","warnings":[]}`)
	})
	t.Run("no change", func(t *testing.T) {
		a := meaningsAPI(t)
		a.set(getContract, apiReply{body: contractReply(meaningsJSON, 7, "")})
		a.set(putContract, apiReply{body: contractReply(meaningsJSON, 7, `,"unchanged":true`)})
		out, diag := runTicket(t, 0, "", pushArgs...)
		a.want(getContract, putContract)
		contains(t, diag, "This file changes no member of it.")
		if out != "no change, revision 7\n" {
			t.Error(out)
		}
	})
	t.Run("an empty label stays here", func(t *testing.T) {
		a := meaningsAPI(t)
		for _, label := range []string{`""`, "", `"  "`} {
			writeTicketFile(t, meaningsFilename, strings.Replace(meaningsYAML, "values: {0: draft, 1: open}", "values:\n              0: draft\n              1: "+label, 1))
			for _, args := range [][]string{pushArgs, {"meanings", "push", "--dry-run"}, {"meanings", "push", "--validate-only", "--approve"}} {
				_, diag := runTicket(t, 2, "", args...)
				contains(t, diag, meaningsFilename+":13:", "the label is empty")
			}
		}
		a.want()
	})
	t.Run("a removal", func(t *testing.T) {
		a := meaningsAPI(t)
		stored := strings.Replace(meaningsJSON, `"1":"open"`, `"1":"open","2":"paid"`, 1)
		stored = strings.Replace(stored, `["deleted_at IS NULL"]`, `["deleted_at is null","kind = 'A b'"]`, 1)
		stored = strings.Replace(stored, `"version":1`, `"version":1,"measures":{"n":{"table":"public.invoices","expression":"COUNT(*)"}}`, 1)
		a.set(getContract, apiReply{body: contractReply(stored, 2, "")})
		_, diag := runTicket(t, exitDeclined, "", pushArgs...)
		a.want(getContract)
		contains(t, diag, `this contract lacks 4 members of the stored one`, `public.invoices.status enum "2": "paid"`, "public.invoices requiredFilters: kind = 'A b'", "measure n expression: COUNT(*)",
			"~ public.invoices requiredFilters: deleted_at is null -> deleted_at IS NULL", "Add --allow-removal", "The contract was not sent.")

		a.reset()
		runTicket(t, 0, "", append(slices.Clone(pushArgs), "--allow-removal")...)
		a.want(getContract, putContract)

		// On a terminal: one question for the contract and one for the removal.
		interactive(t, true)
		for _, c := range []struct {
			answers string
			code    int
			args    []string
		}{{"y\n", 0, pushArgs}, {"n\n", exitDeclined, pushArgs}, {"n\n", exitDeclined, []string{"meanings", "push"}}} {
			a.reset()
			_, diag := runTicket(t, c.code, c.answers, c.args...)
			if c.code == 0 {
				a.want(getContract, putContract)
				contains(t, diag, "the save removes them:\n  measure n expression: COUNT(*)\n", "Remove them? [y/N] ")
			} else {
				a.want(getContract)
			}
		}
		// Nothing is removed by a check.
		a.reset()
		runTicket(t, 0, "", "meanings", "push", "--validate-only", "--approve")
		a.want(getContract, postValidate)
	})
	// Each of these saves would drop a stored member in the shape of a change.
	t.Run("a removal in another shape", func(t *testing.T) {
		a := meaningsAPI(t)
		filters := func(list string) [2]string {
			return [2]string{strings.Replace(meaningsYAML, "- deleted_at IS NULL", "- "+list, 1), "public.invoices requiredFilters: "}
		}
		unit := func(more string) [2]string {
			return [2]string{strings.Replace(meaningsYAML, "        status:\n", "        total:\n          unit: {unit: minor, scale: 2"+more+"}\n        status:\n", 1), "public.invoices.total unit"}
		}
		storedUnit := func(more string) string {
			return strings.Replace(meaningsJSON, `"columns":{`, `"columns":{"total":{"unit":{"unit":"minor","scale":2`+more+`}},`, 1)
		}
		storedFilter := func(filter string) string { return strings.Replace(meaningsJSON, "deleted_at IS NULL", filter, 1) }
		for name, c := range map[string]struct {
			stored  string
			file    [2]string
			removed string
		}{
			"where a name ends":     {storedFilter("status NOT IN (1)"), filters("statusnot IN (1)"), "status NOT IN (1)"},
			"a name in two parts":   {storedFilter("statusnot IN (1)"), filters("status NOT IN (1)"), "statusnot IN (1)"},
			"a name in capitals":    {storedFilter("statusNOT IN (1)"), filters("status NOT IN (1)"), "statusNOT IN (1)"},
			"the case of a name":    {storedFilter("Status = 1"), filters("status = 1"), "Status = 1"},
			"a string in a filter":  {storedFilter("kind = 'not in'"), filters("kind = 'NOT IN'"), "kind = 'not in'"},
			"an operator in a text": {storedFilter("kind = '!='"), filters("kind = '<>'"), "kind = '!='"},
			"another operator":      {storedFilter("status <> 3"), filters("status = 3"), "status <> 3"},
			"a value of a list":     {storedFilter("status IN (1, 2)"), filters("status IN (2, 2)"), "status IN (1, 2)"},
			"the case of a value":   {storedFilter("kind IN ('a', 'B')"), filters("kind IN ('b', 'a')"), "kind IN ('a', 'B')"},
			"IN for NOT IN":         {storedFilter("status NOT IN (1, 2)"), filters("status IN (2, 1)"), "status NOT IN (1, 2)"},
			"a list for a name":     {storedFilter("Status IN (1, 2)"), filters("status IN (2, 1)"), "Status IN (1, 2)"},
			"a comma in a value":    {storedFilter("kind IN ('x , b , a , y')"), filters("kind IN ('x , a , b , y')"), "kind IN ('x , b , a , y')"},
			"currency":              {storedUnit(`,"currency":"USD"`), unit(""), " currency: USD"},
			"currencyColumn":        {storedUnit(`,"currencyColumn":"currency"`), unit(""), " currencyColumn: currency"},
			"a currency for a name": {storedUnit(`,"currencyColumn":"currency"`), unit(", currency: USD"), " currencyColumn: currency"},
		} {
			writeTicketFile(t, meaningsFilename, c.file[0])
			a.reset()
			a.set(getContract, apiReply{body: contractReply(c.stored, 2, "")})
			_, diag := runTicket(t, exitDeclined, "", pushArgs...)
			a.want(getContract)
			contains(t, diag, "this contract lacks 1 member of the stored one: "+c.file[1]+c.removed+". Add --allow-removal", "The contract was not sent.")
			runTicket(t, 0, "", append(slices.Clone(pushArgs), "--allow-removal")...)
			if t.Failed() {
				t.Fatal(name)
			}
		}
		// What the server writes in its own way, and another value, are changes.
		for stored, file := range map[string]string{
			storedFilter("status NOT IN (1, 2)"):         filters("status not  in(1,2)")[0],
			storedFilter("status <> 3"):                  filters("status != 3")[0],
			storedFilter("kind <> '!='"):                 filters("kind!='!='")[0],
			storedFilter("status IN (1, 2)"):             filters("status IN (2, 1)")[0],
			storedFilter("status IN (-3, 2, 10)"):        filters("status IN (10, 2, -3)")[0],
			storedFilter("status IN (1)"):                filters("status IN (1, 1)")[0],
			storedFilter("status NOT IN (1, 2, 3)"):      filters("status NOT IN(3,2,1,2)")[0],
			storedFilter("kind IN ('open', 'paid')"):     filters("kind IN ('paid', 'open')")[0],
			storedFilter("kind IN ('a , b', 'c, d')"):    filters("kind in ('c, d','a , b')")[0],
			storedFilter("paid = TRUE"):                  filters("paid=true")[0],
			storedUnit(`,"currency":"EUR"`):              unit(", currency: USD")[0],
			strings.Replace(storedUnit(""), "2", "3", 1): unit("")[0],
		} {
			writeTicketFile(t, meaningsFilename, file)
			a.reset()
			a.set(getContract, apiReply{body: contractReply(stored, 2, "")})
			_, diag := runTicket(t, 0, "", pushArgs...)
			a.want(getContract, putContract)
			contains(t, diag, "This file changes it:\n  ~ public.invoices")
		}
	})
	// A filter that is not valid goes to the server, which refuses it.
	t.Run("any text as a filter", func(t *testing.T) {
		for filter, want := range map[string]string{"": "", "in": "IN", "IN (": "IN (", "IN ()": "IN ( )", "IN ) (": "IN ) (", "x IN (2, 1": "x IN ( 2 , 1", "IN (1": "IN ( 1", "'": "'", "x !=": "x <>"} {
			if got := filterForm(filter); got != want {
				t.Errorf("%q: %q, want %q", filter, got, want)
			}
		}
	})
	t.Run("a reply about another source", func(t *testing.T) {
		a := meaningsAPI(t)
		for _, json := range []string{"", "--json"} {
			args := slices.Clone(pushArgs)
			if json != "" {
				args = append([]string{json}, args...)
			}
			a.reset()
			a.set(getContract, apiReply{body: contractOf(otherSource, meaningsJSON, 9, "")})
			out, diag := runTicket(t, 1, "", args...)
			a.want(getContract) // so revision 9 is not used
			contains(t, diag, "the API answered for another source than "+sourceID, "kai stored nothing")
			lacks(t, out+diag, "revision 9")

			a.reset()
			a.set(getContract, apiReply{body: contractReply(meaningsJSON, 4, "")})
			a.set(putContract, apiReply{body: contractOf(otherSource, meaningsJSON, 9, "")})
			out, diag = runTicket(t, 1, "", args...)
			a.want(getContract, putContract)
			contains(t, diag, "the API answered for another source than "+sourceID, "The contract was stored or it was not. Run again")
			lacks(t, out+diag, "Stored the reporting contract", "revision 9", `"status":"stored"`)
			a.set(putContract, apiReply{body: contractReply(meaningsJSON, 5, "")})
		}
	})
	t.Run("consent", func(t *testing.T) {
		a := meaningsAPI(t)
		_, diag := runTicket(t, exitDeclined, "", "meanings", "push")
		a.want()
		contains(t, diag, "Not a terminal.", "Nothing was sent.")
		interactive(t, true)
		for answer, code := range map[string]int{"y\n": 0, "\n": exitDeclined, "yep\n": exitDeclined} {
			a.reset()
			_, diag := runTicket(t, code, answer, "meanings", "push")
			contains(t, diag, "Store this contract? [y/N] ", "Approval hash: ")
			if code != 0 {
				a.want(getContract)
				contains(t, diag, "The contract was not sent.")
			}
		}
	})
	t.Run("only a check", func(t *testing.T) {
		a := meaningsAPI(t)
		out, _ := runTicket(t, 0, "", "--json", "meanings", "push", "--validate-only", "--approve")
		a.want(getContract, postValidate)
		if want := `{"contract":` + meaningsJSON + `}`; a.body(postValidate) != want {
			t.Errorf("body %s", a.body(postValidate))
		}
		contains(t, out, `"status":"valid"`)
		lines := ledgerLines(t)
		if last := lines[len(lines)-2]; last.Kind != "contract_validate" || last.Command != "meanings push" || last.SHA256 != sha256Hex([]byte(a.body(postValidate))) {
			t.Errorf("%+v", last)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		invalid := `{"error":"invalid reporting contract","code":"reporting_contract_invalid","problems":[{"path":"/tables/public/invoices/columns/status/enum","code":"schema_facts_required"},{"path":"/tables/public/invoices/requiredFilters/0","code":"column_unknown"}],"request_id":"r"}`
		for _, c := range []struct {
			reply  apiReply
			code   int
			text   []string
			stderr bool
		}{
			{apiReply{status: 409, body: `{"error":"conflict","code":"reporting_contract_conflict"}`}, 1, []string{"the stored contract changed, run again. Nothing was stored."}, false},
			{apiReply{status: 409, body: `{"error":"busy"}`}, 1, []string{"the API refused the contract: HTTP 409: busy. Nothing was stored."}, false},
			{apiReply{status: 400, body: invalid}, 2, []string{"kai.meanings.yaml:9:11: schema_facts_required (/tables/public/invoices/columns/status/enum)", "kai.meanings.yaml:6:11: column_unknown", "kai init --db-env sends them"}, false},
			{apiReply{status: 400, body: `{"error":"bad"}`}, 1, []string{"HTTP 400: bad"}, false},
			{apiReply{status: 404, body: noContract}, 1, []string{"there is no source " + sourceID}, false},
			{apiReply{status: 404, body: "404 page not found"}, 1, []string{"reporting contracts are not enabled"}, false},
			{apiReply{status: 503, body: `{"error":"down"}`}, 1, []string{"It was stored or it was not. Run again"}, false},
			{apiReply{err: errors.New("reset")}, 1, []string{"It was stored or it was not. Run again"}, false},
			{apiReply{body: `{}`}, 1, []string{"It was stored or it was not. Run again"}, false},
		} {
			a := meaningsAPI(t)
			a.set(putContract, c.reply)
			_, diag := runTicket(t, c.code, "", pushArgs...)
			a.want(getContract, putContract)
			contains(t, diag, c.text...)
		}
		a := meaningsAPI(t)
		a.set(putContract, apiReply{status: 400, body: invalid})
		out, _ := runTicket(t, 2, "", append([]string{"--json"}, pushArgs...)...)
		contains(t, out, `{"path":"/tables/public/invoices/requiredFilters/0","code":"column_unknown","line":6,"column":11}`)
		for reply, text := range map[apiReplyKey]string{{404, "404 page not found"}: "reporting contracts are not enabled", {500, `{"error":"x"}`}: "cannot read the reporting contract", {200, `{}`}: "cannot read the reporting contract"} {
			a.reset()
			a.set(getContract, apiReply{status: reply.status, body: reply.body})
			_, diag := runTicket(t, 1, "", pushArgs...)
			a.want(getContract)
			contains(t, diag, text)
		}
	})
	t.Run("the source", func(t *testing.T) {
		a := meaningsAPI(t)
		t.Setenv("KAI_SOURCE_ID", otherSource)
		a.set(putContract, apiReply{body: contractOf(otherSource, meaningsJSON, 1, "")}, apiReply{body: contractReply(meaningsJSON, 1, "")})
		runTicket(t, 0, "", pushArgs...)
		runTicket(t, 0, "", append(slices.Clone(pushArgs), "--source", strings.ToUpper(sourceID))...)
		if a.calls[0].source != otherSource || a.calls[2].source != sourceID {
			t.Errorf("%+v", a.calls)
		}
		t.Setenv("KAI_SOURCE_ID", "")
		if err := os.Remove(config.TicketFilename); err != nil {
			t.Fatal(err)
		}
		a.reset()
		_, diag := runTicket(t, 2, "", "meanings", "push", "--dry-run")
		contains(t, diag, "name the source with --source ID or KAI_SOURCE_ID")
		_, diag = runTicket(t, 2, "", "meanings", "push", "--dry-run", "--source", "x")
		contains(t, diag, "must be a UUID")
		t.Setenv("KAIZEN_API_KEY", "kz_mint_"+strings.Repeat("ab", 32))
		_, diag = runTicket(t, 2, "", append(slices.Clone(pushArgs), "--source", sourceID)...)
		contains(t, diag, ownerKeyNeeded)
		a.want()
	})
}

type apiReplyKey struct {
	status int
	body   string
}

// The plan of a push is complete offline, and its hash binds the destination, the
// source, the operation and the bytes.
func TestMeaningsPlanIsExact(t *testing.T) {
	a := meaningsAPI(t)
	dry := []string{"meanings", "push", "--dry-run"}
	p, out := plan(t, dry...)
	a.want()
	if p.Schema != "kaizen.meanings_plan/v1" || p.Target != sourceID || !slices.Equal(p.Reads, []string{routeContract}) || len(p.Envelopes) != 1 {
		t.Fatal(out)
	}
	lacks(t, out, "tables", "rows")
	expect := func(hash string, more ...string) []string {
		return append(append(slices.Clone(pushArgs), "--expect-sha256", hash), more...)
	}
	a.set(getContract, apiReply{body: contractReply(meaningsJSON, 12, "")})
	a.set(putContract, apiReply{body: contractReply(meaningsJSON, 12, `,"unchanged":true`)})
	runTicket(t, 0, "", expect(p.SHA256)...)
	a.want(getContract, putContract)
	body := a.body(putContract)
	// The approved projection, and the one live member.
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &members); err != nil || len(members) != 2 || string(members["expectedRevision"]) != "12" {
		t.Fatal(body)
	}
	delete(members, "expectedRevision")
	projection, _ := json.Marshal(members)
	e := p.Envelopes[0]
	if e.SHA256 != sha256Hex(projection) || e.Bytes != len(projection) || e.Kind != "contract" || e.Method != "PUT" || !slices.Equal(e.Live, []string{"expectedRevision"}) {
		t.Errorf("%+v, body %s", e, projection)
	}
	lines := ledgerLines(t)
	if attempt := lines[len(lines)-2]; attempt.SHA256 != sha256Hex([]byte(body)) || attempt.Route != e.Route || attempt.Kind != e.Kind || attempt.BodyBytes != len(body) {
		t.Errorf("%+v", attempt)
	}

	a.reset()
	seen := map[string]bool{p.SHA256: true}
	for name, more := range map[string][]string{
		"origin": {"--base-url", "https://other.example"}, "path": {"--base-url", "https://api.example/v2"},
		"source": {"--source", otherSource}, "operation": {"--validate-only"}, "both": {"--validate-only", "--source", otherSource},
	} {
		if name == "origin" || name == "path" {
			more = append(more, "--source", sourceID) // the saved setup is for one endpoint
		}
		other, text := plan(t, append(slices.Clone(dry), more...)...)
		if seen[other.SHA256] {
			t.Errorf("%s keeps the hash", name)
		}
		seen[other.SHA256] = true
		lacks(t, text, "/v2")
		_, diag := runTicket(t, exitDeclined, "", expect(p.SHA256, more...)...)
		contains(t, diag, "Nothing was sent")
		if name == "operation" {
			if e := other.Envelopes[0]; e.Kind != "contract_validate" || e.Method != "POST" || !strings.HasSuffix(e.Route, "/reporting-contract/validate") || len(e.Live) != 0 {
				t.Errorf("%+v", e)
			}
			// And an approved check is no approved save.
			runTicket(t, exitDeclined, "", expect(other.SHA256)...)
		}
	}
	writeTicketFile(t, meaningsFilename, strings.Replace(meaningsYAML, "draft", "Draft", 1))
	if other, _ := plan(t, dry...); seen[other.SHA256] {
		t.Error("another label keeps the hash")
	}
	a.want()
}

func TestMeaningsPull(t *testing.T) {
	a := meaningsAPI(t)
	if err := os.Remove(meaningsFilename); err != nil {
		t.Fatal(err)
	}
	_, diag := runTicket(t, 1, "", "meanings", "pull")
	contains(t, diag, "has no reporting contract")
	absent(t, meaningsFilename)
	a.set(getContract, apiReply{body: contractReply(meaningsJSON, 3, "")})
	out, _ := runTicket(t, 0, "", "meanings", "pull")
	contains(t, out, "Wrote kai.meanings.yaml from contract revision 3")
	f, err := compileMeanings([]byte(fileText(t, meaningsFilename)))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(f.contract)
	equalJSON(t, string(data), meaningsJSON)

	// The same contract in another form is left alone.
	commented := "# ours\n" + meaningsYAML
	writeTicketFile(t, meaningsFilename, commented)
	out, _ = runTicket(t, 0, "", "--json", "meanings", "pull")
	contains(t, out, `"written":false`)
	for _, other := range []string{strings.Replace(commented, "open", "opened", 1), strings.Replace(commented, "open", `""`, 1), "not a contract"} {
		writeTicketFile(t, meaningsFilename, other)
		_, diag := runTicket(t, 2, "", "meanings", "pull")
		contains(t, diag, "has another contract than source "+sourceID, "--force")
		if fileText(t, meaningsFilename) != other {
			t.Error("the file changed")
		}
	}
	runTicket(t, 0, "", "meanings", "pull", "--force")
	lacks(t, fileText(t, meaningsFilename), "not a contract")
	for _, force := range []string{"--force=false", "--force"} { // the API answers for the other source
		_, diag := runTicket(t, 1, "", "meanings", "pull", "--file", "other.yaml", "--source", otherSource, force)
		contains(t, diag, "the API answered for another source than "+otherSource, "wrote no file")
		absent(t, "other.yaml")
	}
	a.set(getContract, apiReply{body: contractOf(otherSource, meaningsJSON, 3, "")})
	runTicket(t, 0, "", "meanings", "pull", "--file", "other.yaml", "--source", otherSource)
	if fileText(t, "other.yaml") != fileText(t, meaningsFilename) || a.calls[len(a.calls)-1].source != otherSource {
		t.Error("--file or --source")
	}
	for _, call := range a.calls {
		if call.kind != getContract {
			t.Error(call.kind)
		}
	}
}
