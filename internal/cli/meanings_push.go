package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai meanings push stores kai.meanings.yaml as the reporting contract of a
// source, and kai meanings pull writes the stored contract as a file.
//
// Invariants:
//
//	N1  The file is compiled before anything else, and a label that is empty ends
//	    the run there. Nothing of a file that does not compile leaves the machine.
//	N2  The plan is complete before the first request, and no reply changes it.
//	N3  One body is sent, after consent to its exact bytes: the contract that the
//	    plan has, and for a save the revision that this run read.
//	N4  A save that removes a stored member needs its own consent.
//	N5  A reply that does not say what happened is reported as unknown. That
//	    includes a reply about another source: kai uses nothing of it.

const meaningsPushHelp = `Usage: kai meanings push [flags]

Stores ` + meaningsFilename + ` as the reporting contract of your source. Every later answer for a tenant follows it.

What kai meanings push sends, after you agree to the exact bytes or with --approve: the file as JSON. That is names of tables and columns, codes with their labels, filters, units and measures. It sends no row.
--validate-only sends the same contract and stores nothing. --dry-run sends nothing at all, also together with --validate-only.

The source is the one of --source, of KAI_SOURCE_ID or of ` + config.TicketFilename + `, in this order.

Exit codes:
  0  the contract was stored, was already stored or is valid
  1  the API refused the request or gave no valid answer, or the stored contract changed during the run
  2  a flag or the file is wrong, or the contract does not fit the source
  5  no consent, or another plan than the one of --expect-sha256: nothing was sent

Flags:`

const meaningsPullHelp = `Usage: kai meanings pull [flags]

Writes the reporting contract of your source to ` + meaningsFilename + `. It does not replace a file that has another contract, unless you pass --force. Comments are not stored with a contract, so a file that --force replaces loses its own.

The source is the one of --source, of KAI_SOURCE_ID or of ` + config.TicketFilename + `, in this order.

Exit codes:
  0  the file has the stored contract
  1  the source has no contract, or the API gave no valid answer
  2  a flag is wrong, or the file has another contract

Flags:`

type contractRun struct {
	*ticket
	path, expect                  string
	validate, allowRemoval, force bool

	file     *meaningsFile
	body     []byte // without the revision
	document *planDocument
}

func (c *command) contractRun() *contractRun {
	r := &contractRun{ticket: &ticket{command: c, dsn: &dsnInput{}, configPath: config.TicketFilename}}
	c.flags.StringVar(&r.sourceID, "source", "", "source ID (default KAI_SOURCE_ID, then the one of "+config.TicketFilename+")")
	c.flags.StringVar(&r.path, "file", meaningsFilename, "the file of the contract")
	return r
}

// findSource sets the target and connects.
func (r *contractRun) findSource() error {
	r.target = cmp.Or(r.sourceID, strings.TrimSpace(os.Getenv("KAI_SOURCE_ID")))
	if r.target == "" {
		file, err := config.LoadTicket(r.configPath)
		if errors.Is(err, os.ErrNotExist) {
			return usageError("name the source with --source ID or KAI_SOURCE_ID, or run kai init first. It saves the source in " + r.configPath)
		} else if err != nil {
			return err
		}
		r.saved, r.target = file, file.SourceID
	} else if !sourceUUID.MatchString(r.target) {
		return usageError("the source ID must be a UUID")
	}
	r.target = strings.ToLower(r.target) // one source has one plan
	if err := r.connect(); err != nil {
		return err
	}
	if err := r.bindEndpoint(); err != nil {
		return err
	}
	if !r.keyless && strings.HasPrefix(r.settings.APIKey, "kz_mint_") {
		return usageError(ownerKeyNeeded)
	}
	return nil
}

// stored reads the contract. It is nil when the source has none.
func (r *contractRun) stored() (*kaizen.AkumaSourceReportingContract, error) {
	view, err := governed(r.command, egress.Read, func(ctx context.Context) (*kaizen.AkumaSourceReportingContract, error) {
		return r.client.Akuma.GetReportingContract(ctx, r.target)
	})
	if err == nil && !strings.EqualFold(view.SourceID, r.target) {
		return nil, ticketFailure(1, "the API answered for another source than %s, so kai does not use the answer. kai stored nothing and wrote no file.", r.target)
	}
	if err == nil {
		return view, nil
	}
	f := r.failure(err)
	switch {
	case f.status == 404 && f.server == "reporting contract or source not found":
		return nil, nil
	case f.status == 404:
		return nil, r.apiError(1, f, "%s", contractsOff)
	}
	return nil, r.apiError(1, f, "cannot read the reporting contract: %s", f)
}

const contractsOff = "reporting contracts are not enabled on this API endpoint"

func (c *command) pushMeanings(args []string) (any, error) {
	r := c.contractRun()
	f := c.flags
	f.BoolVar(&r.dryRun, "dry-run", false, "print the plan. Send nothing, not even a read")
	f.BoolVar(&r.validate, "validate-only", false, "send the contract to be checked, and store nothing")
	f.BoolVar(&r.yes, "approve", false, "send what --dry-run shows, without a question")
	f.BoolVar(&r.allowRemoval, "allow-removal", false, "also store a contract that lacks a stored member")
	f.StringVar(&r.expect, "expect-sha256", "", "go on only if the plan has this sha256 of a dry run")
	if err := c.parseArgs(args, 0); err != nil {
		return nil, err
	}
	if c.has("expect-sha256") && !planHash.MatchString(r.expect) {
		return nil, usageError("--expect-sha256 must be the sha256 of the plan of a dry run: 64 lower-case hexadecimal characters")
	}
	data, err := readYAML(r.path)
	if err != nil {
		return nil, err
	}
	if r.file, err = compileMeanings(data); err != nil {
		return nil, fileError(r.path, err)
	}
	if r.file.inexact {
		r.say("Note: %s has a key beyond 9007199254740991. kai and Kaizen keep its digits, and a YAML reader that holds integers as doubles does not.", r.path)
	}
	r.keyless = r.dryRun
	if err := r.findSource(); err != nil {
		return nil, err
	}
	if err := r.build(); err != nil {
		return nil, err
	}
	if r.dryRun {
		r.say("Dry run: kai sends no request and writes no file.\nA live run first reads the stored contract of source %s. Only that shows what changes.", r.target)
		r.say("%s\nApproval hash: %s", r.contents(), r.document.SHA256)
		return r.document, nil
	}
	if err := r.document.expected(r.expect); err != nil {
		return nil, err
	}
	if !r.yes && !terminalSession(r.command) {
		return nil, ticketFailure(exitDeclined, "Not a terminal. Run again with --approve to send what --dry-run shows. Nothing was sent.")
	}
	if err := openLedger(); err != nil {
		return nil, err
	}
	stored, err := r.stored()
	if err != nil {
		return nil, err
	}
	if err := r.agree(stored); err != nil {
		return nil, err
	}
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if r.validate {
		return r.check()
	}
	return r.store(stored)
}

// build fills in the plan.
func (r *contractRun) build() (err error) {
	if r.body, err = json.Marshal(struct {
		Contract *kaizen.AkumaReportingContract `json:"contract"`
	}{&r.file.contract}); err != nil {
		return err
	}
	const route = "/v1/akuma/sources/{id}/reporting-contract"
	save := envelope(egress.Contract, "PUT", route, r.body, "expectedRevision")
	if r.validate {
		save = envelope(egress.ContractValidate, "POST", route+"/validate", r.body)
	}
	r.document = &planDocument{Schema: "kaizen.meanings_plan/v1", Target: r.target, Reads: []string{routeContract}, Envelopes: []planEnvelope{save}}
	return r.document.seal(r.settings.BaseURL)
}

// contents is the summary and the exact body.
func (r *contractRun) contents() string {
	var b strings.Builder
	fmt.Fprintln(&b, r.document.uploads())
	what := "SAVE this reporting contract for source %s"
	if r.validate {
		what = "VALIDATE this reporting contract against source %s, and store nothing"
	}
	fmt.Fprintf(&b, what+" (sha256 %s):\n", r.target, r.document.Envelopes[0].SHA256)
	_ = jsonBlock(&b, r.body) // json.Marshal has made it
	return strings.TrimSuffix(b.String(), "\n")
}

// agree shows what changes and asks.
func (r *contractRun) agree(stored *kaizen.AkumaSourceReportingContract) error {
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s will send this to %s.\n", r.who(), r.shownOrigin)
	var removed []string
	if stored == nil {
		b.WriteString("The source has no reporting contract.\n")
	} else {
		var changes []string
		changes, removed = contractChanges(stored.Contract, r.file.contract)
		fmt.Fprintf(&b, "The source has contract revision %d. ", stored.ContractRevision)
		if len(changes) == 0 {
			b.WriteString("This file changes no member of it.\n")
		} else {
			b.WriteString("This file changes it:\n  " + strings.Join(changes, "\n  ") + "\n")
		}
	}
	fmt.Fprintf(&b, "%s\nApproval hash: %s\n", r.contents(), r.document.SHA256)
	question := "Store this contract? [y/N] "
	if r.validate {
		question = "Send it to be checked? [y/N] "
	}
	const nothing = "The contract was not sent."
	const masked = "kai's secret filter changed %d places in this text, so it does not show exactly what would be sent. kai will not ask. Look at the file, then run again with --approve."
	const notice = "kai's secret filter changed %d places in the text above. --approve sends the body as computed."
	if err := r.consent(b.String(), question, nothing, masked, notice); err != nil {
		return err
	}
	if len(removed) == 0 || r.validate || r.allowRemoval {
		return nil
	}
	if !terminalSession(r.command) {
		return ticketFailure(exitDeclined, "this contract lacks %s of the stored one: %s. Add --allow-removal to remove them. %s", counted(len(removed), "member"), r.cleanAll(removed), nothing)
	}
	yes := r.yes
	r.yes = false
	defer func() { r.yes = yes }()
	return r.consent("\nThese stored members are not in the file, and the save removes them:\n  "+strings.Join(removed, "\n  ")+"\n", "Remove them? [y/N] ", nothing, masked, notice)
}

// contractMembers lists the values of a contract by the place where they stand. A
// filter stands at its own text, because the filters of a table have no order.
func contractMembers(c kaizen.AkumaReportingContract) map[string]string {
	out := make(map[string]string)
	set := func(place, value string) {
		if value != "" {
			out[place] = value
		}
	}
	for schema, tables := range c.Tables {
		for name, table := range tables {
			at := schema + "." + name
			out[at] = "" // the table itself
			for _, filter := range table.RequiredFilters {
				out[at+" requiredFilters "+filterForm(filter)] = filter
			}
			for column, col := range table.Columns {
				at := at + "." + column
				if col.Enum != nil {
					set(at+" enum type", col.Enum.Type)
					for code, label := range col.Enum.Values {
						set(at+" enum "+strconv.Quote(code), strconv.Quote(label))
					}
				}
				if unit := col.Unit; unit != nil { // each member, because two of them can be absent
					set(at+" unit", unit.Unit)
					set(at+" unit scale", strconv.Itoa(unit.Scale))
					set(at+" unit currencyColumn", unit.CurrencyColumn)
					set(at+" unit currency", unit.Currency)
				}
				set(at+" timestamp", col.Timestamp)
			}
		}
	}
	for name, measure := range c.Measures {
		set("measure "+name+" table", measure.Table)
		set("measure "+name+" expression", measure.Expression)
		set("measure "+name+" unit", measure.Unit)
		set("measure "+name+" description", measure.Description)
	}
	return out
}

// filterToken is a token of a filter. A string in a filter has no quote inside.
var filterToken = regexp.MustCompile(`'[^']*'|[A-Za-z0-9_.]+|<>|!=|\S`)

// filterForm leaves out what the server writes in its own way: the spaces between
// tokens, the case of a keyword, != for <>, and the order and the repeats in the list
// of an IN. So a filter in another spelling is a change and not a removal. Where a
// name ends and its case stay, or two filters could share one place, and the save
// could remove one of them without consent.
func filterForm(filter string) string {
	tokens := filterToken.FindAllString(filter, -1)
	list := 0 // where the list of an IN starts
	for i, token := range tokens {
		switch word := strings.ToUpper(token); word {
		case "IS", "NOT", "NULL", "IN", "TRUE", "FALSE": // no column of a filter can have such a name
			tokens[i] = word
		case "!=":
			tokens[i] = "<>"
		case "(":
			if list == 0 && i > 0 && tokens[i-1] == "IN" {
				list = i + 1
			}
		}
	}
	if end := len(tokens) - 1; list > 0 && list < end && tokens[end] == ")" {
		// The server sorts numbers by value. Both sides come through here, so any one
		// order does.
		values := []string{""}
		for _, token := range tokens[list:end] {
			if token == "," {
				values = append(values, "")
			} else {
				values[len(values)-1] += token + " "
			}
		}
		slices.Sort(values)
		tokens = append(tokens[:list], strings.Join(slices.Compact(values), ", "), ")")
	}
	return strings.Join(tokens, " ")
}

// contractChanges compares two contracts member by member. removed has the stored
// members that the new one lacks.
func contractChanges(stored, next kaizen.AkumaReportingContract) (changes, removed []string) {
	was, is := contractMembers(stored), contractMembers(next)
	show := func(place, value string) string {
		if at, _, ok := strings.Cut(place, " requiredFilters "); ok {
			return at + " requiredFilters: " + value
		}
		if value == "" {
			return place
		}
		return place + ": " + value
	}
	for _, place := range slices.Sorted(maps.Keys(was)) {
		if _, ok := is[place]; !ok {
			removed = append(removed, show(place, was[place]))
			changes = append(changes, "- "+show(place, was[place]))
		}
	}
	for _, place := range slices.Sorted(maps.Keys(is)) {
		old, ok := was[place]
		if !ok {
			changes = append(changes, "+ "+show(place, is[place]))
		} else if old != is[place] {
			changes = append(changes, "~ "+show(place, old)+" -> "+is[place])
		}
	}
	return changes, removed
}

func (r *contractRun) store(stored *kaizen.AkumaSourceReportingContract) (any, error) {
	expected := int64(0)
	if stored != nil {
		expected = stored.ContractRevision
	}
	view, err := governed(r.command, egress.Contract, func(ctx context.Context) (*kaizen.AkumaSourceReportingContract, error) {
		return r.client.Akuma.SetReportingContract(ctx, r.target, &r.file.contract, &kaizen.AkumaSetReportingContractOptions{ExpectedRevision: &expected})
	})
	if err != nil {
		return nil, r.refusal(err, "kai sent the contract and got no valid answer. It was stored or it was not. Run again: kai reads the stored contract first.")
	}
	if !strings.EqualFold(view.SourceID, r.target) {
		return nil, ticketFailure(1, "the API answered for another source than %s. The contract was stored or it was not. Run again: kai reads the stored contract first.", r.target)
	}
	status, text := "stored", fmt.Sprintf("Stored the reporting contract of source %s as revision %d.\n", r.target, view.ContractRevision)
	if view.Unchanged != nil && *view.Unchanged {
		status, text = "unchanged", fmt.Sprintf("no change, revision %d\n", view.ContractRevision)
	}
	return &ticketResult{text: text, body: map[string]any{"status": status, "sourceId": r.target, "contractRevision": view.ContractRevision,
		"contractHash": view.ContractHash, "warnings": r.problems(view.Warnings)}}, nil
}

// check sends the contract and stores nothing.
func (r *contractRun) check() (any, error) {
	result, err := governed(r.command, egress.ContractValidate, func(ctx context.Context) (*kaizen.AkumaReportingContractValidation, error) {
		return r.client.Akuma.ValidateReportingContract(ctx, r.target, &r.file.contract)
	})
	if err != nil {
		return nil, r.refusal(err, "kai sent the contract to be checked and got no valid answer. Nothing was stored.")
	}
	if !result.Valid {
		return nil, ticketFailure(1, "the API did not say that the contract is valid. Nothing was stored.")
	}
	return &ticketResult{text: fmt.Sprintf("The contract is valid for source %s. Nothing was stored.\n", r.target),
		body: map[string]any{"status": "valid", "sourceId": r.target, "contractHash": result.ContractHash, "warnings": r.problems(result.Warnings)}}, nil
}

type contractProblem struct {
	Path   string `json:"path"`
	Code   string `json:"code"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// problems places what the API says in the file, and prints it.
func (r *contractRun) problems(list []kaizen.AkumaReportingContractProblem) []contractProblem {
	out := make([]contractProblem, 0, len(list))
	for _, p := range list {
		at := r.file.root.At(p.Path)
		problem := contractProblem{r.clean(p.Path), r.clean(p.Code), at.Line, at.Col}
		r.say("%s:%d:%d: %s (%s)", r.path, problem.Line, problem.Column, problem.Code, problem.Path)
		out = append(out, problem)
	}
	return out
}

// refusal is the error of a request with the contract. unknown is the text for a
// request without a valid reply.
func (r *contractRun) refusal(err error, unknown string) error {
	if ledger := stopped(err); ledger != nil {
		return ledger
	}
	f := r.failure(err)
	const stored = "Nothing was stored."
	switch {
	case !f.refused():
		return r.apiError(1, f, "%s", unknown)
	case f.status == 409 && f.code == "reporting_contract_conflict":
		return r.apiError(1, f, "the stored contract changed, run again. %s", stored)
	case f.status == 400 && f.code == "reporting_contract_invalid":
		problems := r.problems(serverProblems(err))
		e := r.apiError(2, f, "the contract does not fit source %s. %s", r.target, stored)
		if slices.ContainsFunc(problems, func(p contractProblem) bool { return p.Code == "schema_facts_required" }) {
			r.say("schema_facts_required: on PostgreSQL an enum needs the column facts of the source, and this source has none. kai init --db-env sends them when it creates a source.")
		}
		e.body["problems"] = problems
		return e
	case f.status == 404 && f.server == "reporting contract or source not found":
		return r.apiError(1, f, "there is no source %s for this API key. %s", r.target, stored)
	case f.status == 404:
		return r.apiError(1, f, "%s", contractsOff)
	}
	return r.apiError(1, f, "the API refused the contract: %s. %s", f, stored)
}

func serverProblems(err error) (out []kaizen.AkumaReportingContractProblem) {
	var api *kaizen.KaizenError
	if !errors.As(err, &api) {
		return nil
	}
	list, _ := api.Data["problems"].([]any)
	for _, item := range list {
		problem, _ := item.(map[string]any)
		path, hasPath := problem["path"].(string)
		code, hasCode := problem["code"].(string)
		if hasPath && hasCode {
			out = append(out, kaizen.AkumaReportingContractProblem{Path: path, Code: code})
		}
	}
	return out
}

func (c *command) pullMeanings(args []string) (any, error) {
	r := c.contractRun()
	c.flags.BoolVar(&r.force, "force", false, "replace a file that has another contract")
	if err := c.parseArgs(args, 0); err != nil {
		return nil, err
	}
	if err := r.findSource(); err != nil {
		return nil, err
	}
	stored, err := r.stored()
	if err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, ticketFailure(1, "source %s has no reporting contract. kai wrote no file", r.target)
	}
	data, err := writeMeanings(stored.Contract, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot write the contract as a file: %w", err)
	}
	result := func(text string, written bool) (any, error) {
		return &ticketResult{text: text, body: map[string]any{"sourceId": r.target, "contractRevision": stored.ContractRevision, "file": r.path, "written": written}}, nil
	}
	_, err = os.Lstat(r.path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, usageError("cannot read " + r.path + ": " + cause(err))
	}
	if exists && !r.force {
		if have, err := readYAML(r.path); err != nil {
			return nil, err
		} else if file, err := compileMeanings(have); err != nil || !reflect.DeepEqual(contractMembers(file.contract), contractMembers(stored.Contract)) {
			return nil, usageError(r.path + " has another contract than source " + r.target + ". kai did not change it. Move it away, or replace it with --force")
		}
		return result(fmt.Sprintf("%s already has contract revision %d.\n", r.path, stored.ContractRevision), false)
	}
	if exists {
		err = replaceFile(r.path, data)
	} else {
		err = writeNew(r.path, data)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot write %s: %w", r.path, err)
	}
	return result(fmt.Sprintf("Wrote %s from contract revision %d of source %s.\n", r.path, stored.ContractRevision, r.target), true)
}
