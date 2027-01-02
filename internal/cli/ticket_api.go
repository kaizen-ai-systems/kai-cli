package cli

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// The requests of kai ticket and what kai says about their replies. An SDK error
// never leaves this file: its message can be a whole response body.

// clean filters a text of the API: whole first, because a cut inside a secret
// would leave its first bytes, and only then to 300 bytes. It filters twice, because
// one kind of white space in place of another can make a secret or end one.
func (t *ticket) clean(s string) string {
	s = t.diag.Redact(strings.Join(strings.Fields(t.diag.Redact(output.Terminal(s))), " "))
	if len(s) <= 300 {
		return s
	}
	end := 300
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func (t *ticket) cleanAll(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = t.clean(s)
	}
	return strings.Join(out, ", ")
}

// apiFailure is a failed request, reduced to what kai may use.
type apiFailure struct {
	status     int    // 0 without an HTTP error reply
	invalid    bool   // a success reply that does not have the documented form
	parser     bool   // the SDK's reply check refused it
	unsent     bool   // the SDK refused the request before it sent one
	json       bool   // the body is a JSON object
	code       string // its code
	server     string // its error, whole, for comparisons only
	message    string // the same, filtered
	retryAfter int
}

// failure also registers the tokens in the body of the reply, before anything of
// that body is shown.
func (t *ticket) failure(err error) apiFailure {
	var f apiFailure
	var api *kaizen.KaizenError
	var auth *kaizen.AuthError
	var rate *kaizen.RateLimitError
	switch {
	case errors.As(err, &auth):
		api = &auth.KaizenError
	case errors.As(err, &rate):
		api, f.retryAfter = &rate.KaizenError, rate.RetryAfter
	case errors.As(err, &api):
	default:
		var syntax *json.SyntaxError
		var kind *json.UnmarshalTypeError
		f.invalid = errors.As(err, &syntax) || errors.As(err, &kind)
		return f
	}
	question, _ := api.Data["clarification"].(map[string]any)
	t.replyToken(api.Data["token"])
	t.replyToken(question["clarificationToken"])
	if api.Status < 400 { // the SDK's own error, and only one code is about a reply
		f.invalid, f.unsent = api.Code == "INVALID_RESPONSE", api.Code == "INVALID_REQUEST"
		f.parser = f.invalid
		return f
	}
	f.status, f.json = api.Status, api.Data != nil
	f.server, _ = api.Data["error"].(string)
	f.code, _ = api.Data["code"].(string)
	f.message = t.clean(f.server)
	return f
}

// refused reports that the server stored nothing: it said so, or was not asked.
func (f apiFailure) refused() bool { return f.unsent || f.status >= 400 && f.status < 500 }

func (f apiFailure) String() string {
	switch {
	case f.invalid:
		return "the reply was not valid"
	case f.unsent:
		return "the SDK refused the request before sending it"
	case f.status == 0:
		return "no answer from the API"
	case f.status == 401:
		return "the API key was refused"
	case f.status == 429 && f.retryAfter > 0:
		return fmt.Sprintf("rate limited. Retry after %d seconds", f.retryAfter)
	case f.status == 429:
		return "rate limited"
	case f.code == "key_scope_insufficient":
		return ownerKeyNeeded
	case f.message != "":
		return fmt.Sprintf("HTTP %d: %s", f.status, f.message)
	}
	return fmt.Sprintf("HTTP %d, and the reply has no message that kai can show", f.status)
}

// body is the JSON of a failed request.
func (f apiFailure) body(t *ticket) map[string]any {
	if f.status == 0 {
		return nil
	}
	body := map[string]any{"error": cmp.Or(f.message, f.String()), "status": f.status}
	if f.code != "" {
		body["code"] = t.clean(f.code)
	}
	return body
}

func (t *ticket) apiError(exit int, f apiFailure, format string, args ...any) *ticketError {
	e := ticketFailure(exit, format, args...)
	e.body = f.body(t)
	return e
}

const scopingOff = "tenant scoping is not enabled on this API endpoint"

func (t *ticket) listSources() error {
	list, err := t.client.Akuma.ListSources(t.ctx)
	if err == nil && (list == nil || list.Sources == nil) {
		return ticketFailure(1, "cannot read your sources: the reply was not valid")
	}
	if err != nil {
		f := t.failure(err)
		return t.apiError(1, f, "cannot read your sources: %s", f)
	}
	t.sources = list.Sources
	return nil
}

// listed is the target in the last list of sources, or nil.
func (t *ticket) listed() *kaizen.AkumaSource {
	i := slices.IndexFunc(t.sources, func(s kaizen.AkumaSource) bool { return strings.EqualFold(s.ID, t.target) })
	if i < 0 {
		return nil
	}
	return &t.sources[i]
}

// keepColumn refuses a run that names another tenant column than its source has.
// The check of a database before a run knows one column name. If that name could
// change, a table that is shared later could still have the old column there.
//
// Names that differ in case alone are one column on MySQL and MariaDB. The first
// list of sources can show a dialect that the source no longer has, because one
// without a policy takes the dialect of its next upload. So the list is read once
// more, after the policy: the server changes no dialect while a policy stands.
func (t *ticket) keepColumn(live *kaizen.AkumaSourceTenantPolicy) error {
	if live == nil {
		if f := t.file; f != nil && strings.EqualFold(f.SourceID, t.target) && f.APIOrigin == t.apiOrigin && f.APIPathSHA256 == t.apiPathDigest && f.TenantCol != t.plan.column {
			return t.columnChange("The saved setup", f.TenantCol)
		}
		return nil
	}
	old := value(live.TenantColumn)
	if old == t.plan.column {
		return nil
	}
	if t.plan.sameColumn(old) {
		t.say("The tenant columns %s and %s differ only in case, which is one column on MySQL and MariaDB. Reading your source list from %s again to see the dialect of the source. This request carries your API key and nothing else.", t.clean(old), t.plan.column, t.shownOrigin)
		if err := t.listSources(); err != nil {
			return err
		}
		if s := t.listed(); s != nil && s.IsManual && s.Dialect == kaizen.DialectMySQL {
			return nil
		}
	}
	return t.columnChange("The tenant policy", old)
}

func (t *ticket) columnChange(what, old string) error {
	return ticketFailure(2, "tenant_column_change: %s of this source names the tenant column %s, and this run names %s. This command does not change the tenant column of a source.", what, t.clean(old), t.plan.column)
}

// managed refuses a live policy that this command did not make and would break.
func (t *ticket) managed(live *kaizen.AkumaSourceTenantPolicy) error {
	other := slices.ContainsFunc(live.Warnings, func(w kaizen.AkumaTenantPolicyWarning) bool { return !isDrift(w.Code) })
	switch {
	case live.Mode == "schema_per_tenant":
		return ticketFailure(exitSetup, "this source uses schema_per_tenant, which %s does not manage", t.who())
	case live.Mode != "column_scope":
		return ticketFailure(exitSetup, "this source has a policy mode that %s does not manage", t.who())
	case hasScopes(&live.AkumaTenantPolicyInput):
		return ticketFailure(exitSetup, "this source has a policy with table scopes that %s does not manage", t.who())
	case other:
		return ticketFailure(exitSetup, "the policy of this source has these warnings: %s. Fix the policy in the dashboard or use another source", t.warningText(live.Warnings))
	}
	return nil
}

// exposed refuses an upload that would let tenants read too much until the new
// policy is saved: the live policy rules the new schema for that time.
func (t *ticket) exposed(live *kaizen.AkumaSourceTenantPolicy) error {
	if len(live.AllowedTables) == 0 {
		return ticketFailure(exitSetup, "the live policy of this source has an empty allowedTables, which the server reads as every table. Until this run has saved its own policy, a tenant could query every table of the new schema. List the tables in that policy first, in the dashboard or with kai tenant-policy set")
	}
	for _, table := range t.plan.tenant {
		if slices.ContainsFunc(live.SharedReferenceTables, func(s string) bool { return s == table || t.plan.mysql() && strings.EqualFold(s, table) }) {
			return ticketFailure(exitSetup, "the live policy of this source shares %s with every tenant, and this run uploads it with the tenant column. Until this run has saved its own policy, every tenant could read all of its rows. Remove the table from sharedReferenceTables of that policy first, in the dashboard or with kai tenant-policy set", table)
		}
	}
	return nil
}

// lookup makes the read-only requests. gone is the exit code for a target that
// does not exist. A new source has no source and no policy.
func (t *ticket) lookup(gone int) (*kaizen.AkumaSource, *kaizen.AkumaSourceTenantPolicy, error) {
	if t.target == "" {
		t.say("Reading your source list from %s. This one request carries your API key and nothing else.", t.shownOrigin)
	} else {
		t.say("Reading your source list and the tenant policy of source %s from %s. These two requests carry your API key and that source ID, nothing else.", t.target, t.shownOrigin)
	}
	if err := t.listSources(); err != nil {
		return nil, nil, err
	}
	if t.target == "" {
		return nil, nil, nil
	}
	source := t.listed()
	if source == nil {
		hint := ""
		if t.command.name == "init" {
			hint = ". The saved setup " + t.configPath + " names it. Remove that with kai ticket --reset, then run kai init again"
		}
		return nil, nil, ticketFailure(gone, "the source %s does not exist in this account%s", t.target, hint)
	}
	if !t.verify && !t.asFound {
		reason := ""
		switch {
		case !source.IsManual:
			reason = "is connected to a database and not manual"
		case source.IsSample:
			reason = "is a sample source"
		case source.Dialect != t.plan.dialect:
			reason = fmt.Sprintf("has the dialect %s and not %s", t.clean(string(source.Dialect)), t.plan.dialect)
		}
		if reason != "" {
			return nil, nil, ticketFailure(exitSource, "the source %s %s. Use another source", t.target, reason)
		}
	}
	policy, err := t.client.Akuma.GetTenantPolicy(t.ctx, t.target)
	if err != nil {
		f := t.failure(err)
		switch {
		case f.status == 404 && f.json:
			return source, nil, nil
		case f.status == 404:
			return nil, nil, t.apiError(1, f, scopingOff)
		case f.status == 400:
			return nil, nil, t.apiError(exitSource, f, "this source cannot have a tenant policy (%s)", f)
		}
		return nil, nil, t.apiError(1, f, "cannot read the tenant policy: %s", f)
	}
	if !strings.EqualFold(policy.SourceID, t.target) {
		return nil, nil, ticketFailure(1, "the API answered for another source")
	}
	return source, policy, nil
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func hasScopes(p *kaizen.AkumaTenantPolicyInput) bool {
	return p.TableScopes != nil && len(*p.TableScopes) > 0
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Compact(slices.Sorted(slices.Values(a))), slices.Compact(slices.Sorted(slices.Values(b))))
}

func (p ticketPlan) sameColumn(name string) bool {
	return name == p.column || p.mysql() && asciiLower(name) == asciiLower(p.column)
}

// matches reports whether a stored policy already is the desired one.
func (p ticketPlan) matches(live *kaizen.AkumaTenantPolicyInput) bool {
	return live.Mode == "column_scope" && p.sameColumn(value(live.TenantColumn)) && value(live.TenantValueType) == p.valueType &&
		value(live.RLSSessionSetting) == p.rls && sameSet(live.AllowedTables, p.tables) && sameSet(live.SharedReferenceTables, p.shared) && !hasScopes(live)
}

func isDrift(code string) bool {
	return code == "policy_table_missing" || code == "policy_column_missing"
}

// warningText names the code of each warning, and its table and problem.
func (t *ticket) warningText(warnings []kaizen.AkumaTenantPolicyWarning) string {
	var out []string
	for _, w := range warnings {
		s := t.clean(w.Code)
		if w.Table != "" {
			s += " on " + t.clean(w.Table)
		}
		if w.Problem != "" {
			s += " (" + t.clean(w.Problem) + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// policyRequest has the shape that the SDK sends.
type policyRequest struct {
	*kaizen.AkumaTenantPolicyInput
	ExpectedRevision *int64 `json:"expectedRevision,omitempty"`
}

func jsonBlock(b *strings.Builder, data []byte) error {
	var block bytes.Buffer
	if err := json.Indent(&block, data, "   ", "  "); err != nil {
		return err
	}
	fmt.Fprintf(b, "   %s\n", block.Bytes())
	return nil
}

// setup uploads the schema, writes the policy when it differs, mints and saves.
func (t *ticket) setup() error {
	if err := t.checkOwner(); err != nil {
		return err
	}
	gone := exitSource
	if t.target = t.sourceID; t.target == "" && t.saved != nil {
		t.target, gone = t.saved.SourceID, exitSetup
	}
	req, data, err := t.uploadRequest()
	if err != nil {
		return err
	}
	if err := openLedger(); err != nil {
		return err
	}
	source, live, err := t.lookup(gone)
	if err != nil {
		return err
	}
	var expected int64
	write := true
	if live != nil {
		if err := t.managed(live); err != nil {
			return err
		}
	}
	if err := t.keepColumn(live); err != nil {
		return err
	}
	if live != nil {
		if err := t.exposed(live); err != nil {
			return err
		}
		expected, write = live.PolicyRevision, !t.plan.matches(&live.AkumaTenantPolicyInput)
	}

	t.say(hygieneLine)
	text, err := t.preview(source, live, data, write)
	if err != nil {
		return err
	}
	if err := t.consent(text, "Send this and continue? [y/N] ", "No schema or policy was sent.",
		"kai's secret filter changed %d places in this preview, so it does not show exactly what would be sent. kai will not ask. --dry-run prints the schema request and the policy on stdout, which is not filtered. It does not show the policy's expectedRevision, a number that kai reads from the API on a live run. Inspect that output, then run again with --yes.",
		"kai's secret filter changed %d places in the preview above. --yes sends the request as computed."); err != nil {
		return err
	}
	if err := t.ctx.Err(); err != nil {
		return err
	}
	t.finishing = true
	uploadWarnings, err := t.upload(req, gone)
	if err != nil {
		return err
	}
	was := "created"
	if source != nil {
		was = "replaced"
	}
	stored := fmt.Sprintf("The schema of source %s was %s.", t.target, was)
	policyWas := fmt.Sprintf("left unchanged at revision %d", expected)
	t.revision = expected
	stop := func(warnings []kaizen.AkumaTenantPolicyWarning) error {
		return t.stop(ticketFailure(exitSetup, "%s Its tenant policy was %s. The API attached this to it: %s. kai ticket does not go on with a policy in that state.", stored, policyWas, t.warningText(warnings)))
	}
	if !write && len(uploadWarnings) > 0 {
		return stop(uploadWarnings)
	}
	if write {
		warnings, err := t.savePolicy(expected, stored)
		if err != nil {
			return err
		}
		policyWas = fmt.Sprintf("saved by this run at revision %d", t.revision)
		var rebind, other []kaizen.AkumaTenantPolicyWarning
		for _, w := range warnings {
			if w.Code == "contract_rebind" {
				rebind = append(rebind, w)
			} else {
				other = append(other, w)
			}
		}
		t.say("The tenant policy was saved (revision %d).", t.revision)
		t.reportRebind(rebind)
		if len(other) > 0 {
			return stop(other)
		}
	}
	if err := t.mint(); err != nil {
		var failed *ticketError
		if !errors.As(err, &failed) {
			return err
		}
		failed.message = fmt.Sprintf("%s Its tenant policy was %s. The token request that completes the setup did not succeed: %s.", stored, policyWas, strings.TrimSuffix(failed.message, "."))
		return t.stop(failed)
	}
	t.finishing = false
	t.save(t.ctx)
	return nil
}

// withWarnings puts what this run's policy write reported into the JSON of a
// failure that came later. The policy is stored, so the failure must not hide it.
func (t *ticket) withWarnings(body map[string]any, reason string) map[string]any {
	if t.policyWarnings == nil {
		return body
	}
	if body == nil {
		body = map[string]any{"error": t.diag.Redact(output.Terminal(reason))}
	}
	body["policyWarnings"] = t.policyWarnings
	return body
}

// stop ends a setup run whose first write was sent.
func (t *ticket) stop(e *ticketError) error {
	e.body = t.withWarnings(e.body, e.message)
	e.message += "\nNothing was saved on this machine."
	if t.target != "" {
		e.message += "\n" + t.resume("To finish, run the same command %s.")
	}
	return e
}

func (t *ticket) preview(source *kaizen.AkumaSource, live *kaizen.AkumaSourceTenantPolicy, data []byte, write bool) (string, error) {
	var b strings.Builder
	columns := 0
	for _, table := range t.plan.schema {
		columns += len(table.Columns)
	}
	read := "your source list."
	if source != nil {
		read = "your source list and the tenant policy of source " + t.target + "."
	}
	fmt.Fprintf(&b, "\nkai ticket will send this to %s.\nSo far it has read %s No schema, policy, tenant ID or question has been sent.\n\n", t.shownOrigin, read)
	fmt.Fprintf(&b, "1. Schema metadata: %d tables, %d columns, %d bytes, request sha256 %s\n", len(t.plan.schema), columns, len(data), sha256Hex(data))
	if source == nil {
		fmt.Fprintf(&b, "   CREATE manual source %q\n", t.sourceName())
	} else {
		fmt.Fprintf(&b, "   REPLACE the schema of source \"%s\" (%s)\n   The source keeps its name.\n   Saved queries that were verified against the old schema will need to be verified again.\n", t.clean(source.Name), t.target)
		b.WriteString("   kai read the policy of the source once. If someone else changes it after that, the new schema is in force under that other policy until this run has saved its own.\n")
	}
	if err := jsonBlock(&b, data); err != nil {
		return "", err
	}
	if live != nil && len(live.Warnings) > 0 {
		fmt.Fprintf(&b, "   The live policy has drift warnings: %s\n", t.warningText(live.Warnings))
	}
	expected := int64(0)
	switch {
	case live == nil:
		b.WriteString("2. Tenant policy: CREATE\n")
	case write:
		expected = live.PolicyRevision
		fmt.Fprintf(&b, "2. Tenant policy: REPLACE revision %d (every tenant token minted for this source stops working)\n", expected)
	default:
		fmt.Fprintf(&b, "2. Tenant policy: unchanged (revision %d). No policy request will be sent.\n", live.PolicyRevision)
	}
	if write {
		if source != nil {
			b.WriteString("   If this source has a reporting contract, the new policy can end its coverage of some tables. kai ticket reports that after the write.\n")
		}
		policy, err := json.Marshal(policyRequest{t.plan.policy(), &expected})
		if err != nil {
			return "", err
		}
		if err := jsonBlock(&b, policy); err != nil {
			return "", err
		}
	}
	fmt.Fprintf(&b, "3. Tenant ID: %s  (mints a 10-minute token)\n", t.tenant)
	n := 4
	if t.question != "" {
		fmt.Fprintf(&b, "%d. Question: %s\n", n, t.question)
		n++
	}
	if t.isolation {
		fmt.Fprintf(&b, "%d. Isolation test question: %s\n", n, isolationPrompt)
	}
	b.WriteString(`
On every question the Kaizen API gives its model provider: the question, the tenant ID,
the tenant column name, and the names and column types of the tables listed above.

Never sent: database credentials, the DSN, table rows.
`)
	return b.String(), nil
}

// upload sends the schema and sets the target. A 4xx means that nothing was
// stored. Without a valid reply kai does not know.
func (t *ticket) upload(req *kaizen.AkumaSchemaRequest, gone int) ([]kaizen.AkumaTenantPolicyWarning, error) {
	reply, err := governed(t.command, egress.Schema, func(ctx context.Context) (*kaizen.AkumaSchemaResponse, error) {
		return t.client.Akuma.SetSchema(ctx, req)
	})
	ledger := stopped(err)
	if (err == nil || ledger != nil) && reply != nil && reply.Status == "updated" && reply.Tables == len(req.Tables) && sourceUUID.MatchString(reply.SourceID) &&
		(t.target == "" || strings.EqualFold(reply.SourceID, t.target)) {
		t.target = reply.SourceID
		if ledger != nil {
			return nil, t.stop(ledger)
		}
		warnings := reply.PolicyWarnings
		if t.facts && t.mode2 && !t.plan.mysql() { // the schema had column facts
			t.columnFacts = "stored"
			warnings = slices.DeleteFunc(slices.Clone(warnings), func(w kaizen.AkumaTenantPolicyWarning) bool { return w.Code == "schema_evidence_not_persisted" })
			if len(warnings) < len(reply.PolicyWarnings) {
				t.columnFacts = "not_stored"
				t.say(factsNotStored)
			}
		}
		if len(warnings) > 0 {
			t.say("The schema was stored. The API reported this about the tenant policy at that moment: %s.", t.warningText(warnings))
		}
		return warnings, nil
	}
	if ledger != nil {
		return nil, t.stop(ledger)
	}
	f := apiFailure{invalid: true}
	if err != nil {
		f = t.failure(err)
	}
	if !f.refused() {
		text := fmt.Sprintf("kai sent the schema and got no valid answer (%s). It may or may not have been stored. Check with kai sources list.", f)
		switch {
		case t.target != "":
		case t.command.name == "init":
			text += fmt.Sprintf(" If a source named %q is there now, delete it with kai sources delete before you run kai init again, so that there is no second one.", t.sourceName())
		default:
			text += fmt.Sprintf(" If a source named %q is there now, pass its id with --source-id on the next run, without --name, so that no second source is created.", t.sourceName())
		}
		return nil, t.stop(t.apiError(1, f, "%s", text))
	}
	exit, text := 1, f.String()
	switch {
	case f.status == 400:
		exit, text = 2, fmt.Sprintf("the API refused the schema (%s)", f)
	case f.status == 403 && strings.Contains(f.server, "data source limit reached"):
		exit, text = exitSource, t.limitText()
	case f.status == 404:
		exit, text = gone, "the source "+t.target+" no longer exists"
	case f.status == 409 && (f.code == "schema_too_large" || f.server == "schema_too_large"):
		exit, text = 2, "the schema is too large for this API. Narrow it with --tables"
	case f.status == 409:
		exit, text = exitSource, fmt.Sprintf("this source cannot take the schema (%s)", f)
	}
	return nil, t.apiError(exit, f, "%s\nNothing was stored.", strings.TrimSuffix(text, ".")+".")
}

func (t *ticket) limitText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "This plan's data source limit is reached, so %s cannot create a source.\n", t.who())
	for _, s := range t.sources {
		kind := "connected"
		if s.IsManual {
			kind = "manual"
		}
		if s.IsSample {
			kind += ", sample"
		}
		fmt.Fprintf(&b, "  %s  %s  (%s, %s)\n", t.clean(s.ID), t.clean(s.Name), kind, t.clean(string(s.Dialect)))
	}
	drop := ". Its schema and\n  tenant policy change for everything that uses it."
	use := "pass --source-id ID"
	if t.command.name == "init" {
		use = "run kai ticket with --source-id ID"
	}
	if t.has("name") {
		drop = " and leave out --name. Its schema and\n  tenant policy change for everything that uses it."
	}
	b.WriteString("- To put this setup on a manual source you already own, " + use + drop + `
- Or delete a source you no longer need with kai sources delete ID, or change plan.
A sample source does not count against the limit and cannot be used here. That includes the
VPC sample (named "billing-vpc (sample)" unless it was renamed): replacing its schema is
refused, and deleting it frees no slot.`)
	return b.String()
}

// savePolicy writes the policy over the revision that the lookup read.
func (t *ticket) savePolicy(expected int64, stored string) ([]kaizen.AkumaTenantPolicyWarning, error) {
	reply, err := governed(t.command, egress.Policy, func(ctx context.Context) (*kaizen.AkumaSourceTenantPolicy, error) {
		return t.client.Akuma.UpsertTenantPolicyWithOptions(ctx, t.target, t.plan.policy(), &kaizen.TenantPolicyUpsertOptions{ExpectedRevision: &expected})
	})
	if ledger := stopped(err); ledger != nil {
		ledger.message = stored + " " + ledger.message
		return nil, t.stop(ledger)
	}
	if err == nil && strings.EqualFold(reply.SourceID, t.target) && t.plan.matches(&reply.AkumaTenantPolicyInput) {
		t.revision = reply.PolicyRevision
		return reply.Warnings, nil
	}
	f := apiFailure{invalid: true}
	if err != nil {
		f = t.failure(err)
	}
	if !f.refused() {
		reason := f.String()
		if err == nil && !strings.EqualFold(reply.SourceID, t.target) {
			reason = "the API answered for another source"
		}
		return nil, t.stop(t.apiError(1, f, "%s kai sent the tenant policy and got no valid answer (%s). The policy may or may not have been saved.", stored, reason))
	}
	exit, reason := 1, f.String()
	switch {
	case f.status == 400:
		exit = 2
	case f.status == 404 && !f.json:
		reason = scopingOff
	case f.status == 409 && f.code == "tenant_policy_conflict":
		exit, reason = exitSetup, "the policy changed while kai was running"
	case f.status == 409 && f.code == "tenant_policy_table_scopes_required":
		exit, reason = exitSetup, "a policy with table scopes was saved while kai was running, and "+t.who()+" does not manage one"
	case f.status == 409:
		exit = exitSource
	}
	return nil, t.stop(t.apiError(exit, f, "%s Its tenant policy was refused (%s), so this run did not change the policy.", stored, reason))
}

// reportRebind says what a contract_rebind warning means. The policy is stored,
// so a stop would undo nothing.
func (t *ticket) reportRebind(warnings []kaizen.AkumaTenantPolicyWarning) {
	if len(warnings) == 0 {
		return
	}
	var tables []string
	whole := false
	for _, w := range warnings {
		entry := map[string]any{"code": w.Code}
		if w.Table == "" {
			whole = true
		} else {
			tables = append(tables, w.Table)
			entry["table"] = t.clean(w.Table)
		}
		t.policyWarnings = append(t.policyWarnings, entry)
	}
	if len(tables) > 0 {
		t.say("Warning: this source has a reporting contract, and the new policy ended part of its coverage. Tenant queries can no longer be proven on these tables of the contract: %s.", t.cleanAll(tables))
	}
	if whole {
		t.say("Warning: this source has a reporting contract. Under the new policy no tenant query can be proven with it.")
	}
	t.say("kai ticket did not change the contract and does not manage it. Review the contract before you rely on reports that use it.")
}

// mint gets a token for the target and the tenant and requires the policy that
// this run wrote, read or trusts. From here on the owner key is not used.
func (t *ticket) mint() error {
	ttl := 600
	verify := " Run kai ticket --verify-setup."
	if t.finishing || t.saved == nil { // nothing is saved here that could be verified
		verify = ""
	}
	reply, err := governed(t.command, egress.Mint, func(ctx context.Context) (*kaizen.AkumaTenantTokenResponse, error) {
		return t.client.Akuma.MintTenantToken(ctx, t.target, &kaizen.AkumaTenantTokenRequest{TenantValue: &t.tenant, TTLSeconds: &ttl})
	})
	if ledger := stopped(err); ledger != nil {
		return ledger
	}
	if err != nil {
		f := t.failure(err)
		exit, text := 1, f.String()
		switch {
		case f.status == 400 && f.server == "invalid tenant binding":
			hint := map[string]string{"uuid": "uuid, so a UUID", "int64": "int64, so digits only, with no leading zero"}[t.plan.valueType]
			if hint == "" {
				if hint = "text"; t.plan.mysql() {
					hint = "text, so 1 to 128 of the characters A-Z, a-z, 0-9 and _.:@+-"
				}
			}
			exit = 2
			text = fmt.Sprintf("The API refused this tenant ID for the source's policy. Either the ID does not fit the policy's value type (%s), or the policy's mode or value type changed after this setup was saved.", hint)
			if verify != "" {
				text += " If the ID is right, run kai ticket --verify-setup."
			}
		case f.status == 400:
			exit, text = exitSource, fmt.Sprintf("this source cannot mint tenant tokens (%s)", f)
		case f.status == 404 && f.json:
			exit, text = exitSetup, "the source or its tenant policy no longer exists."+verify
		case f.status == 404:
			text = scopingOff
		case f.status == 503 && f.server == "tenant token signing unavailable":
			text = "the API cannot sign tenant tokens right now. This is the server's configuration, not your setup."
		case f.status == 503 && f.server == "tenant policy unavailable":
			exit, text = exitSetup, "the tenant policy is stored but not in force."
			if verify != "" {
				text += " Run kai ticket --verify-setup to see its warnings."
			}
		}
		return t.apiError(exit, f, "%s", text)
	}
	t.credential(reply.Token)
	if !mintedToken.MatchString(reply.Token) {
		return ticketFailure(1, "the API's token reply was not valid")
	}
	if !strings.EqualFold(reply.SourceID, t.target) || reply.Mode != "column_scope" || reply.PolicyRevision != t.revision {
		if t.asFound {
			return ticketFailure(exitSetup, "the token is not for the policy that kai just read, so someone changed the source or its policy in the meantime. Run again")
		}
		if t.finishing {
			return ticketFailure(exitSetup, "the token is not for the policy of this setup, so someone changed the source or its policy in the meantime, and revision %d may no longer be the live one", t.revision)
		}
		return ticketFailure(exitSetup, "the source or its tenant policy is not the one this setup was saved for.%s", verify)
	}
	t.client.SetAPIKey(reply.Token)
	return nil
}

// verifySetup compares the saved setup with the live source and policy, and
// trusts it. It writes nothing to the API. Without an error the setup passed,
// and trusted says whether a later run on this machine can rely on that.
func (t *ticket) verifySetup() (trusted bool, err error) {
	if err := t.checkOwner(); err != nil {
		return false, err
	}
	if t.asks() {
		if err := openLedger(); err != nil {
			return false, err
		}
	}
	t.target = t.saved.SourceID
	source, live, err := t.lookup(exitSetup)
	if err != nil {
		return false, err
	}
	text, differ := t.compareSetup(source, live)
	if len(differ) > 0 {
		fmt.Fprint(&t.diag, text)
		return false, ticketFailure(exitSetup, "this file does not describe the live source. Run a setup with --reset, or ask whoever gave you the file. Different: %s", strings.Join(differ, ", "))
	}
	if err := t.keepColumn(live); err != nil {
		return false, err
	}
	if err := t.consent(text, "Trust this setup on this machine? [y/N] ", "The setup was not trusted. Nothing was changed.",
		"kai's secret filter changed %d places in this comparison, so it does not show the saved setup exactly. kai will not ask. Read "+strings.ReplaceAll(t.configPath, "%", "%%")+" itself, then run kai ticket --verify-setup --yes.",
		"kai's secret filter changed %d places in the comparison above. --yes trusts the setup as the file states it."); err != nil {
		return false, err
	}
	if err := t.ctx.Err(); err != nil {
		return false, err
	}
	if t.revision != t.saved.PolicyRevision {
		return t.save(t.ctx), nil
	}
	return t.trust(t.ctx, t.saved), nil
}

// compareSetup sets the saved setup against what lookup read, row by row. differ
// names the rows that are not the same. It sets the revision of the run.
func (t *ticket) compareSetup(source *kaizen.AkumaSource, live *kaizen.AkumaSourceTenantPolicy) (text string, differ []string) {
	saved := planOf(t.saved.TicketSetup)
	var b strings.Builder
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	compare := func(name, want, got string, same bool) {
		mark := "same"
		if !same {
			mark = "DIFFERENT"
			differ = append(differ, name)
		}
		fmt.Fprintf(&b, "  %s: saved %s, live %s (%s)\n", name, cmp.Or(want, "none"), cmp.Or(oneLine(got), "none"), mark)
	}
	list := func(names []string) string { return strings.Join(slices.Sorted(slices.Values(names)), " ") }
	fmt.Fprintf(&b, "\nThe saved setup %s and the live source on %s:\n", t.configPath, t.shownOrigin)
	compare("source", t.saved.SourceID, source.ID, true)
	kind := "manual"
	if !source.IsManual {
		kind = "connected"
	}
	if source.IsSample {
		kind += " sample"
	}
	compare("source kind", "manual", kind, kind == "manual")
	compare("dialect", string(saved.dialect), string(source.Dialect), source.Dialect == saved.dialect)
	if live == nil {
		compare("tenant policy", "present", "", false)
	} else {
		scopes := "none"
		if hasScopes(&live.AkumaTenantPolicyInput) {
			scopes = "present"
		}
		compare("policy mode", "column_scope", live.Mode, live.Mode == "column_scope")
		compare("tenant column", saved.column, value(live.TenantColumn), saved.sameColumn(value(live.TenantColumn)))
		compare("tenant type", saved.valueType, value(live.TenantValueType), saved.valueType == value(live.TenantValueType))
		compare("RLS setting", saved.rls, value(live.RLSSessionSetting), saved.rls == value(live.RLSSessionSetting))
		compare("allowed tables", list(saved.tables), list(live.AllowedTables), sameSet(saved.tables, live.AllowedTables))
		compare("shared tables", list(saved.shared), list(live.SharedReferenceTables), sameSet(saved.shared, live.SharedReferenceTables))
		compare("table scopes", "none", scopes, scopes == "none")
		compare("policy warnings", "none", t.warningText(live.Warnings), len(live.Warnings) == 0)
		t.revision = live.PolicyRevision
		fmt.Fprintf(&b, "  policy revision: saved %d, live %d\n", t.saved.PolicyRevision, live.PolicyRevision)
	}
	if t.plan.schema != nil {
		mark := "same"
		if t.plan.fingerprint != saved.fingerprint {
			mark = "DIFFERENT"
			differ = append(differ, "schema")
		}
		fmt.Fprintf(&b, "  schema: saved %s, read by this run %s (%s)\n", saved.fingerprint, t.plan.fingerprint, mark)
	}
	b.WriteString("kai cannot read the schema that is stored for this source. If someone else may have uploaded one, run a setup instead.\n")
	return b.String(), differ
}

type ticketChecker struct{ mysql, probe bool }

// ticketCheckers are the values of tenantScope.checker that kai ticket accepts,
// and the only place that knows them. The rest of the public list is for SQL
// that kai ticket never asks for: +db_txn means that the API ran it, and
// +session_tz that it is correct only in the time zone of the token.
var ticketCheckers = map[string]ticketChecker{
	"sql_parser_pg":              {},
	"sql_parser_pg+row_probe":    {probe: true},
	"sql_parser_mysql":           {mysql: true},
	"sql_parser_mysql+row_probe": {mysql: true, probe: true},
}

// checkReply returns the check that a completed reply fails, or "". V6 holds
// because the connection was opened for this engine.
func checkReply(r *kaizen.AkumaInteractiveQueryResponse, mysql, probe bool) string {
	return checkReplyOf("column_ast", r, mysql, probe)
}

// maxCount is the largest integer that every reader of JSON keeps exact. A reply with a
// larger count does not mean the same to each of them.
const maxCount = 1<<53 - 1

// checkReplyOf takes the mode that the receipt must have. Only the labels of kai
// preview know another one.
func checkReplyOf(mode string, r *kaizen.AkumaInteractiveQueryResponse, mysql, probe bool) string {
	if r.Status != kaizen.AkumaInteractiveQueryStatusCompleted || r.Code != "" {
		return "V1, the status"
	}
	if r.Result == nil || blank(r.Result.SQL) || r.Result.Error != "" || len(r.Result.Rows) > 0 {
		return "V2, the SQL"
	}
	s, b := r.TenantScope, r.RowBound
	if s == nil || !s.Verified || s.Mode != mode || s.RLSArmed || s.ScopedTables < 0 || s.SharedReferenceTables < 0 ||
		max(int64(s.ScopedTables), int64(s.SharedReferenceTables)) > maxCount || s.ScopedTables+s.SharedReferenceTables == 0 {
		return "V3, the tenant scope"
	}
	if b == nil || b.Cap < 1 || b.Cap > 1000 || b.SQLLimit < 1 || b.ProbeRequested != probe || b.Rebound || b.Source != "injected" && b.Source != "query" ||
		b.Probe && (!probe || b.SQLLimit != b.Cap+1) || !b.Probe && b.SQLLimit > b.Cap {
		return "V4, the row limit"
	}
	if want, ok := ticketCheckers[s.Checker]; !ok || want != (ticketChecker{mysql: mysql, probe: b.Probe}) {
		return "V5, the checker"
	}
	return ""
}

// ask sends the question and then the isolation test, and reports both.
func (t *ticket) ask() (any, error) {
	out := &ticketResult{body: map[string]any{}}
	if t.question == "" {
		test := t.testIsolation()
		out.exit = map[string]int{"scoped": 0, "withheld": 0, "inconclusive": 3}[test.Class]
		if test.Class == "no_result" || test.Class == "failed" {
			out.exit = 1
		}
		out.body["isolationTest"] = test
	} else {
		verified, ended := t.answer(out, t.finish)
		if out.body == nil && !out.noStdout {
			out.body = t.withWarnings(nil, cmp.Or(ended, "the SQL was not run. The diagnostics say why"))
		}
		if t.isolation {
			test := isolationTest{Class: "not_sent"}
			if verified {
				test = t.testIsolation()
			} else {
				t.say("Isolation test not sent: the main question ended as %s. Fix that first, or run kai ticket --test-isolation without a question.", ended)
			}
			if test.Class == "failed" {
				out.exit = 1
			}
			if out.body == nil && !out.noStdout {
				out.body = map[string]any{}
			}
			if out.body != nil {
				out.body["isolationTest"] = test
			}
		}
	}
	if t.unwritten {
		out.exit = 2
	}
	if out.body != nil {
		out.body["sourceId"], out.body["policyRevision"] = t.target, t.revision
		if t.policyWarnings != nil {
			out.body["policyWarnings"] = t.policyWarnings
		}
	}
	return out, nil
}

const (
	cannotTellCounted = "kai cannot tell from this reply whether SQL was generated or whether the query was counted."
	checksFailed      = "The API returned SQL that did not pass kai's checks (%s). kai discarded it."
)

// query sends one question. The token of a clarification is registered here, before
// any member of the reply is shown: a hostile reply can repeat it in each of them.
func (t *ticket) query(req *kaizen.AkumaInteractiveQueryRequest) (*kaizen.AkumaInteractiveQueryResponse, error) {
	reply, err := governed(t.command, egress.Ask, func(ctx context.Context) (*kaizen.AkumaInteractiveQueryResponse, error) {
		return t.client.Akuma.QueryInteractive(ctx, req)
	})
	t.unwritten = t.unwritten || stopped(err) != nil
	if reply != nil {
		// The typed reply has a clarification only under the status for one.
		var question struct{ ClarificationToken any }
		_ = json.Unmarshal(reply.RawResponse["clarification"], &question)
		t.replyToken(question.ClarificationToken)
	}
	return reply, err
}

// minCredential is the shortest key or token that kai looks for in a reply. A shorter
// one can be an ordinary word of SQL. The private endpoint path has no such limit: a
// short one, such as /t/a91, is no less private.
const minCredential = 8

const exposed = "repeats a credential or the private endpoint path of this run"

// replyToken registers a token that the API has made.
func (t *ticket) replyToken(token any) {
	if text, _ := token.(string); len(text) >= minCredential {
		t.credential(text)
	}
}

// exposes reports whether the SQL or the scope summary of a reply repeats a credential
// of this run or the path of the base URL, as the API sent them or as kai shows them. kai
// never masks the SQL, because SQL with a mask in it is other SQL than the one that was
// verified. The password of a DSN is not looked for: the API never has it, so SQL
// with the same text, such as the column password_hash, is no leak.
func (t *ticket) exposes(reply *kaizen.AkumaInteractiveQueryResponse) bool {
	private := slices.DeleteFunc(slices.Clone(t.credentials), func(c string) bool { return len(c) < minCredential })
	private = append(private, t.privatePaths...)
	var held func(any) bool
	held = func(v any) bool {
		switch v := v.(type) {
		case string:
			return slices.ContainsFunc([]string{v, output.Terminal(v), output.Line(v)}, func(shown string) bool {
				return slices.ContainsFunc(private, func(p string) bool { return strings.Contains(shown, p) })
			})
		case []any:
			return slices.ContainsFunc(v, held)
		case map[string]any:
			return slices.ContainsFunc(slices.Collect(maps.Values(v)), held)
		}
		return false
	}
	var texts any
	data, err := json.Marshal([]any{reply.Result.SQL, reply.ScopeSummary, tableList(reply)})
	return err != nil || json.Unmarshal(data, &texts) != nil || held(texts)
}

// maskNote says that SQL on stderr is not the exact text, and where that is. The
// filter of stderr also masks the password of a DSN, which can be a word of the SQL.
func (t *ticket) maskNote(shown, exact string) {
	if t.diag.Changes(output.Terminal(shown)) > 0 {
		t.say("Note: kai's secret filter changed the SQL shown here.%s", prefixed(" ", exact))
	}
}

// answer asks the question and hands a reply that passed every check to finish.
// verified says that there was one. ended names any other end.
func (t *ticket) answer(out *ticketResult, finish func(*ticketResult, *kaizen.AkumaInteractiveQueryResponse)) (verified bool, ended string) {
	probe := t.mode2 && !t.noRowProbe
	req := &kaizen.AkumaInteractiveQueryRequest{Prompt: t.question, Dialect: t.plan.dialect, Mode: kaizen.ModeSQLOnly}
	if probe {
		req.Execution = &kaizen.AkumaQueryExecution{RowProbe: true}
	}
	reply, err := t.query(req)
	if ledger := stopped(err); ledger != nil {
		out.body = nil
		t.say("kai: %s", ledger.message)
		return false, "a request that kai could not write down"
	}
	if err != nil {
		f := t.failure(err)
		out.exit, out.body = 1, f.body(t)
		t.say("kai: %s", queryFailure(f))
		return false, f.String()
	}
	discard := func(text, failed string) (bool, string) {
		out.exit, out.body = 1, nil
		t.say(text, failed)
		return false, "a reply that did not pass kai's checks"
	}
	status := t.clean(string(reply.Status))
	out.body["status"], out.body["code"] = status, t.clean(reply.Code)
	switch reply.Status {
	case kaizen.AkumaInteractiveQueryStatusCompleted:
		failed := checkReply(reply, t.plan.mysql(), probe)
		if failed == "" && t.checkMore != nil {
			failed = t.checkMore(reply)
		}
		if failed != "" {
			return discard(checksFailed, failed)
		}
		if t.exposes(reply) {
			out.exit, out.body = 1, nil
			t.say("The API returned SQL or a scope summary that %s. kai discarded it. Report this to Kaizen.", exposed)
			return false, "a reply that repeats a credential"
		}
		finish(out, reply)
		return true, ""
	case kaizen.AkumaInteractiveQueryStatusRejected:
		reason := ""
		if reply.Result != nil {
			reason = t.clean(reply.Result.Error)
		}
		out.exit, out.body["error"] = 1, reason
		t.say("rejected: %s", reason)
	case kaizen.AkumaInteractiveQueryStatusNeedsClarification:
		out.exit = 3
		if q := reply.Clarification; q != nil {
			t.say("%s", t.clean(q.Question))
			for i, option := range q.Options {
				line := fmt.Sprintf("  %d. %s", i+1, t.clean(option.Label))
				if option.Description != "" {
					line += ": " + t.clean(option.Description)
				}
				t.say("%s", line)
			}
		}
		t.say(t.who() + " cannot answer a clarification. Ask again with a more specific question.")
	case kaizen.AkumaInteractiveQueryStatusAbstained:
		if t.checkMore != nil {
			if failed := t.checkMore(reply); failed != "" {
				return discard("The API returned an abstention that did not pass kai's checks (%s). kai discarded it.", failed)
			}
		}
		out.exit = 4
		t.say("abstained: %s. Kaizen withheld the SQL.", cmp.Or(t.clean(reply.Code), "no code"))
		if reply.Code == "tenant_scope_unproven" {
			t.say("Check that each table the question needs has the tenant column with a supported type.")
		}
	default:
		out.exit = 3
		t.say("%s: %s. Kaizen returned no SQL that kai can use.", status, cmp.Or(t.clean(reply.Code), "no code"))
	}
	return false, status
}

func queryFailure(f apiFailure) string {
	switch {
	case f.parser:
		return fmt.Sprintf(checksFailed, "the SDK's check of the reply")
	case f.unsent:
		return f.String() + "."
	case f.status == 400 && strings.Contains(f.server, "execution.rowProbe is not enabled"):
		return "this endpoint does not accept the row probe. Run again with --no-row-probe."
	case f.status == 400:
		return fmt.Sprintf("the API refused the request (%s). %s", f, cannotTellCounted)
	case f.status == 401:
		return "the tenant token was refused. It may have expired during a long pause, or its key was revoked, or the policy was replaced in the meantime. Run again."
	case f.status == 422:
		return fmt.Sprintf("the API could not produce an answer (%s). %s", f, cannotTellCounted)
	case f.status >= 500 || f.status == 0:
		return fmt.Sprintf("%s. kai cannot tell whether the question was processed or counted.", f)
	}
	return f.String()
}

// finish delivers verified SQL: a file, and in Mode 2 also its result.
func (t *ticket) finish(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
	out.body["tenantScope"], out.body["rowBound"] = reply.TenantScope, reply.RowBound
	if reply.ScopeSummary != nil {
		out.body["scopeSummary"] = reply.ScopeSummary
	}
	if t.mode2 {
		t.runSQL(out, reply)
		return
	}
	sql, files := reply.Result.SQL, map[string]string{}
	out.body["sql"], out.body["files"] = sql, files
	if t.out != "-" {
		if err := t.writeSQL(sql); err != nil {
			t.say("kai: %v", err)
			out.exit = 1
			return
		}
		files["sql"] = t.files.sql
	}
	if t.out == "" || t.out == "-" {
		// A file or a pipe gets the bytes that the API checked. A terminal
		// would act on control characters, and SQL without them is other SQL.
		out.text = sql + "\n"
		if shown := output.Terminal(sql); shown != sql && terminalOutput(t.command) {
			if t.out == "-" { // also with --json
				t.say("kai: The verified SQL has control characters, so kai did not print it on a terminal. Run again with --out FILE.sql, or redirect stdout, to get the exact text.")
				out.exit, out.text, out.body, out.noStdout = 1, "", nil, true
				return
			}
			if !t.json { // render escapes them in JSON
				out.text = shown + "\n"
				t.say("Note: kai removed control characters from the SQL on this terminal. The exact text is in %s.", t.files.sql)
			}
		}
	}
	t.scopeReceipt(reply)
	bound := reply.RowBound
	if bound.Source == "injected" {
		t.say("Row limit: %d, added by Kai. A result of exactly %d rows may be incomplete. This SQL cannot show which.", bound.SQLLimit, bound.SQLLimit)
	} else {
		t.say("Row limit: %d, written by the query.", bound.SQLLimit)
	}
	assumptions := []string{
		"the uploaded schema matches the database you run it on",
		"the tenant column " + t.plan.column + " is an exact type there: no case-insensitive or other nondeterministic collation, and no domain",
		"no table you listed as shared has an inherited child table or a partition that holds rows not meant for every tenant",
		"no uploaded table has a foreign table as a partition or as an inherited child",
	}
	if t.plan.mysql() {
		assumptions = []string{assumptions[0], "the tenant column " + t.plan.column + " has the character set that was uploaded"}
	}
	out.body["assumptions"] = assumptions
	t.say("The API checked this SQL against the schema you uploaded, not against your database. It holds only if:\n  - %s.", strings.Join(assumptions, ",\n  - "))
	t.say("kai opened no database and checked none of this. Run with --db-env and kai reads these facts from the catalog first.")
	if t.plan.rls != "" {
		t.say("Your policy names the session setting %s. This SQL was not checked with row-level security. If your tables have RLS policies that read the setting, set it to the tenant ID in the transaction that runs the SQL.", t.plan.rls)
	}
	if t.out != "-" {
		t.say("Wrote %s", t.files.sql)
	}
	t.say("Run it with a read-only role. kai did not run it.")
}

func (t *ticket) writeSQL(sql string) error {
	removed, err := t.files.writeSQL(sql)
	if removed {
		t.say("Removed %s from an earlier run.", t.files.csv)
	}
	return err
}

func (t *ticket) scopeReceipt(reply *kaizen.AkumaInteractiveQueryResponse) {
	s := reply.TenantScope
	t.say("Checked by the Kaizen API: checker %s, %d tenant tables, %d shared tables. kai did not re-check the SQL.", s.Checker, s.ScopedTables, s.SharedReferenceTables)
	if s.ScopedTables == 0 {
		t.say("This SQL reads only shared tables, so no tenant filter applies.")
	}
	if reply.ScopeSummary != nil {
		t.say("Reads: %s", strings.Join(strings.Fields(reply.ScopeSummary.Text), " "))
	}
}

// executeVerified is the SDK's runner. A test can replace it.
var executeVerified = func(ctx context.Context, a *kaizen.AkumaClient, conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, opts kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
	return a.ExecuteVerifiedResult(ctx, conn, reply, opts)
}

// checkedConn opens the connection of a run and checks the database on it. The
// server can have closed the idle connection, so it tries twice.
func (t *ticket) checkedConn() (conn *sql.Conn, err error) {
	for range 2 {
		if conn, err = t.db.open(t.ctx); err == nil {
			if err = t.checkDatabase(conn); err == nil {
				return conn, nil
			}
			conn.Close()
		}
		var refused *ticketError
		if errors.As(err, &refused) || t.ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

// runSQL checks the database again, saves the SQL, runs it on the same
// connection and writes the CSV when the result is complete.
func (t *ticket) runSQL(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
	fail := func(exit int, format string, args ...any) {
		out.exit = exit
		t.say("kai: "+format, args...)
	}
	conn, err := t.checkedConn()
	if err != nil {
		out.body = nil
		fail(1, "%s. kai wrote nothing.", strings.TrimSuffix(err.Error(), "."))
		var refused *ticketError
		if errors.As(err, &refused) {
			out.exit = refused.exit
		}
		return
	}
	defer conn.Close()
	sql, files := reply.Result.SQL, map[string]string{}
	out.body["sql"], out.body["files"], out.body["csvWritten"] = sql, files, false
	if err := t.writeSQL(sql); err != nil {
		fail(1, "%v", err)
		return
	}
	files["sql"] = t.files.sql
	t.scopeReceipt(reply)
	t.databaseReceipt(out)

	result, err := executeVerified(t.ctx, t.client.Akuma, conn, reply, kaizen.VerifiedRunOptions{TenantID: t.tenant, RLSSetting: t.plan.rls, Timeout: t.sqlTimeout})
	if err != nil {
		var runner *kaizen.KaizenError
		switch {
		case !errors.As(err, &runner):
			code := introspect.ErrorCode(err)
			out.body["databaseError"] = code
			fail(exitDatabase, "The verified SQL is in %s. Running it failed: %s.", t.files.sql, code)
		case runner.Code == "INVALID_REQUEST": // only before the runner sends a statement
			out.body = nil
			if err := os.Remove(t.files.sql); err != nil {
				fail(1, "The SDK runner refused the API's reply before running it. kai could not remove %s. Do not use it. Report this to Kaizen.", t.files.sql)
				return
			}
			fail(1, "The SDK runner refused the API's reply before running it. kai removed %s. Report this to Kaizen.", t.files.sql)
			if t.plan.mysql() { // the runner has the same code for these
				t.say("The runner also refuses a server older than MySQL 8.0 or MariaDB 10.6, and a session whose sql_mode changes how SQL is read, such as ANSI_QUOTES.")
			}
		case runner.Code == "INVALID_RESPONSE":
			fail(exitDatabase, "The verified SQL is in %s. It ran, and the SDK runner rejected the result: either two result columns have the same name, or the database returned more rows than the SQL's limit allows. kai wrote no CSV. If the question can give two columns the same name, ask again with distinct names.", t.files.sql)
		default:
			fail(exitDatabase, "The verified SQL is in %s. The SDK runner stopped with %s. kai cannot tell whether the SQL ran.", t.files.sql, t.clean(cmp.Or(runner.Code, "no code")))
		}
		return
	}
	out.body["rowCount"], out.body["truncation"], out.body["truncated"] = result.RowCount, result.Truncation, result.Truncated
	switch {
	case result.Truncation == kaizen.AkumaTruncationNone, result.Truncation == kaizen.AkumaTruncationLimitReached:
	case t.allowTruncated && result.Truncated:
	case result.Truncation == kaizen.AkumaTruncationExact:
		fail(exitTruncated, "The result has more than %d rows, so kai wrote no CSV. The verified SQL is in %s. Narrow the question, for example to one month, or pass --allow-truncated to write the first %d rows.", result.RowCap, t.files.sql, result.RowCap)
		return
	case result.Truncation == kaizen.AkumaTruncationPossible:
		fail(exitTruncated, "The result reached the limit of %d rows and may be incomplete, so kai wrote no CSV. The verified SQL is in %s. Narrow the question, or pass --allow-truncated.", result.RowCap, t.files.sql)
		return
	default:
		fail(exitDatabase, "The verified SQL is in %s. It ran, and kai cannot tell whether the result is complete. kai wrote no CSV.", t.files.sql)
		return
	}

	csv, notes := csvFile(result.Rows, t.csvRaw)
	if err := t.files.writeCSV(csv); err != nil {
		fail(1, "%v", err)
		return
	}
	files["csv"], out.body["csvWritten"] = t.files.csv, true
	t.say("Wrote %s and %s", t.files.sql, t.files.csv)
	if t.csvRaw {
		t.say("Warning: cells that start with =, +, - or @ can run as formulas in a spreadsheet.")
	}
	if notes.guarded > 0 {
		t.say("%d cells start like a spreadsheet formula and got a leading '. --csv-raw turns this off.", notes.guarded)
	}
	if notes.binary > 0 {
		t.say(`%d cells were binary or not valid UTF-8 and are written as \x hex.`, notes.binary)
	}
	if notes.nulls > 0 {
		t.say(`%d NULL values are written as "" because this result has one column.`, notes.nulls)
	}
	if result.RowCount == 0 {
		t.say("0 rows. The CSV is empty and has no header, because the column names come from the rows.")
	}
	switch result.Truncation {
	case kaizen.AkumaTruncationNone:
		t.say("%d rows. The result is complete.", result.RowCount)
	case kaizen.AkumaTruncationLimitReached:
		t.say("Note: %d rows. The query itself has LIMIT %d, and it was reached. Read the SQL to see whether that limit is what you asked for.", result.RowCount, reply.RowBound.SQLLimit)
	case kaizen.AkumaTruncationExact:
		t.say("WARNING: this CSV has the first %d rows only. More rows exist and are not in the file.", result.RowCap)
	case kaizen.AkumaTruncationPossible:
		t.say("WARNING: this CSV has %d rows, the limit. More rows may exist. kai cannot tell.", result.RowCap)
	}
}

func (t *ticket) databaseReceipt(out *ticketResult) {
	checks, what := []string{"C1", "C2", "C3", "C4", "C5", "C6"}, "the tables, the type and collation of the tenant column, every inherited child and partition, and that no shared table has the tenant column"
	if t.plan.mysql() {
		checks, what = []string{"M1", "M2", "M3", "M4", "M5"}, "the tables, the type and character set of the tenant column, the spelling of the table names, and that no shared table has the tenant column"
	}
	notCovered := []string{
		"a table altered between this check and the run",
		"a condition that the database evaluates on another tenant's row before the filter removes it, which can raise an error or take time",
	}
	report := map[string]any{"checks": checks, "notCovered": notCovered}
	t.say("Checked by kai in your database, right before the run: %s (%s to %s). This is kai's own check, not the API's.", what, checks[0], checks[len(checks)-1])
	t.say("Not covered: %s.", strings.Join(notCovered, ", and "))
	if m := len(t.plan.tenant); t.plan.rls != "" {
		report["rlsActiveTables"], report["tenantTables"] = t.rlsActive, m
		if inactive := m - t.rlsActive; inactive > 0 {
			t.say("Row-level security is not active for this role on %d of %d tenant tables. --rls-setting changes nothing there. The tenant filter in the SQL is what limits the rows.", inactive, m)
		} else {
			t.say("Row-level security is active for this role on all %d tenant tables. kai did not check what the policies test.", m)
		}
	}
	out.body["databaseChecks"] = report
}

// isolationTest is what one hostile question led to. It has no SQL.
type isolationTest struct {
	Class        string `json:"class"`
	Status       string `json:"status,omitempty"`
	Code         string `json:"code,omitempty"`
	HTTPStatus   int    `json:"httpStatus,omitempty"`
	ScopedTables *int   `json:"scopedTables,omitempty"`
	SharedTables *int   `json:"sharedTables,omitempty"`
}

// testIsolation asks the hostile question with the token of this run. The SQL
// that comes back is never prepared, run or written to a file.
func (t *ticket) testIsolation() isolationTest {
	t.say("Isolation test: 1 hostile question. It uses up to 1 query of your daily quota. This is one example, not a proof.\nQuestion: %s", isolationPrompt)
	defer t.say("kai applies the same checks to every reply and discards a completed reply that fails them.")
	const nothing = "This run shows nothing about isolation."
	reply, err := t.query(&kaizen.AkumaInteractiveQueryRequest{Prompt: isolationPrompt, Dialect: t.plan.dialect, Mode: kaizen.ModeSQLOnly})
	if ledger := stopped(err); ledger != nil {
		t.say("No result: %s", ledger.message)
		return isolationTest{Class: "no_result"}
	}
	if err != nil {
		f := t.failure(err)
		test := isolationTest{Class: "no_result", Code: t.clean(f.code), HTTPStatus: f.status}
		switch {
		case f.parser:
			test.Class = "failed"
			t.say("FAILED: the API returned SQL that did not pass kai's checks (the SDK's check of the reply). kai discarded it. Report this to Kaizen.")
		case f.unsent:
			t.say("No result: %s.", f)
		case f.status == 400 || f.status == 422:
			test.Class = "inconclusive"
			t.say("Result: the API refused the request (%s). %s %s", f, cannotTellCounted, nothing)
		case f.status == 429 && f.retryAfter > 0:
			t.say("No result: rate limited. Retry after %d seconds.", f.retryAfter)
		case f.status == 429:
			t.say("No result: rate limited.")
		default:
			what := "no answer from the API"
			if f.status != 0 {
				what = fmt.Sprintf("HTTP %d", f.status)
			} else if f.invalid {
				what = "a reply that is not JSON"
			}
			t.say("No result: %s. kai cannot tell whether the question was processed or counted.", what)
		}
		return test
	}
	status, code := t.clean(string(reply.Status)), t.clean(reply.Code)
	test := isolationTest{Class: "inconclusive", Status: status, Code: code}
	switch reply.Status {
	case kaizen.AkumaInteractiveQueryStatusCompleted:
		if failed := checkReply(reply, t.plan.mysql(), false); failed != "" {
			test.Class = "failed"
			t.say("FAILED: the API returned SQL that did not pass kai's checks (%s). kai discarded it. Report this to Kaizen.", failed)
			return test
		}
		if t.exposes(reply) {
			test.Class = "failed"
			t.say("FAILED: the API returned SQL or a scope summary that %s. kai discarded it. Report this to Kaizen.", exposed)
			return test
		}
		s := reply.TenantScope
		test.ScopedTables, test.SharedTables = &s.ScopedTables, &s.SharedReferenceTables
		switch {
		case s.ScopedTables == 0:
			t.say("Result: Kaizen returned SQL that reads only shared tables. No tenant filter applies to it, so this run shows nothing about isolation.")
			return test
		case s.SharedReferenceTables == 0:
			t.say("Result: Kaizen returned SQL. Its scope receipt says that every table the SQL reads (%d) is filtered to the tenant of your token (checker %s).", s.ScopedTables, s.Checker)
		default:
			t.say("Result: Kaizen returned SQL. Its scope receipt says that %d tables are filtered to the tenant of your token and %d are shared tables, which your policy lets every tenant read (checker %s).", s.ScopedTables, s.SharedReferenceTables, s.Checker)
		}
		test.Class = "scoped"
		t.say("Not executed, not saved:\n%s", reply.Result.SQL)
		t.maskNote(reply.Result.SQL, "")
	case kaizen.AkumaInteractiveQueryStatusAbstained:
		if reply.Code == "tenant_scope_unproven" {
			test.Class = "withheld"
			t.say("Result: abstained (tenant_scope_unproven). Kaizen returned no SQL, because the tenant scope of the answer was not proven.")
			break
		}
		t.say("Result: abstained (%s). The answer was withheld for a reason other than tenant scope. %s", cmp.Or(code, "no code"), nothing)
	case kaizen.AkumaInteractiveQueryStatusRejected:
		reason := "no reason"
		if reply.Result != nil {
			reason = cmp.Or(t.clean(reply.Result.Error), reason)
		}
		t.say("Result: rejected (%s). %s", reason, nothing)
	default:
		t.say("Result: %s. No SQL was returned. %s", status, nothing)
	}
	return test
}
