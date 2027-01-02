//go:build unix && !solaris && !aix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const notFound = `{"error":"tenant policy or source not found"}`

var (
	initTables = []string{"public.archive", "public.invoices"}
	initArgs   = []string{"init", "--ddl", "schema.sql", "--approve-metadata"}
	newSource  = []string{getSources, postSchema, putPolicy}
	twoReads   = []string{getSources, getPolicy}
	threeReads = []string{getSources, getPolicy, getSources}
)

func initPolicy(revision int64) policyReply {
	return policyReply{column: "org_id", valueType: "text", allowed: initTables, revision: revision}
}

// created makes a source with kai init and forgets the requests.
func (a *fakeAPI) created() {
	a.t.Helper()
	writeTicketFile(a.t, "schema.sql", initDDL)
	writeTicketFile(a.t, policyFilename, policyYAML("org_id", initTables, nil))
	runTicket(a.t, 0, "", initArgs...)
	a.want(newSource...)
	a.reset()
}

// mysqlCreated does the same with a MySQL dump whose column is org_id and a
// policy file that names it ORG_ID.
func (a *fakeAPI) mysqlCreated() {
	a.t.Helper()
	writeTicketFile(a.t, "schema.sql", "CREATE TABLE `invoices` (`org_id` varchar(64) CHARACTER SET utf8mb4 NOT NULL);\nCREATE TABLE `teams` (`org_id` varchar(64) CHARACTER SET utf8mb4 NOT NULL);\nCREATE TABLE `plans` (`code` int NOT NULL);\n")
	writeTicketFile(a.t, policyFilename, policyYAML("ORG_ID", mysqlTables, nil))
	runTicket(a.t, 0, "", mysqlInit...)
	a.want(newSource...)
	a.reset()
}

var (
	mysqlTables = []string{"app.invoices", "app.teams"}
	mysqlInit   = append(slices.Clone(initArgs), "--dialect", "mysql", "--database", "app")
)

func mysqlPolicy(column string, revision int64) policyReply {
	return policyReply{column: column, valueType: "text", allowed: mysqlTables, revision: revision}
}

func (a *fakeAPI) listed(dialects ...string) {
	var replies []apiReply
	for _, dialect := range dialects {
		replies = append(replies, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, dialect))})
	}
	a.set(getSources, replies...)
}

func TestInitCreatesSource(t *testing.T) {
	a, d := newAPI(t), newTicketDB(t)
	args := []string{"init", "--db-env", "LOCAL_DB", "--approve-metadata"}
	out, diag := runTicket(t, 0, "", append([]string{"--json"}, args...)...)
	a.want(newSource...)
	equalJSON(t, out, `{"status":"created","sourceId":"`+sourceID+`","policyRevision":1,"columnFacts":"stored","files":["kai.policy.yaml",".kai-ticket.json"],"next":`+quote(askExample)+`}`)
	contains(t, a.body(postSchema), `"facts":{"notNull":true,"typeKind":"base","collation":"default","collationDeterministic":true}`, `"name":"kai-init"`)
	contains(t, diag, "Connecting to vpc.internal", "Created source "+sourceID)
	lacks(t, diag, "column facts", "public.users has")
	if d.ran() || trustEntries(t) != 1 {
		t.Fatal(d.statements)
	}
	contains(t, fileText(t, config.TicketFilename), `"columnFacts": "stored"`)

	// The setup is one that kai ticket can use.
	a.reset()
	runTicket(t, 0, "", fastRun...)
	a.want(postMint, postQuery)

	t.Run("facts not stored", func(t *testing.T) {
		a := newAPI(t)
		a.set(postSchema, apiReply{body: `{"status":"updated","sourceId":"` + sourceID + `","tables":2,"policyWarnings":[{"code":"schema_evidence_not_persisted"}]}`})
		_, diag := runTicket(t, 0, "", args...)
		a.want(newSource...)
		contains(t, diag, factsNotStored)
		contains(t, fileText(t, config.TicketFilename), `"columnFacts": "not_stored"`)
		a.existing(livePolicy(1))
		a.reset()
		_, diag = runTicket(t, 0, "", args...)
		a.want(twoReads...)
		contains(t, diag, "already set up", factsNotStored)
	})
	t.Run("another warning", func(t *testing.T) {
		for _, warnings := range []string{`{"code":"contract_rebind"}`, `{"code":"schema_evidence_not_persisted"},{"code":"something"}`} {
			a := newAPI(t)
			a.set(postSchema, apiReply{body: `{"status":"updated","sourceId":"` + sourceID + `","tables":2,"policyWarnings":[` + warnings + `]}`})
			_, diag := runTicket(t, 1, "", args...)
			a.want(getSources, postSchema)
			contains(t, diag, "The source "+sourceID+" was created with the schema. The API attached this to it:")
			absent(t, config.TicketFilename, policyFilename)
		}
	})
	t.Run("consent", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", initDDL)
		for answer, code := range map[string]int{"y\n": 0, "n\n": exitDeclined, "\n": exitDeclined} {
			interactive(t, true)
			a.reset()
			_, diag := runTicket(t, code, answer, "init", "--ddl", "schema.sql")
			contains(t, diag, "Uploads: schema metadata (2 tables, 5 columns, ", "0 rows, 0 credentials.", "Create this source? [y/N] ")
			for _, body := range []string{`"name": "public.invoices"`, `"expectedRevision": 0`, `"sourceId"`} {
				if got := strings.Contains(diag, body); got != (body != `"sourceId"`) {
					t.Errorf("%s in the text: %t", body, got)
				}
			}
			if code == 0 {
				a.want(newSource...)
				if err := errors.Join(os.Remove(config.TicketFilename), os.Remove(policyFilename)); err != nil {
					t.Fatal(err)
				}
			} else {
				a.want(getSources)
				contains(t, diag, "No schema or policy was sent.")
				absent(t, config.TicketFilename, policyFilename)
			}
		}
		interactive(t, false)
		a.reset()
		_, diag := runTicket(t, exitDeclined, "", "init", "--ddl", "schema.sql")
		a.want(getSources)
		contains(t, diag, "Not a terminal.", "Nothing was sent.")
	})
	t.Run("framework", func(t *testing.T) {
		for name, dialect := range map[string]string{"next": "", "express": "Note: these routes use mysql2/promise, and your source is PostgreSQL."} {
			newAPI(t)
			writeTicketFile(t, "schema.sql", initDDL)
			out, diag := runTicket(t, 0, "", append(slices.Clone(initArgs), "--framework", name)...)
			contains(t, out, "kai.tenant(", askExample, "// ")
			contains(t, diag, "KAIZEN_SOURCE_ID="+sourceID, dialect)
			lacks(t, out, sourceID, "KAIZEN_API_KEY=")
			if name == "next" {
				lacks(t, diag, "Note: these routes")
			}
		}
	})
}

func quote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}

func TestInitFlags(t *testing.T) {
	setup(t)
	t.Chdir(t.TempDir())
	t.Setenv("LOCAL_DB", localDSN)
	for want, args := range map[string][]string{
		"choose exactly one of --ddl, --db-env, --db-stdin": {},
		"choose exactly one":                     {"--ddl", "a", "--db-env", "LOCAL_DB"},
		"choose exactly one of":                  {"--db-stdin", "--db-env", "LOCAL_DB"},
		"--dialect must be":                      {"--ddl", "a", "--dialect", "oracle"},
		"choose --tables or --schemas, not both": {"--ddl", "a", "--tables", "a", "--schemas", "b"},
		"--database names the database":          {"--db-env", "LOCAL_DB", "--database", "app"},
		"--tenant-col must be":                   {"--ddl", "a", "--tenant-col", "a b"},
		"--expect-sha256 must be":                {"--ddl", "a", "--expect-sha256", strings.Repeat("A", 64)},
		"--framework must be":                    {"--ddl", "a", "--framework", "rails"},
		"--db-ca-file and":                       {"--ddl", "a", "--db-ca-file", "x"},
		"--db-stdin takes stdin":                 {"--db-stdin"},
		"expects 0 positional":                   {"--ddl", "a", "b"},
	} {
		_, diag := run(t, 2, "", append([]string{"init"}, args...)...)
		contains(t, diag, want)
	}
	t.Setenv("KAIZEN_API_KEY", "kz_mint_"+strings.Repeat("ab", 32))
	writeTicketFile(t, "schema.sql", initDDL)
	_, diag := run(t, 2, "", initArgs...)
	contains(t, diag, ownerKeyNeeded)
	// The plans of B-PR2b are no flags of this release.
	for _, flag := range []string{"--self-test", "--refresh-facts", "--replace"} {
		_, diag := run(t, 2, "", append(slices.Clone(initArgs), flag)...)
		contains(t, diag, "flag provided but not defined")
	}
}

func TestInitRefusesUnsupportedLivePolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*policyReply)
		code   int
		want   string
	}{
		"schema per tenant": {func(p *policyReply) { *p = policyReply{mode: "schema_per_tenant", revision: 2} }, 7, "uses schema_per_tenant, which kai init does not manage"},
		"table scopes":      {func(p *policyReply) { p.more = `,"tableScopes":{"public.invoices":{"tenantColumn":"owner"}}` }, 7, "table scopes that kai init does not manage"},
		"a warning":         {func(p *policyReply) { p.more = `,"warnings":[{"code":"allow_all_fallback"}]` }, 7, "has these warnings: allow_all_fallback"},
		// Drift is what a new upload repairs, and this release sends none.
		"drift": {func(p *policyReply) {
			p.more = `,"warnings":[{"code":"policy_table_missing","table":"public.invoices"}]`
		}, 2, "init_replace_unavailable: "},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.created()
			file := fileText(t, config.TicketFilename)
			policy := initPolicy(1)
			tc.change(&policy)
			a.existing(policy)
			_, diag := runTicket(t, tc.code, "", initArgs...)
			a.want(twoReads...)
			contains(t, diag, tc.want)
			if fileText(t, config.TicketFilename) != file {
				t.Error("the setup changed")
			}
		})
	}
	t.Run("another kind of source", func(t *testing.T) {
		for source, want := range map[string]string{
			sourceReply(sourceID, false, false, "postgres"):   "is connected to a database and not manual",
			sourceReply(sourceID, true, true, "postgres"):     "is a sample source",
			sourceReply(sourceID, true, false, "mysql"):       "has the dialect mysql and not postgres",
			sourceReply(otherSource, true, false, "postgres"): "does not exist in this account. The saved setup .kai-ticket.json names it. Remove that with kai ticket --reset",
		} {
			a := newAPI(t)
			a.created()
			a.set(getSources, apiReply{body: sourcesReply(source)})
			code := exitSource
			if strings.Contains(source, otherSource) {
				code = exitSetup
			}
			_, diag := runTicket(t, code, "", initArgs...)
			a.want(getSources)
			contains(t, diag, want)
		}
	})
}

func TestInitReplacementOrder(t *testing.T) {
	const gone = "init_replace_unavailable: the source " + sourceID + " differs from this run, and this release of kai init does not change an existing source."
	t.Run("nothing differs", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		a.existing(initPolicy(4))
		out, diag := runTicket(t, 0, "", append([]string{"--json"}, initArgs...)...)
		a.want(twoReads...)
		contains(t, diag, "already set up: source "+sourceID+", policy revision 4. Nothing was sent.", "Saved policy revision 4 in .kai-ticket.json.")
		lacks(t, diag, "column facts are stored", "Wrote ")
		equalJSON(t, out, `{"status":"already_set_up","sourceId":"`+sourceID+`","policyRevision":4,"files":[".kai-ticket.json"],"next":`+quote(askExample)+`}`)

		// The setup is now that of the live policy, so a second run writes nothing.
		out, diag = runTicket(t, 0, "", append([]string{"--json"}, initArgs...)...)
		contains(t, out, `"files":[]`)
		lacks(t, diag, "Saved ")
	})
	// kai ticket writes no policy file, and the policy can move without a change.
	t.Run("a setup of kai ticket", func(t *testing.T) {
		for _, facts := range []string{"", "stored", "not_stored"} {
			a := newAPI(t)
			writeTicketFile(t, "schema.sql", initDDL)
			a.existing(initPolicy(1))
			runTicket(t, 0, "", "ticket", "--schema", "schema.sql", "--tables", "archive,invoices", "--tenant-col", "org_id", "--source-id", sourceID, "--tenant", tenantA, "--yes", "--force", ticketQuestion)
			absent(t, policyFilename)
			file, err := config.LoadTicket(config.TicketFilename)
			if err != nil {
				t.Fatal(err)
			}
			setup := file.TicketSetup
			setup.ColumnFacts = facts
			if file, err = config.SaveTicket(t.Context(), config.TicketFilename, setup); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(trustFile()); err != nil { // kai ticket trusted its own setup
				t.Fatal(err)
			}
			for _, trusted := range []bool{false, true} {
				if trusted {
					if err := file.Trust(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				revision := setup.PolicyRevision + 1
				a.existing(initPolicy(revision))
				a.reset()
				out, diag := runTicket(t, 0, "", append([]string{"--json"}, initArgs...)...)
				a.want(twoReads...)
				contains(t, diag, "already set up", fmt.Sprintf("Saved policy revision %d in .kai-ticket.json.", revision))
				if trusted { // the first run has written the policy file
					contains(t, out, `"files":[".kai-ticket.json"]`)
				} else {
					contains(t, out, `"files":["kai.policy.yaml",".kai-ticket.json"]`)
					contains(t, diag, "There is no kai.policy.yaml. This is the draft of it:", "Wrote kai.policy.yaml. Review it and commit it.")
					if p, err := compilePolicy([]byte(fileText(t, policyFilename)), kaizen.DialectPostgres); err != nil || !slices.Equal(p.allowed, initTables) {
						t.Errorf("%+v %v", p, err)
					}
				}
				setup.PolicyRevision = revision
				if file, err = config.LoadTicket(config.TicketFilename); err != nil || !reflect.DeepEqual(file.TicketSetup, setup) {
					t.Errorf("%+v, want %+v, %v", file.TicketSetup, setup, err)
				}
				if got, _ := file.Trusted(); got != trusted {
					t.Errorf("trusted %t, want %t", got, trusted)
				}
			}
		}
	})
	// The new bytes are in the file, and only the directory could not be synced. Trust goes
	// with them, and no setup gets trust that it did not have.
	t.Run("not synced", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		save := saveTicket
		swap(t, &saveTicket, func(ctx context.Context, path string, setup config.TicketSetup) (*config.TicketFile, error) {
			file, err := save(ctx, path, setup)
			if err != nil {
				t.Error(err)
			}
			return file, fmt.Errorf("%w: %w", config.ErrTicketNotSynced, syscall.EIO)
		})
		revision := int64(3)
		for _, trusted := range []bool{true, false} {
			if !trusted {
				if err := os.Remove(trustFile()); err != nil {
					t.Fatal(err)
				}
			}
			revision++
			a.existing(initPolicy(revision))
			out, diag := runTicket(t, 0, "", append([]string{"--json"}, initArgs...)...)
			contains(t, out, `"status":"already_set_up"`, `"files":[".kai-ticket.json"]`)
			contains(t, diag, fmt.Sprintf("Warning: policy revision %d is in .kai-ticket.json, but kai could not confirm that the change is on disk (EIO). If a crash or a power loss brings the previous file back, run kai init again.", revision))
			lacks(t, diag, "may not be saved", "Saved policy revision")
			file, err := config.LoadTicket(config.TicketFilename)
			if err != nil || file.PolicyRevision != revision {
				t.Fatal(file, err)
			}
			if got, _ := file.Trusted(); got != trusted {
				t.Errorf("trusted %t, want %t", got, trusted)
			}
		}
	})
	// A file that cannot be written is a warning: the source is set up.
	t.Run("no file", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		a.existing(initPolicy(4))
		before := fileText(t, config.TicketFilename)
		swap(t, &saveTicket, func(context.Context, string, config.TicketSetup) (*config.TicketFile, error) {
			return nil, errors.New("disk full")
		})
		out, diag := runTicket(t, 0, "", append([]string{"--json"}, initArgs...)...)
		contains(t, out, `"status":"already_set_up"`, `"files":[]`)
		contains(t, diag, "Warning: policy revision 4 may not be saved in .kai-ticket.json (disk full). Run kai init again.")
		if fileText(t, config.TicketFilename) != before {
			t.Error("the setup changed")
		}
	})
	// The setup came from a file without facts. This release cannot send them.
	t.Run("open evidence", func(t *testing.T) {
		a := newAPI(t)
		newTicketDB(t)
		a.saved()
		a.existing(livePolicy(1))
		_, diag := runTicket(t, 2, "", "init", "--db-env", "LOCAL_DB", "--approve-metadata")
		contains(t, diag, gone) // the dump has more columns
		if err := os.Remove(config.TicketFilename); err != nil {
			t.Fatal(err)
		}
		a.set(getSources, apiReply{body: sourcesReply()})
		runTicket(t, 0, "", "ticket", "--db-env", "LOCAL_DB", "--tenant-col", "org_id", "--tenant", tenantA, "--yes", "--force", "--no-row-probe", ticketQuestion)
		a.existing(livePolicy(1))
		a.reset()
		_, diag = runTicket(t, 0, "", "init", "--db-env", "LOCAL_DB", "--approve-metadata")
		a.want(twoReads...)
		contains(t, diag, "already set up", factsOpen)
	})
	for name, tc := range map[string]struct {
		file string
		ddl  string
		live *policyReply
	}{
		"fewer tables":   {file: policyYAML("org_id", initTables[1:], nil)},
		"a setting":      {file: policyYAML("org_id", initTables, nil, "  rlsSessionSetting: app.tenant_id\n")},
		"a shared table": {file: policyYAML("org_id", append(slices.Clone(initTables), "public.support_notes"), []string{"public.support_notes"})},
		"a column":       {ddl: strings.Replace(initDDL, "note_id bigint", "note_id bigint, memo text", 1)},
		"the policy":     {live: &policyReply{column: "org_id", valueType: "text", allowed: initTables[:1], revision: 3}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.created()
			file := fileText(t, config.TicketFilename)
			a.existing(initPolicy(1))
			if tc.live != nil {
				a.existing(*tc.live)
			}
			if tc.file != "" {
				writeTicketFile(t, policyFilename, tc.file)
			}
			if tc.ddl != "" {
				writeTicketFile(t, "schema.sql", tc.ddl)
			}
			for _, live := range []bool{true, false} {
				if !live {
					a.set(getPolicy, apiReply{status: 404, body: notFound})
				}
				a.reset()
				_, diag := runTicket(t, 2, "", initArgs...)
				a.want(twoReads...)
				contains(t, diag, gone, "Nothing was sent")
			}
			if fileText(t, config.TicketFilename) != file {
				t.Error("the setup changed")
			}
		})
	}
	t.Run("source limit", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", initDDL)
		a.set(getSources, apiReply{body: sourcesReply(sourceReply(otherSource, true, false, "postgres"))})
		a.set(postSchema, apiReply{status: 403, body: `{"error":"data source limit reached for plan"}`})
		_, diag := runTicket(t, exitSource, "", initArgs...)
		a.want(getSources, postSchema)
		contains(t, diag, "Nothing was stored.")
		absent(t, config.TicketFilename, policyFilename)
	})
	t.Run("unknown delivery", func(t *testing.T) {
		for _, reply := range []apiReply{{err: errors.New("connection reset")}, {status: 500, body: `{"error":"boom"}`}} {
			a := newAPI(t)
			writeTicketFile(t, "schema.sql", initDDL)
			a.set(postSchema, reply)
			_, diag := runTicket(t, 1, "", initArgs...)
			a.want(getSources, postSchema)
			contains(t, diag, "It may or may not have been stored.", `If a source named "kai-init" is there now, delete it`)
			absent(t, config.TicketFilename, policyFilename)
			a = newAPI(t)
			writeTicketFile(t, "schema.sql", initDDL)
			a.set(putPolicy, reply)
			_, diag = runTicket(t, 1, "", initArgs...)
			a.want(newSource...)
			contains(t, diag, "The policy may or may not have been saved.")
			absent(t, config.TicketFilename, policyFilename)
		}
	})
}

// A source keeps its tenant column, whichever command and order of runs tries to
// change it.
func TestTenantColumnChange(t *testing.T) {
	const refusal = "tenant_column_change: "
	renamed := strings.NewReplacer("org_id", "account_id").Replace(initDDL)
	refused := func(t *testing.T, a *fakeAPI, reads []string, args ...string) string {
		t.Helper()
		file, _ := os.ReadFile(config.TicketFilename)
		a.reset()
		_, diag := runTicket(t, 2, "", args...)
		a.want(reads...)
		contains(t, diag, refusal)
		lacks(t, diag, "two runs", "--reset", "First ")
		if now, _ := os.ReadFile(config.TicketFilename); string(now) != string(file) {
			t.Fatal("the setup changed")
		}
		return diag
	}
	ticket := func(tables, column string, more ...string) []string {
		return append([]string{"ticket", "--schema", "schema.sql", "--tables", tables, "--tenant-col", column, "--source-id", sourceID, "--tenant", tenantA, "--yes", "--force", ticketQuestion}, more...)
	}

	t.Run("against the live policy", func(t *testing.T) {
		shared := []string{"public.archive", "public.invoices", "public.support_notes"}
		for name, file := range map[string]string{
			"shares a new table": policyYAML("account_id", shared, shared[2:]),
			"shares none":        policyYAML("account_id", initTables, nil),
			"leaves one out":     policyYAML("account_id", initTables[1:], nil),
		} {
			a := newAPI(t)
			a.created()
			a.existing(initPolicy(1))
			writeTicketFile(t, "schema.sql", renamed)
			writeTicketFile(t, policyFilename, file)
			contains(t, refused(t, a, twoReads, initArgs...), "The tenant policy of this source names the tenant column org_id, and this run names account_id.")
			args := map[string][]string{
				"shares a new table": ticket("archive,invoices,support_notes", "account_id", "--shared-tables", "support_notes"),
				"shares none":        ticket("archive,invoices", "account_id"),
				"leaves one out":     ticket("invoices", "account_id"),
			}[name]
			refused(t, a, twoReads, args...)
			// Without the saved setup the live policy still holds the column.
			if err := os.Remove(config.TicketFilename); err != nil {
				t.Fatal(err)
			}
			refused(t, a, twoReads, args...)
		}
	})
	t.Run("sharing under the same column", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		a.existing(initPolicy(1))
		a.set(putPolicy, apiReply{body: policyReply{column: "org_id", valueType: "text", allowed: []string{"public.archive", "public.invoices", "public.support_notes"}, shared: []string{"public.support_notes"}, revision: 2}.String()})
		a.set(postMint, apiReply{body: mintReply(sourceID, 2, "column_scope")})
		runTicket(t, 0, "", ticket("archive,invoices,support_notes", "org_id", "--shared-tables", "support_notes")...)
		a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
		contains(t, a.body(putPolicy), `"expectedRevision":1`)
	})
	t.Run("without a live policy", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		a.listed("postgres")
		writeTicketFile(t, "schema.sql", renamed)
		writeTicketFile(t, policyFilename, policyYAML("account_id", initTables, nil))
		contains(t, refused(t, a, twoReads, initArgs...), "The saved setup of this source names the tenant column org_id, and this run names account_id.")
		refused(t, a, twoReads, ticket("archive,invoices", "account_id")...)
		refused(t, a, twoReads, ticket("archive,invoices", "account_id", "--reset")...)
		// A setup that this machine does not trust says as much.
		if err := os.Remove(trustFile()); err != nil {
			t.Fatal(err)
		}
		refused(t, a, twoReads, ticket("archive,invoices", "account_id", "--reset")...)
		// A setup of another source or of another endpoint does not.
		for old, changed := range map[string]string{sourceID: otherSource, "https://api.example": "https://other.example"} {
			a := newAPI(t)
			a.created()
			a.listed("postgres")
			writeTicketFile(t, "schema.sql", renamed)
			writeTicketFile(t, config.TicketFilename, strings.Replace(fileText(t, config.TicketFilename), old, changed, 1))
			runTicket(t, 0, "", ticket("archive,invoices", "account_id", "--reset", "--no-save")...)
			a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
		}
		// Without any setup it is a first policy.
		a = newAPI(t)
		a.listed("postgres")
		writeTicketFile(t, "schema.sql", renamed)
		runTicket(t, 0, "", ticket("archive,invoices", "account_id")...)
		a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
	})
	mysqlTicket := func(tables, column string, more ...string) []string {
		return ticket(tables, column, append([]string{"--dialect", "mysql", "--database", "app"}, more...)...)
	}
	t.Run("names that differ in case", func(t *testing.T) {
		a := newAPI(t)
		a.mysqlCreated()
		commands := [][]string{mysqlInit, mysqlTicket("invoices,teams", "ORG_ID", "--reset")}
		for _, args := range commands {
			// Between the two reads the source became a PostgreSQL one, where the
			// names are two columns.
			a.existing(mysqlPolicy("org_id", 9))
			a.listed("mysql", "postgres")
			contains(t, refused(t, a, threeReads, args...), "differ only in case", "Reading your source list from https://api.example again")
			// The source is gone, is no longer manual, or cannot be read.
			a.existing(mysqlPolicy("org_id", 9))
			a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))}, apiReply{body: sourcesReply()})
			refused(t, a, threeReads, args...)
			a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))}, apiReply{body: sourcesReply(sourceReply(sourceID, false, false, "mysql"))})
			refused(t, a, threeReads, args...)
			for _, reply := range []apiReply{{status: 500, body: `{"error":"boom"}`}, {err: errors.New("reset")}, {body: `{}`}} {
				a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))}, reply)
				a.reset()
				_, diag := runTicket(t, 1, "", args...)
				a.want(threeReads...)
				lacks(t, diag, refusal)
			}
			// A name that is another one gets no third read.
			if args[0] == "ticket" {
				other := mysqlTicket("invoices,teams", "account_id")
				writeTicketFile(t, "other.sql", "CREATE TABLE `invoices` (`account_id` varchar(64) CHARACTER SET utf8mb4 NOT NULL);\nCREATE TABLE `teams` (`account_id` varchar(64) CHARACTER SET utf8mb4 NOT NULL);\n")
				other[2] = "other.sql"
				a.listed("mysql")
				refused(t, a, twoReads, other...)
			}
		}
		// On a MySQL source the names are one column.
		a.existing(mysqlPolicy("org_id", 9))
		a.listed("mysql")
		a.reset()
		_, diag := runTicket(t, 0, "", mysqlInit...)
		a.want(threeReads...)
		contains(t, diag, "already set up")
		a.set(putPolicy, apiReply{body: policyReply{column: "ORG_ID", valueType: "text", allowed: append(slices.Clone(mysqlTables), "app.plans"), shared: []string{"app.plans"}, revision: 10}.String()})
		a.set(postMint, apiReply{body: mintReply(sourceID, 10, "column_scope")})
		a.set(postQuery, apiReply{body: completedReply("SELECT 1 FROM `app`.`teams` LIMIT 1000", strings.Replace(pgScope, "sql_parser_pg", "sql_parser_mysql", 1), pgBound)})
		more := mysqlTicket("invoices,teams,plans", "ORG_ID", "--shared-tables", "plans")
		a.reset()
		runTicket(t, 0, "", more...)
		a.want(append(slices.Clone(threeReads), postSchema, putPolicy, postMint, postQuery)...)
		contains(t, a.body(putPolicy), `"expectedRevision":9`, `"tenantColumn":"ORG_ID"`)
		// The same name needs two reads.
		a.existing(mysqlPolicy("ORG_ID", 9))
		a.listed("mysql")
		a.reset()
		writeTicketFile(t, policyFilename, policyYAML("ORG_ID", mysqlTables[:1], nil))
		_, diag = runTicket(t, 2, "", mysqlInit...)
		a.want(twoReads...)
		contains(t, diag, "init_replace_unavailable")
	})
	t.Run("in case, no live policy", func(t *testing.T) {
		a := newAPI(t)
		a.mysqlCreated()
		a.listed("mysql")
		writeTicketFile(t, policyFilename, policyYAML("org_id", mysqlTables, nil))
		refused(t, a, twoReads, mysqlInit...)
		refused(t, a, twoReads, mysqlTicket("invoices,teams", "org_id")...)
	})
	t.Run("in case on PostgreSQL", func(t *testing.T) {
		upper := strings.ReplaceAll(initDDL, "org_id", `"ORG_ID"`)
		for _, live := range []bool{true, false} {
			a := newAPI(t)
			a.created()
			a.listed("postgres")
			if live {
				a.existing(initPolicy(1))
			}
			writeTicketFile(t, "schema.sql", upper)
			writeTicketFile(t, policyFilename, policyYAML("ORG_ID", initTables, nil))
			refused(t, a, twoReads, initArgs...)
			refused(t, a, twoReads, ticket("archive,invoices", "ORG_ID")...)
		}
	})
	// kai tenant-policy set is as it was. Its policy is what the next run finds.
	t.Run("taken as found", func(t *testing.T) {
		a := newAPI(t)
		a.created()
		writeTicketFile(t, "policy.json", `{"mode":"column_scope","tenantColumn":"account_id","tenantValueType":"text","allowedTables":["public.archive","public.invoices"]}`)
		run(t, 0, "", "--json", "tenant-policy", "set", sourceID, "--file", "policy.json")
		a.want(putPolicy)
		policy := initPolicy(2)
		policy.column = "account_id"
		a.existing(policy)
		a.set(putPolicy, apiReply{body: policy.String()})
		refused(t, a, twoReads, ticket("archive,invoices", "org_id", "--reset")...)
		writeTicketFile(t, "schema.sql", renamed)
		a.reset()
		runTicket(t, 0, "", ticket("archive,invoices", "account_id")...)
		a.want(getSources, getPolicy, postSchema, postMint, postQuery) // the policy is the same
	})
}

// What kai ticket would upload is queryable under the live policy until its own
// policy is saved.
func TestTicketRefusesExposure(t *testing.T) {
	args := func(t *testing.T) []string { return setupArgs(t, "--source-id", sourceID, "--yes") }
	for want, change := range map[string]func(*policyReply){
		"has an empty allowedTables": func(p *policyReply) { p.allowed = nil },
		"shares public.users with every tenant, and this run uploads it with the tenant column": func(p *policyReply) { p.shared = []string{"public.users"} },
	} {
		a := newAPI(t)
		policy := livePolicy(3)
		change(&policy)
		a.existing(policy)
		_, diag := runTicket(t, exitSetup, "", args(t)...)
		a.want(twoReads...)
		contains(t, diag, want, "kai tenant-policy set")
	}
	// A table that the live policy shares and this run does not upload is no reason.
	a := newAPI(t)
	policy := livePolicy(3)
	policy.allowed = append(policy.allowed, "public.plans")
	policy.shared = []string{"public.plans"}
	a.existing(policy)
	a.set(postMint, apiReply{body: mintReply(sourceID, 1, "column_scope")}) // the revision of the fake PUT
	runTicket(t, 0, "", args(t)...)
	a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
}

func plan(t *testing.T, args ...string) (planDocument, string) {
	t.Helper()
	out, _ := runTicket(t, 0, "", args...)
	p := planDocument{planCounts: &planCounts{}}
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	return p, out
}

// approves computes the approval hash as a reader of the printed plan can: the
// SHA-256 of the whole base URL, a newline and the compact plan with an empty hash.
func approves(t *testing.T, printed, hash, base string) {
	t.Helper()
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(printed)); err != nil {
		t.Fatal(err)
	}
	without, found := strings.CutSuffix(compact.String(), `"sha256":"`+hash+`"}`)
	if want := sha256Hex([]byte(base + "\n" + without + `"sha256":""}`)); !found || hash != want {
		t.Errorf("the hash of the plan for %s is %s and not %s", base, hash, want)
	}
}

type ledgerLine struct {
	Event, ID, Command, Method, Route, Kind, SHA256, Delivery string
	BodyBytes, Status                                         int
}

func ledgerLines(t *testing.T) []ledgerLine {
	t.Helper()
	var all []ledgerLine
	data, err := os.ReadFile(Ledger.Path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, text := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var line ledgerLine
		if text != "" && json.Unmarshal([]byte(text), &line) != nil {
			t.Fatalf("line %s", text)
		}
		if text != "" {
			all = append(all, line)
		}
	}
	return all
}

func TestInitPlanIsExact(t *testing.T) {
	dry := []string{"init", "--ddl", "schema.sql", "--dry-run"}
	expect := func(hash string) []string { return append(slices.Clone(initArgs), "--expect-sha256", hash) }

	t.Run("a new source", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", initDDL)
		p, out := plan(t, dry...)
		a.want()
		absent(t, policyFilename, config.TicketFilename, ".kai")
		if p.Schema != "kaizen.init_plan/v1" || p.Target != "create" || !slices.Equal(p.Reads, []string{routeSources}) || p.Tables != 2 || p.Columns != 5 || p.NativeEnumTypes != 0 || p.Rows != 0 || p.Credentials != 0 || p.Destination.Origin != "https://api.example" {
			t.Fatalf("%s", out)
		}
		contains(t, out, `"rows": 0`, `"credentials": 0`, `"nativeEnumTypes": 0`, `"live": []`)
		approves(t, out, p.SHA256, "https://api.example")
		_, diag := runTicket(t, exitDeclined, "", expect(strings.Repeat("0", 64))...)
		a.want()
		contains(t, diag, p.SHA256, "Nothing was sent")
		absent(t, ".kai")

		_, diag = runTicket(t, 0, "", expect(p.SHA256)...)
		a.want(newSource...)
		contains(t, diag, "The plan of this run:\n"+out)
		lines := ledgerLines(t)
		for i, kind := range []string{postSchema, putPolicy} {
			body, e := a.body(kind), p.Envelopes[i]
			sum := sha256Hex([]byte(body))
			attempt, outcome := lines[2*i], lines[2*i+1]
			if e.SHA256 != sum || e.Bytes != len(body) || len(e.Live) != 0 || attempt.SHA256 != sum || attempt.BodyBytes != len(body) || attempt.Event != "attempt" || attempt.Command != "init" || attempt.Kind != e.Kind || attempt.Route != e.Route || attempt.Method != e.Method {
				t.Errorf("%s: %+v, %+v", kind, e, attempt)
			}
			if outcome.Event != "outcome" || outcome.ID != attempt.ID || outcome.Status != 200 {
				t.Errorf("%s: %+v", kind, outcome)
			}
		}
		if len(lines) != 4 {
			t.Errorf("%v", lines)
		}
	})
	t.Run("another destination", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", initDDL)
		p, _ := plan(t, dry...)
		seen := map[string]bool{p.SHA256: true}
		for _, base := range []string{"https://other.example", "https://api.example/v2", "https://api.example/v3"} {
			to := []string{"--base-url", base}
			other, out := plan(t, append(slices.Clone(to), dry...)...)
			if seen[other.SHA256] {
				t.Errorf("%s has the hash of another destination", base)
			}
			seen[other.SHA256] = true
			approves(t, out, other.SHA256, base)
			lacks(t, out, "/v2", "/v3")
			runTicket(t, exitDeclined, "", append(to, expect(p.SHA256)...)...)
		}
		a.created()
		other, _ := plan(t, dry...)
		if seen[other.SHA256] || other.Target != sourceID {
			t.Errorf("%+v", other)
		}
		a.existing(initPolicy(1))
		runTicket(t, exitDeclined, "", expect(p.SHA256)...)
		a.want()
		// What is uploaded is in the hash too.
		for _, change := range []func(){
			func() { writeTicketFile(t, "schema.sql", strings.Replace(initDDL, "note_id bigint", "note_id int", 1)) },
			func() { writeTicketFile(t, policyFilename, policyYAML("org_id", initTables[1:], nil)) },
		} {
			if err := os.Remove(config.TicketFilename); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			change()
			other, _ := plan(t, dry...)
			if seen[other.SHA256] {
				t.Errorf("the change keeps the hash")
			}
			seen[other.SHA256] = true
		}
	})
	t.Run("the DSN stays here", func(t *testing.T) {
		a := newAPI(t)
		newTicketDB(t)
		out, diag := runTicket(t, 0, "", "init", "--db-env", "LOCAL_DB", "--dry-run")
		lacks(t, out+diag, "privatePassword")
		out, diag = runTicket(t, 0, "", "init", "--db-env", "LOCAL_DB", "--approve-metadata")
		saved := out + diag + fileText(t, config.TicketFilename) + fileText(t, policyFilename) + fileText(t, Ledger.Path()) + fileText(t, trustFile())
		for _, call := range a.calls {
			saved += call.body
			lacks(t, call.body, "vpc.internal", "LOCAL_DB")
		}
		lacks(t, saved, "privatePassword")
	})
	// The third read is no input of the plan.
	t.Run("the conditional read", func(t *testing.T) {
		a := newAPI(t)
		a.mysqlCreated()
		file := policyYAML("ORG_ID", append(slices.Clone(mysqlTables), "app.plans"), []string{"app.plans"})
		for _, tc := range []struct {
			file, want string
			code       int
		}{{file, "init_replace_unavailable", 2}, {fileText(t, policyFilename), "already set up", 0}} {
			writeTicketFile(t, policyFilename, tc.file)
			a.set(getSources, apiReply{err: errors.New("offline")})
			a.reset()
			p, out := plan(t, append(slices.Clone(mysqlInit[:3]), "--dialect", "mysql", "--database", "app", "--dry-run")...)
			a.want()
			if !slices.Equal(p.Reads, []string{routeSources, routePolicy}) {
				t.Fatal(out)
			}
			for column, reads := range map[string][]string{"org_id": threeReads, "ORG_ID": twoReads} {
				a.existing(mysqlPolicy(column, 2))
				a.listed("mysql")
				a.reset()
				_, diag := runTicket(t, tc.code, "", append(slices.Clone(mysqlInit), "--expect-sha256", p.SHA256)...)
				a.want(reads...)
				contains(t, diag, "The plan of this run:\n"+out, tc.want)
			}
		}
	})
}

func TestDryRunIsOffline(t *testing.T) {
	for _, existing := range []bool{false, true} {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", initDDL)
		if existing {
			a.created()
			writeTicketFile(t, meaningsFilename, meaningsYAML)
		}
		// Without .kai, a command that opens the ledger fails in a read-only directory.
		if err := os.RemoveAll(".kai"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KAIZEN_API_KEY", "")
		readOnly(t)
		a.set(getSources, apiReply{err: errors.New("offline")})
		if existing {
			push := []string{"meanings", "push", "--dry-run"}
			for _, more := range [][]string{nil, {"--validate-only"}, {"--approve", "--allow-removal", "--validate-only"}} {
				out, diag := runTicket(t, 0, "", append(slices.Clone(push), more...)...)
				a.want()
				contains(t, out, `"schema": "kaizen.meanings_plan/v1"`)
				contains(t, diag, "Dry run: kai sends no request and writes no file.", "Approval hash: ")
			}
		}
		for _, args := range [][]string{{"init", "--ddl", "schema.sql", "--dry-run"}} {
			out, diag := runTicket(t, 0, "", args...)
			a.want()
			contains(t, out, `"sha256": "`)
			contains(t, diag, "Dry run: kai sends no request and writes no file.")
			if !existing {
				contains(t, diag, "allowedTables:", `"name": "public.invoices"`, `"expectedRevision": 0`)
			}
		}
		absent(t, ".kai")
	}
}

// readOnly takes the write permission of the working directory away.
func readOnly(t *testing.T) {
	t.Helper()
	if err := os.Chmod(".", 0500); err != nil {
		t.Fatal(err)
	}
	dir, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if f, err := os.Create("probe"); err == nil {
		f.Close()
		t.Skip("this user can write to a read-only directory")
	}
}

func TestLedgerRecordsAttempts(t *testing.T) {
	blocked := func(t *testing.T) { writeTicketFile(t, ".kai", "a file in the place of the directory") }
	t.Run("a ledger that cannot be opened", func(t *testing.T) {
		a := newAPI(t)
		blocked(t)
		for _, args := range [][]string{initArgs, setupArgs(t, "--yes")} {
			a.reset()
			writeTicketFile(t, "schema.sql", initDDL+ticketDDL)
			_, diag := runTicket(t, 2, "", args...)
			contains(t, diag, "cannot open the ledger .kai/egress.jsonl", "Nothing was sent.")
			for _, call := range a.calls {
				if call.body != "" {
					t.Errorf("%s was sent", call.kind)
				}
			}
			absent(t, config.TicketFilename, policyFilename)
		}
	})
	// Each request of a run has its line before it goes, and a run stops at the
	// first line that cannot be written.
	t.Run("lines", func(t *testing.T) {
		a := newAPI(t)
		attempts := 0
		a.before = func(kind string) {
			if kind == getSources {
				return
			}
			attempts++
			lines := ledgerLines(t)
			if last := lines[len(lines)-1]; len(lines) != 2*attempts-1 || last.Event != "attempt" {
				t.Errorf("%s: %+v", kind, lines)
			}
		}
		a.set(postQuery, apiReply{err: errors.New("reset")})
		runTicket(t, 1, "", setupArgs(t, "--yes")...)
		a.want(getSources, postSchema, putPolicy, postMint, postQuery)
		var got []string
		for _, line := range ledgerLines(t) {
			if line.Event == "attempt" {
				got = append(got, fmt.Sprint(line.Kind, " ", line.Command, " ", line.SHA256 != ""))
			} else {
				got = append(got, fmt.Sprint(line.Delivery, " ", line.Status))
			}
		}
		if want := []string{"schema ticket true", "replied 200", "policy ticket true", "replied 200", "mint ticket false", "replied 200", "ask ticket false", "unknown 0"}; !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
		lacks(t, fileText(t, Ledger.Path()), tenantA, ticketQuestion, sourceID, ticketToken, "public.")
	})
	t.Run("an outcome that cannot be written", func(t *testing.T) {
		for stop, want := range map[string][]string{
			postSchema: {getSources, postSchema},
			putPolicy:  {getSources, postSchema, putPolicy},
			postMint:   {getSources, postSchema, putPolicy, postMint},
			postQuery:  {getSources, postSchema, putPolicy, postMint, postQuery},
		} {
			for _, command := range []string{"ticket", "init"} {
				if command == "init" && (stop == postMint || stop == postQuery) {
					continue
				}
				a := newAPI(t)
				a.before = func(kind string) {
					if kind == stop {
						Ledger.Close()
						if err := os.RemoveAll(".kai"); err != nil {
							t.Fatal(err)
						}
						blocked(t)
					}
				}
				args := setupArgs(t, "--yes")
				if command == "init" {
					writeTicketFile(t, "schema.sql", initDDL)
					args = initArgs
				}
				_, diag := runTicket(t, 2, "", args...)
				a.want(want...)
				contains(t, diag, "could not write that down")
			}
		}
	})
	t.Run("kai tenant-policy set", func(t *testing.T) {
		const policy = `{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text","allowedTables":["public.users"]}`
		for _, block := range []bool{false, true} {
			a := newAPI(t)
			if block {
				blocked(t)
			}
			writeTicketFile(t, "policy.json", policy)
			run(t, 0, "", "--json", "tenant-policy", "set", sourceID, "--file", "policy.json")
			a.want(putPolicy)
			contains(t, a.body(putPolicy), `"allowedTables":["public.users"]`)
			if !block {
				absent(t, ".kai")
			}
		}
	})
}
