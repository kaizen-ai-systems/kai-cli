//go:build unix && !solaris && !aix

package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// initDDL has two tables with the tenant column, one without it and one with a
// type that no tenant ID compares with exactly.
const initDDL = `CREATE TABLE public.invoices (id bigint NOT NULL, org_id text NOT NULL, note_id bigint, PRIMARY KEY (id));
CREATE TABLE public.archive (id bigint NOT NULL, org_id text NOT NULL);
CREATE TABLE public.support_notes (id bigint NOT NULL, body text, PRIMARY KEY (id));
ALTER TABLE ONLY public.invoices ADD CONSTRAINT note FOREIGN KEY (note_id) REFERENCES public.support_notes(id);
`

func policyYAML(column string, allowed, shared []string, more ...string) string {
	list := func(names []string) string { return "[" + strings.Join(names, ", ") + "]" }
	s := fmt.Sprintf("version: 1\npolicy:\n  mode: column_scope\n  tenantColumn: %s\n  tenantValueType: text\n  allowedTables: %s\n", column, list(allowed))
	if shared != nil {
		s += "  sharedReferenceTables: " + list(shared) + "\n"
	}
	return s + strings.Join(more, "")
}

func TestPolicyCompilerRefusals(t *testing.T) {
	setup(t) // every request fails the test
	t.Chdir(t.TempDir())
	writeTicketFile(t, "schema.sql", initDDL+"CREATE TABLE public.typed (org_id uuid NOT NULL);\nCREATE TABLE public.shared_ids (org_id text);\n")
	writeTicketFile(t, "mysql.sql", "CREATE TABLE `invoices` (`org_id` varchar(64) NOT NULL);\nCREATE TABLE `plans` (`code` int NOT NULL);\n")
	ab := []string{"public.archive", "public.invoices"}
	many := make([]string, 101)
	for i := range many {
		many[i] = fmt.Sprintf("public.t%d", i)
	}
	refuse := func(t *testing.T, file, want string, args ...string) {
		t.Helper()
		writeTicketFile(t, policyFilename, file)
		source := []string{"init", "--ddl", "schema.sql", "--approve-metadata"}
		if len(args) > 0 && args[0] == "mysql" {
			source, args = []string{"init", "--ddl", "mysql.sql", "--database", "app", "--dialect", "mysql", "--approve-metadata"}, args[1:]
		}
		_, diag := runTicket(t, 2, "", append(source, args...)...)
		contains(t, diag, "kai: "+policyFilename+":"+want)
		absent(t, ".kai-ticket.json", ".kai")
		if got := fileText(t, policyFilename); got != file {
			t.Fatalf("the file changed: %s", got)
		}
	}
	for name, tc := range map[string]struct {
		file, want string
		args       []string
	}{
		// Stage A
		"table scopes":  {policyYAML("org_id", ab, nil, "  tableScopes: {a: b}\n"), "7:3: policy_member_unsupported: ", nil},
		"mode":          {strings.Replace(policyYAML("org_id", ab, nil), "column_scope", "schema_per_tenant", 1), "3:9: policy_member_unsupported: ", nil},
		"schema prefix": {policyYAML("org_id", ab, nil, "  tenantSchemaPrefix: t_\n"), "7:3: policy_member_unsupported: ", nil},
		"unknown root":  {policyYAML("org_id", ab, nil, "allowed: [a]\n"), "7:1: policy_member_unsupported: ", nil},
		// The mark of a member that can be absent is no part of its name.
		"marked denied":   {policyYAML("org_id", ab, nil, "\"denied?\": [{table: public.old, reason: old}]\n"), "7:1: policy_member_unsupported: ", nil},
		"marked allowed":  {strings.Replace(policyYAML("org_id", ab, nil), "allowedTables:", `"allowedTables?":`, 1), "6:3: policy_member_unsupported: ", nil},
		"marked shared":   {policyYAML("org_id", ab, nil, "  \"sharedReferenceTables?\": [public.plans]\n"), "7:3: policy_member_unsupported: ", nil},
		"marked RLS":      {policyYAML("org_id", ab, nil, "  'rlsSessionSetting?': app.tenant_id\n"), "7:3: policy_member_unsupported: this file has no such member. It can have mode, ", nil},
		"RLS on MySQL":    {policyYAML("org_id", []string{"app.invoices"}, nil, "  rlsSessionSetting: app.tenant_id\n"), "7:22: policy_member_unsupported: MySQL and MariaDB have no", []string{"mysql"}},
		"no allowlist":    {"version: 1\npolicy:\n  mode: column_scope\n  tenantColumn: org_id\n  tenantValueType: text\n", "3:3: policy_allowlist_empty: allowedTables names no table, and the server reads an empty list as every table.", nil},
		"empty allowlist": {policyYAML("org_id", nil, nil), "6:18: policy_allowlist_empty: ", nil},
		"bare name":       {policyYAML("org_id", []string{"public.archive", "invoices"}, nil), "6:35: policy_name_invalid: ", nil},
		"invalid name":    {policyYAML("org_id", []string{"public.in-voices"}, nil), "6:19: policy_name_invalid: ", nil},
		"system schema":   {policyYAML("org_id", []string{"pg_catalog.pg_class"}, nil), "6:19: policy_name_invalid: ", nil},
		"denied name":     {policyYAML("org_id", ab, nil, "denied:\n  - {table: notes, reason: none}\n"), "8:13: policy_name_invalid: ", nil},
		"column name":     {policyYAML("org-id", ab, nil), "4:17: policy_name_invalid: ", nil},
		"case on MySQL":   {policyYAML("org_id", []string{"app.invoices", "app.Invoices"}, nil), "6:33: policy_name_invalid: two names differ only in case", []string{"mysql"}},
		"case in denied":  {policyYAML("org_id", []string{"app.invoices"}, nil, "denied:\n  - {table: app.INVOICES, reason: old}\n"), "8:13: policy_name_invalid: two names differ only in case", []string{"mysql"}},
		"value type":      {strings.Replace(policyYAML("org_id", ab, nil), "tenantValueType: text", "tenantValueType: varchar", 1), "5:20: policy_value_type_invalid: ", nil},
		"RLS setting":     {policyYAML("org_id", ab, nil, "  rlsSessionSetting: search_path\n"), "7:22: policy_rls_setting_invalid: ", nil},
		"shared":          {policyYAML("org_id", ab, []string{"public.plans"}), "7:27: policy_shared_not_allowed: ", nil},
		"all shared":      {policyYAML("org_id", ab, ab), "7:26: policy_no_tenant_table: ", nil},
		"denied overlap":  {policyYAML("org_id", ab, nil, "denied:\n  - {table: public.archive, reason: old}\n"), "8:5: policy_denied_overlap: ", nil},
		"duplicate":       {policyYAML("org_id", []string{"public.archive", "public.archive"}, nil), "6:35: policy_table_duplicate: ", nil},
		"limit":           {policyYAML("org_id", many, nil), "6:18: policy_table_limit: ", nil},
		"version":         {strings.Replace(policyYAML("org_id", ab, nil), "version: 1", "version: 2", 1), "1:10: unsupported_version: ", nil},
		// --tenant-col against the file
		"another column": {policyYAML("org_id", ab, nil), "4:17: policy_tenant_column_conflict: ", []string{"--tenant-col", "account_id"}},
		"column in case": {policyYAML("org_id", ab, nil), "4:17: policy_tenant_column_conflict: ", []string{"--tenant-col", "ORG_ID"}},
		// Stage B
		"missing table":     {policyYAML("org_id", []string{"public.archive", "public.gone"}, nil), "6:35: policy_table_missing: the schema has no table public.gone\n", nil},
		"missing in case":   {policyYAML("org_id", []string{"public.Invoices"}, nil), "6:19: policy_table_missing: the schema has no table public.Invoices. It has public.invoices, and names are exact", nil},
		"missing, narrowed": {policyYAML("org_id", ab, nil), "6:35: policy_table_missing: the schema has no table public.invoices\n", []string{"--tables", "archive"}},
		"unscoped":          {policyYAML("org_id", []string{"public.archive", "public.support_notes"}, nil), "6:35: policy_table_unscoped: public.support_notes has no column org_id", nil},
		"shared, scoped":    {policyYAML("org_id", []string{"public.archive", "public.shared_ids"}, []string{"public.shared_ids"}), "7:27: policy_shared_has_tenant_column: public.shared_ids has the tenant column org_id, so it cannot be shared: every tenant would read", nil},
		"two types":         {policyYAML("org_id", []string{"public.archive", "public.typed"}, nil), "5:20: policy_tenant_type_differs: the tenant columns do not share a type", nil},
		"wrong type":        {strings.Replace(policyYAML("org_id", ab, nil), "tenantValueType: text", "tenantValueType: uuid", 1), "5:20: policy_tenant_type_differs: the tenant type uuid does not fit", nil},
	} {
		t.Run(name, func(t *testing.T) { refuse(t, tc.file, tc.want, tc.args...) })
	}

	t.Run("by dialect", func(t *testing.T) {
		for _, file := range []string{
			policyYAML("org_id", []string{"app.invoices"}, nil, "  rlsSessionSetting: app.tenant_id\n"),
			policyYAML("org_id", []string{"app.invoices", "app.Invoices"}, nil),
		} {
			if _, err := compilePolicy([]byte(file), kaizen.DialectPostgres); err != nil {
				t.Errorf("PostgreSQL: %v", err)
			}
			if _, err := compilePolicy([]byte(file), kaizen.DialectMySQL); err == nil {
				t.Error("MySQL accepts", file)
			}
			// kai check has stage A alone, and it needs to know the dialect.
			writeTicketFile(t, policyFilename, file)
			writeTicketFile(t, "change.sql", "CREATE TABLE app.notes (id int);")
			checked(t, 0, "change.sql", "--dialect", "postgres")
			_, diag := checked(t, 2, "change.sql", "--dialect", "mysql")
			contains(t, diag, "kai: "+policyFilename+":")
			_, diag = checked(t, 2, "change.sql")
			contains(t, diag, "policy_dialect_required: ")
		}
	})

	// The file is judged before anything is read: the schema file does not exist,
	// and a dial fails the test.
	t.Run("nothing was read", func(t *testing.T) {
		old := dialDatabase
		t.Cleanup(func() { dialDatabase = old })
		dialDatabase = func(context.Context, string, string) (net.Conn, error) {
			t.Error("a connection was opened")
			return nil, errors.New("no")
		}
		t.Setenv("DSN", "postgres://app@localhost/app")
		for _, source := range [][]string{{"--ddl", "gone.sql"}, {"--db-env", "DSN"}} {
			for file, want := range map[string]string{
				policyYAML("org_id", ab, nil): "policy_tenant_column_conflict",
				policyYAML("org_id", ab, ab):  "policy_no_tenant_table",
			} {
				writeTicketFile(t, policyFilename, file)
				_, diag := runTicket(t, 2, "", append([]string{"init", "--tenant-col", "account_id"}, source...)...)
				contains(t, diag, want)
				lacks(t, diag, "gone.sql", "Connecting")
			}
		}
	})
}

func TestDraftPolicyIsDefaultDeny(t *testing.T) {
	a := newAPI(t)
	writeTicketFile(t, "schema.sql", initDDL+`CREATE TABLE public."odd name" (org_id text);`+"\nCREATE TABLE public.typed (org_id uuid);\n")
	out, diag := runTicket(t, 0, "", "init", "--ddl", "schema.sql", "--approve-metadata")
	a.want(getSources, postSchema, putPolicy)
	// What a tenant cannot query leaves this machine in no request.
	lacks(t, a.body(postSchema)+a.body(putPolicy), "support_notes", "odd name", "typed", "note_id\"]")
	want := strings.TrimSuffix(fileText(t, packageDir+"/testdata/draft_policy.json"), "}\n") + `,"expectedRevision":0}`
	if got := a.body(putPolicy); got != want {
		t.Errorf("the policy body is %s\nand the golden one %s", got, want)
	}
	contains(t, out, askExample)
	contains(t, diag, "1 table in the schema cannot be in a tenant policy", "Wrote "+policyFilename)
	file := fileText(t, policyFilename)
	contains(t, file, "denied:\n  - {table: public.support_notes, reason: no_tenant_column}\n  - {table: public.typed, reason: tenant_column_type_differs}\n")
	lacks(t, file, "sharedReferenceTables:")

	t.Run("a draft passes both stages", func(t *testing.T) {
		if err := os.Remove(".kai-ticket.json"); err != nil {
			t.Fatal(err)
		}
		a.reset()
		runTicket(t, 0, "", "init", "--ddl", "schema.sql", "--approve-metadata")
		a.want(getSources, postSchema, putPolicy)
		if got := a.body(putPolicy); got != want {
			t.Errorf("the file gives another policy: %s", got)
		}
	})
	t.Run("an existing file is not rewritten", func(t *testing.T) {
		if got := fileText(t, policyFilename); got != file {
			t.Errorf("%s", got)
		}
	})
	t.Run("nothing to allow", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", "CREATE TABLE public.a (org_id json);\nCREATE TABLE public.b (org_id json);\nCREATE TABLE public.c (id int);\n")
		_, diag := runTicket(t, 2, "", "init", "--ddl", "schema.sql", "--approve-metadata")
		contains(t, diag, "policy_allowlist_empty: ")
		writeTicketFile(t, "schema.sql", "CREATE TABLE public.a (id int);\nCREATE TABLE public.b (org_id text);\n")
		_, diag = runTicket(t, 2, "", "init", "--ddl", "schema.sql", "--approve-metadata")
		contains(t, diag, "kai found no tenant column", "--tenant-col")
		a.want()
		absent(t, policyFilename, ".kai-ticket.json", ".kai")
	})
}
