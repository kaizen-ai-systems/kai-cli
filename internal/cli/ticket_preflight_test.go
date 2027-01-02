//go:build unix && !solaris && !aix

package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
)

func TestTicketPreflight(t *testing.T) {
	export := func(dialect string, tables ...string) string {
		return `{"dialect":"` + dialect + `","tables":[` + strings.Join(tables, ",") + `]}`
	}
	table := func(name, column, typ string) string {
		return fmt.Sprintf(`{"name":%q,"columns":[{"name":"id","type":"uuid"},{"name":%q,"type":%q}]}`, name, column, typ)
	}
	const mysqlHeader = "CREATE TABLE `users` (\n  `org_id` varchar(64) NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
	for name, tc := range map[string]struct {
		schema string
		args   string
		want   string // a refusal
		policy string // or a part of the policy
	}{
		"P1 dot":                {schema: export("postgres", table("public.a.b", "org_id", "text")), want: "public.a.b cannot be in a tenant policy"},
		"P1 space":              {schema: export("postgres", table("public.my table", "org_id", "text")), want: "Exclude it with --tables"},
		"P1 system":             {schema: export("postgres", table("pg_catalog.x", "org_id", "text")), want: "pg_catalog.x cannot be in a tenant policy"},
		"P1 folded":             {schema: export("mysql", table("app.Users", "org_id", "varchar(64)"), table("app.users", "org_id", "varchar(64)")), want: "app.Users and app.users differ only in case"},
		"P1 folded, postgres":   {schema: export("postgres", table("public.Users", "org_id", "text"), table("public.users", "org_id", "text")), policy: `"allowedTables":["public.Users","public.users"]`},
		"P2 no column":          {schema: export("postgres", table("public.users", "org_id", "text"), table("public.plans", "code", "text")), want: "public.plans has no column org_id. Its columns are: id, code.\nList it in --shared-tables only if every tenant may read all of its rows. Otherwise leave it out with --tables."},
		"P2 case, postgres":     {schema: export("postgres", table("public.users", "ORG_ID", "text")), want: "public.users has no column org_id"},
		"P2 case, mysql":        {schema: export("mysql", table("app.users", "ORG_ID", "varchar(64)")), policy: `"tenantColumn":"org_id","tenantValueType":"text","allowedTables":["app.users"]`},
		"P2 shared has column":  {schema: export("mysql", table("app.users", "org_id", "varchar(64)"), table("app.teams", "Org_Id", "varchar(64)")), args: "--shared-tables app.teams", want: "app.teams has the tenant column Org_Id, so it cannot be in --shared-tables"},
		"P2 none":               {schema: export("postgres", table("public.plans", "code", "text")), args: "--shared-tables plans", want: "no table has the tenant column org_id"},
		"P2 shared spelling":    {schema: export("postgres", table("public.users", "org_id", "text"), table("public.Plans", "code", "text")), args: "--shared-tables plans", want: "the schema spells it public.Plans"},
		"P2 shared unknown":     {schema: export("postgres", table("public.users", "org_id", "text")), args: "--shared-tables plans", want: "the shared table public.plans is not in the schema"},
		"P2 tables spelling":    {schema: export("postgres", table("public.Users", "org_id", "text")), args: "--tables users", want: "public.users is spelled public.Users"},
		"P2 tables unknown":     {schema: export("postgres", table("public.users", "org_id", "text")), args: "--tables users,plans", want: "public.plans"},
		"P3 numeric":            {schema: export("postgres", table("public.users", "org_id", "numeric")), args: "--tenant-type int64", want: "--tenant-type cannot change this"},
		"P3 uuid as text":       {schema: export("postgres", table("public.users", "org_id", "uuid")), args: "--tenant-type text", want: "the tenant type text does not fit the tenant columns, which support uuid: public.users.org_id is uuid"},
		"P3 mixed":              {schema: export("postgres", table("public.users", "org_id", "uuid"), table("public.teams", "org_id", "text")), want: "do not share a type"},
		"P3 bigint":             {schema: export("postgres", table("public.users", "org_id", "bigint"), table("public.teams", "org_id", "integer")), policy: `"tenantValueType":"int64"`},
		"P3 varchar":            {schema: export("mysql", table("app.users", "org_id", "varchar(64)")), policy: `"tenantValueType":"text"`},
		"P3 varchar as uuid":    {schema: export("mysql", table("app.users", "org_id", "varchar(64)")), args: "--tenant-type uuid", policy: `"tenantValueType":"uuid"`},
		"P3 varchar and char":   {schema: export("mysql", table("app.users", "org_id", "varchar(64)"), table("app.teams", "org_id", "char(36)")), policy: `"tenantValueType":"uuid"`},
		"P3 charset":            {schema: export("mysql", table("app.users", "org_id", "varchar(64) character set gbk")), want: "do not share a type"},
		"P1 mysql system":       {schema: export("mysql", table("mysql.users", "org_id", "varchar(64)")), want: "mysql.users is in a system database, which kai ticket never uploads. Exclude it with --tables"},
		"P1 system, one of two": {schema: export("mysql", table("app.users", "org_id", "varchar(64)"), table("sys.users", "org_id", "varchar(64)")), want: "sys.users is in a system database"},
		"P1 system, left out":   {schema: export("mysql", table("app.users", "org_id", "varchar(64)"), table("sys.users", "org_id", "varchar(64)")), args: "--tables app.users", policy: `"allowedTables":["app.users"]`},
		"P1 mysql, postgres":    {schema: export("postgres", table("mysql.users", "org_id", "text")), policy: `"allowedTables":["mysql.users"]`},
		"P5 mysql":              {schema: export("mysql", table("app.users", "org_id", "varchar(64)")), args: "--rls-setting app.x", want: "--rls-setting is for PostgreSQL only"},
		"JSON and database":     {schema: export("mysql", table("app.users", "org_id", "varchar(64)")), args: "--dialect mysql --database app", want: "--database is for a dump"},

		"DDL public collation":            {schema: "CREATE TABLE public.users (org_id text COLLATE public.m4rker);", want: "kai cannot tell from a dump whether the collation of public.users.org_id is deterministic. Run once with --db-env, which reads it from the catalog, or leave the table out with --tables"},
		"DDL catalog collation":           {schema: `CREATE TABLE public.users (org_id text COLLATE pg_catalog."C");`, policy: `"tenantValueType":"text"`},
		"DDL other collation":             {schema: "CREATE TABLE public.users (org_id text, email text COLLATE public.fold);", policy: `"tenantValueType":"text"`},
		"DDL data":                        {schema: "CREATE TABLE public.users (org_id text);\nINSERT INTO public.users VALUES ('m4rker');", want: "2"},
		"DDL foreign partition":           {schema: ticketDDL + "CREATE TABLE public.events (org_id text) PARTITION BY LIST (org_id);\nCREATE FOREIGN TABLE public.m4rker PARTITION OF public.events DEFAULT SERVER m4rker;", args: "--tables users,teams,events", want: "schema.sql:14: unsupported foreign table as a partition (Mode 1 refuses a table that has a foreign table as a partition, as Mode 2 does. Leave the partitioned table out with --tables)"},
		"DDL foreign partition, left out": {schema: ticketDDL + "CREATE TABLE public.events (org_id text) PARTITION BY LIST (org_id);\nCREATE FOREIGN TABLE public.f PARTITION OF public.events DEFAULT SERVER s;", args: "--tables users,teams", policy: `"allowedTables":["public.teams","public.users"]`},
		"DDL unknown table":               {schema: "CREATE TABLE public.users (org_id text);", args: "--tables users,teams", want: "public.teams"},
		"DDL MySQL":                       {schema: mysqlHeader, args: "--dialect mysql --database app", policy: `"allowedTables":["app.users"]`},
		"DDL MariaDB":                     {schema: mysqlHeader, args: "--dialect mariadb --database app --tables users", policy: `"allowedTables":["app.users"]`},
		"DDL MySQL, no name":              {schema: mysqlHeader, args: "--dialect mysql", want: "--database"},
		"DDL as MySQL":                    {schema: ticketDDL, args: "--dialect mysql --database app", want: "schema.sql"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			writeTicketFile(t, "schema.sql", tc.schema)
			args := append([]string{"ticket", "--schema", "schema.sql", "--tenant-col", "org_id"}, strings.Fields(tc.args)...)
			if tc.want == "" {
				out, _ := runTicket(t, 0, "", append(args, "--dry-run", "--json")...)
				contains(t, out, tc.policy)
				return
			}
			_, diag := runTicket(t, 2, "", append(slices.Clone(args), "--dry-run")...)
			contains(t, diag, tc.want)
			lacks(t, diag, "m4rker")
			runTicket(t, 2, "", append(args, "--yes", "--tenant", tenantA, ticketQuestion)...)
			a.want()
		})
	}
	t.Run("size", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", strings.Repeat("-- x\n", 8<<20/5+1))
		_, diag := runTicket(t, 2, "", "ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--dry-run")
		contains(t, diag, "larger than 8 MiB")
		var tables []string
		for i := range 101 {
			tables = append(tables, table(fmt.Sprintf("public.t%d", i), "org_id", "text"))
		}
		writeTicketFile(t, "schema.sql", export("postgres", tables...))
		_, diag = runTicket(t, 2, "", "ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--dry-run")
		contains(t, diag, "100 tables")
		wide := make([]string, 0, 100)
		for i := range 100 {
			wide = append(wide, table(fmt.Sprintf("public.t%d", i), "org_id", "text")[:len(table(fmt.Sprintf("public.t%d", i), "org_id", "text"))-2]+`,{"name":"wide","type":"`+strings.Repeat("x", 6000)+`"}]}`)
		}
		writeTicketFile(t, "schema.sql", export("postgres", wide...))
		_, diag = runTicket(t, 2, "", "ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--dry-run")
		contains(t, diag, "500 KiB")
		a.want()
	})
}

// The system databases of MySQL hold accounts and statement texts, so kai reads
// and sends nothing about them, whatever names them.
func TestTicketMySQLSystemDatabases(t *testing.T) {
	flags := []string{"ticket", "--dialect", "mysql", "--tenant-col", "org_id"}
	send := []string{"--tenant", tenantA, "--yes", ticketQuestion}
	refused := func(t *testing.T, a *fakeAPI, want string, args ...string) {
		t.Helper()
		for _, more := range [][]string{send, {"--dry-run"}} {
			_, diag := runTicket(t, 2, "", with(args, more...)...)
			contains(t, diag, want)
			a.want()
			absent(t, config.TicketFilename)
		}
	}
	const inDSN = "kai ticket reads a database with a plain name that is not a system database such as mysql or information_schema. Name yours in the DSN, or pass --tables database.table"
	for _, name := range append([]string{"MySQL", "SYS", "Performance_Schema", "INFORMATION_SCHEMA"}, introspect.MySQLSystemSchemas...) {
		t.Run(name, func(t *testing.T) {
			a, d := newAPI(t), newTicketDB(t)
			d.mysql = true
			table := name + ".users"
			writeTicketFile(t, "schema.json", `{"dialect":"mysql","tables":[{"name":"`+table+`","columns":[{"name":"org_id","type":"varchar(64)"}]}]}`)
			refused(t, a, table+" is in a system database, which kai ticket never uploads. Exclude it with --tables", with(flags, "--schema", "schema.json")...)
			refused(t, a, "", with(flags, "--schema", "schema.json", "--tables", table)...)

			writeTicketFile(t, "schema.sql", "CREATE TABLE `users` (`org_id` varchar(64)) DEFAULT CHARSET=utf8mb4;")
			refused(t, a, "", with(flags, "--schema", "schema.sql", "--database", name)...)
			refused(t, a, "", with(flags, "--schema", "schema.sql", "--database", name, "--tables", "users")...)

			t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/"+name)
			refused(t, a, inDSN, with(flags, "--db-env", "LOCAL_DB")...)
			refused(t, a, "", with(flags, "--db-env", "LOCAL_DB", "--tables", "users")...)
			t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/app")
			refused(t, a, "", with(flags, "--db-env", "LOCAL_DB", "--tables", table)...)
			if len(d.statements) != 0 {
				t.Fatalf("read the database: %v", d.statements)
			}
		})
	}
	t.Run("another database is read", func(t *testing.T) {
		a, d := newAPI(t), newTicketDB(t)
		d.mysql = true
		t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/mysql")
		out, _ := runTicket(t, 0, "", with(flags, "--db-env", "LOCAL_DB", "--tables", "app.users,app.teams", "--dry-run")...)
		contains(t, out, `"app.teams"`, `"app.users"`)
		a.want()
	})
}

func TestTicketPartitionNote(t *testing.T) {
	const note = "1 of the uploaded tables are partitioned: public.events. kai did not check their partitions. Mode 2 refuses such tables. See the assumptions in the receipt.\n"
	const child = "no table you listed as shared has an inherited child table or a partition"
	const foreign = "no uploaded table has a foreign table as a partition"
	for name, tc := range map[string]struct {
		ddl, dialect string
		note, lines  bool
	}{
		"partition by": {"CREATE TABLE public.events (org_id text) PARTITION BY LIST (org_id);", "postgres", true, true},
		"attach": {"CREATE TABLE public.events (org_id text) PARTITION BY LIST (org_id);\nCREATE TABLE public.events_a (org_id text);\nALTER TABLE ONLY public.events ATTACH PARTITION public.events_a FOR VALUES IN ('a');",
			"postgres", true, true},
		"plain": {"CREATE TABLE public.events (org_id text);", "postgres", false, true},
		"mysql": {"CREATE TABLE `events` (\n  `org_id` varchar(64) NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4\n/*!50100 PARTITION BY KEY (org_id)\nPARTITIONS 4 */;", "mysql", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			writeTicketFile(t, "schema.sql", tc.ddl)
			args := []string{"ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--tenant", tenantA, "--yes", ticketQuestion}
			if tc.dialect == "mysql" {
				args = append(args, "--dialect", "mysql", "--database", "app")
				a.set(postQuery, apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, "sql_parser_pg", "sql_parser_mysql", 1), pgBound)})
			}
			_, diag := runTicket(t, 0, "", args...)
			if i := strings.Index(diag, note); (i >= 0) != tc.note || i > strings.Index(diag, "1. Schema metadata") {
				t.Fatal(diag)
			}
			if strings.Contains(diag, child) != tc.lines || strings.Contains(diag, foreign) != tc.lines {
				t.Fatal(diag)
			}
			if tc.dialect == "mysql" {
				contains(t, diag, "the tenant column org_id has the character set that was uploaded.\n")
			}
			want := 0
			if tc.note {
				want = 1
			}
			// The dump of a run that matches the saved setup was read too. A run
			// without --schema reads none, so it has nothing to say.
			a.reset()
			_, diag = runTicket(t, 0, "", with(args, "--force")...)
			a.want(postMint, postQuery)
			if strings.Count(diag, note) != want {
				t.Fatalf("matching run: %s", diag)
			}
			_, diag = runTicket(t, 0, "", fastRun...)
			lacks(t, diag, "are partitioned")
			alone := slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == ticketQuestion })
			_, diag = runTicket(t, 0, "", with(alone, "--dry-run")...)
			if strings.Count(diag, note) != want {
				t.Fatalf("dry run: %s", diag)
			}
			a.existing(livePolicy(1))
			if tc.dialect == "postgres" { // the live policy has two tables, so the comparison fails after the dump was read
				_, diag = runTicket(t, 7, "", with(alone, "--verify-setup")...)
				if strings.Count(diag, note) != want {
					t.Fatalf("verify run: %s", diag)
				}
			}
		})
	}
}
