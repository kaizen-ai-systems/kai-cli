package introspect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

var updateFixtures = flag.Bool("update", false, "rewrite the expected JSON files of the dump fixtures")

type ddlResult struct {
	Tables []kaizen.AkumaTable
	Notes  DDLNotes
}

func readDDL(dialect, src string, wanted map[string]bool) ([]kaizen.AkumaTable, DDLNotes, error) {
	if dialect == "postgres" {
		return PostgresDDL([]byte(src), wanted)
	}
	return MySQLDDL([]byte(src), "appdb", wanted)
}

// The outputs of all versions of one tool must read the same, so they share
// one reviewed file.
func TestDDLFixtures(t *testing.T) {
	for source, dirs := range map[string]string{
		"postgres.sql": "pg_dump-16 pg_dump-17",
		"mysql.sql":    "mysqldump-8.0 mysqldump-8.4",
		"mariadb.sql":  "mariadb-dump-10.6.18 mariadb-dump-10.6 mariadb-dump-11.4",
	} {
		schema, err := os.ReadFile(filepath.Join("testdata/ddl", source))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(schema)
		dialect := strings.TrimSuffix(source, ".sql")
		for _, dir := range strings.Fields(dirs) {
			record, err := os.ReadFile(filepath.Join("testdata/ddl", dir, "record.txt"))
			if err != nil || !strings.Contains(string(record), hex.EncodeToString(digest[:])) {
				t.Errorf("%s was not generated from the current %s: %v", dir, source, err)
			}
			dumps, _ := filepath.Glob(filepath.Join("testdata/ddl", dir, "*.sql"))
			if len(dumps) < 2 {
				t.Fatalf("%s has %d dumps", dir, len(dumps))
			}
			for _, path := range dumps {
				t.Run(dir+"/"+filepath.Base(path), func(t *testing.T) {
					src, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					var got ddlResult
					if got.Tables, got.Notes, err = readDDL(dialect, string(src), nil); err != nil {
						t.Fatal(err)
					}
					kind := "three-tables"
					if filepath.Base(path) == "database.sql" {
						kind = "database"
					}
					expected := filepath.Join("testdata/ddl", dialect+"."+kind+".json")
					if *updateFixtures {
						data, _ := json.MarshalIndent(got, "", " ")
						if err := os.WriteFile(expected, append(data, '\n'), 0644); err != nil {
							t.Fatal(err)
						}
					}
					data, err := os.ReadFile(expected)
					if err != nil {
						t.Fatal(err)
					}
					var want ddlResult
					if err := json.Unmarshal(data, &want); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, want) {
						data, _ := json.MarshalIndent(got, "", " ")
						t.Errorf("differs from %s:\n%s", expected, data)
					}
				})
			}
		}
	}
}

// The dumps without --skip-column-statistics are here for one statement. If a
// new dump does not have it, TestDDLFixtures still passes and shows nothing.
func TestHistogramFixtures(t *testing.T) {
	statement := regexp.MustCompile("(?m)^/\\*!80002 ANALYZE TABLE `teams` UPDATE HISTOGRAM ON `name` WITH [0-9]+ BUCKETS \\*/;$")
	for _, dir := range []string{"mysqldump-8.0", "mysqldump-8.4"} {
		src, err := os.ReadFile(filepath.Join("testdata/ddl", dir, "histogram.sql"))
		if err != nil {
			t.Error(err)
			continue
		}
		if n := len(statement.FindAll(src, -1)); n != 1 {
			t.Errorf("%s: %d statements of the form UPDATE HISTOGRAM ON ... WITH ... BUCKETS", dir, n)
		}
	}
}

const ddlMarker = "kai_marker_9f31"

// Each input holds the marker where a diagnostic could repeat it.
func TestDDLRefusals(t *testing.T) {
	const table = "CREATE TABLE public.t (org_id text);\n"
	const my = "CREATE TABLE `t` (`org_id` varchar(9)) DEFAULT CHARSET=utf8mb4;\n"
	for _, tc := range []struct {
		name, dialect, src string
		line               int
		text               string
	}{
		{"copy", "postgres", table + "COPY public.t (org_id) FROM stdin;\nkai_marker_9f31\n\\.\n", 2, "statement: COPY (this file has table data, pass a schema-only dump)"},
		{"insert", "postgres", table + "INSERT INTO public.t VALUES ('kai_marker_9f31');", 2, "statement: INSERT (this file has table data"},
		{"mysql insert", "mysql", my + "/*!40000 INSERT INTO `t` VALUES ('kai_marker_9f31') */;", 2, "statement: INSERT (this file has table data"},
		{"mysql replace", "mysql", my + "REPLACE INTO `t` VALUES ('kai_marker_9f31", 2, "statement: REPLACE (this file has table data"},
		{"add column", "postgres", table + "ALTER TABLE public.t ADD COLUMN kai_marker_9f31 text;", 2, "ALTER TABLE action: ADD COLUMN"},
		{"drop column", "postgres", table + "ALTER TABLE public.t DROP COLUMN kai_marker_9f31;", 2, "ALTER TABLE action: DROP COLUMN"},
		{"rename", "postgres", table + "ALTER TABLE public.t RENAME org_id TO kai_marker_9f31;", 2, "ALTER TABLE action: RENAME"},
		{"alter type", "postgres", table + "ALTER TABLE public.t ALTER COLUMN org_id TYPE kai_marker_9f31;", 2, "ALTER TABLE action: ALTER COLUMN"},
		{"set not null", "postgres", table + "ALTER TABLE public.t ALTER COLUMN org_id SET NOT NULL;", 2, "ALTER TABLE action: ALTER COLUMN"},
		{"drop not null", "postgres", table + "ALTER TABLE public.t ALTER COLUMN org_id DROP NOT NULL;", 2, "ALTER TABLE action: ALTER COLUMN"},
		{"inherit", "postgres", table + "ALTER TABLE public.t INHERIT public.kai_marker_9f31;", 2, "ALTER TABLE action: INHERIT"},
		{"no inherit", "postgres", table + "ALTER TABLE public.t NO INHERIT public.kai_marker_9f31;", 2, "ALTER TABLE action: NO INHERIT"},
		{"second action", "postgres", table + "ALTER TABLE public.t OWNER TO kai_marker_9f31,\n ADD COLUMN x text;", 3, "ALTER TABLE action: ADD COLUMN"},
		{"second action after a default", "postgres", table + "ALTER TABLE ONLY public.t ALTER COLUMN org_id SET DEFAULT f(1, 2), DROP COLUMN kai_marker_9f31;", 2, "ALTER TABLE action: DROP COLUMN"},
		{"set default without a value", "postgres", table + "ALTER TABLE public.t ALTER COLUMN org_id SET DEFAULT;", 2, "ALTER TABLE action"},
		{"inherits", "postgres", "CREATE TABLE public.t (x text) INHERITS (public.kai_marker_9f31);", 1, "table option: INHERITS"},
		{"like", "postgres", "CREATE TABLE public.t (LIKE public.kai_marker_9f31);", 1, "table element: LIKE"},
		{"as", "postgres", "CREATE TABLE public.t AS SELECT 'kai_marker_9f31';", 1, "CREATE TABLE form: AS SELECT"},
		{"columns as", "postgres", "CREATE TABLE public.t (a) AS SELECT 'kai_marker_9f31';", 1, "column type"},
		{"of type", "postgres", "CREATE TABLE public.t OF public.kai_marker_9f31;", 1, "CREATE TABLE form: OF"},
		{"temporary", "postgres", "CREATE TEMP TABLE kai_marker_9f31 (a text);", 1, "statement: CREATE TEMP"},
		{"select into", "postgres", "SELECT 'kai_marker_9f31' INTO public.t;", 1, "statement: SELECT"},
		{"set_config into", "postgres", "SELECT pg_catalog.set_config('a', 'kai_marker_9f31', false) INTO public.t;", 1, "statement"},
		{"schema with a table", "postgres", "CREATE SCHEMA s CREATE TABLE kai_marker_9f31 (a text);", 1, "statement: CREATE SCHEMA"},
		{"unknown statement", "postgres", table + "kai_marker_9f31 TABLE;", 2, "statement ("},
		{"truncate", "postgres", table + "TRUNCATE public.kai_marker_9f31;", 2, "statement: TRUNCATE"},
		{"quoted keyword", "postgres", `"comment" ON TABLE public.kai_marker_9f31 IS 'x';`, 1, "statement ("},
		{"duplicate", "postgres", table + "\nCREATE TABLE t (kai_marker_9f31 text);", 3, "second definition of a table"},
		{"connect", "postgres", "\\connect kai_marker_9f31\n" + table, 1, "psql command (this file switches databases. Dump one database, without --create and without pg_dumpall)"},
		{"c", "postgres", table + "\\c kai_marker_9f31\n", 2, "psql command (this file switches databases"},
		{"other psql command", "postgres", table + "\\i kai_marker_9f31\n", 2, "psql command ("},
		{"command behind restrict", "postgres", "\\restrict abc \\c kai_marker_9f31\n", 1, "psql command ("},
		{"psql command inside a statement", "postgres", "CREATE TABLE public.t (a text\n\\restrict abc\n);", 2, "backslash outside a string"},
		{"conforming strings", "postgres", "SET standard_conforming_strings = off;\nCREATE TABLE public.t (a text DEFAULT 'kai_marker_9f31\\'');", 1, "value of standard_conforming_strings"},
		{"conforming strings by function", "postgres", "SELECT pg_catalog.set_config('Standard_Conforming_Strings', 'off', false);", 1, "value of standard_conforming_strings"},
		{"search_path", "postgres", "SET search_path = kai_marker_9f31;\nCREATE TABLE t (a text);", 2, "table name without a schema in a file that sets search_path"},
		{"search_path by function", "postgres", "CREATE TABLE t (a text);\nSELECT pg_catalog.set_config('search_path', 'kai_marker_9f31', false);", 1, "table name without a schema"},
		{"set schema", "postgres", "SET SCHEMA 'kai_marker_9f31';\nCREATE TABLE t (a text);", 2, "table name without a schema"},
		{"search_path and a short partition name", "postgres", "SET search_path = s;\nCREATE TABLE s.a (x text);\nALTER TABLE s.a ATTACH PARTITION kai_marker_9f31 DEFAULT;", 3, "table name without a schema"},
		{"column attribute", "postgres", "CREATE TABLE public.t (\n a text STORAGE kai_marker_9f31);", 2, "column attribute: STORAGE"},
		{"array of nothing", "postgres", "CREATE TABLE public.t (a text[kai_marker_9f31]);", 1, "column type"},
		{"empty default", "postgres", "CREATE TABLE public.t (a text DEFAULT);", 1, "column attribute"},
		{"trailing comma", "postgres", "CREATE TABLE public.t (a text,);", 1, "table element"},
		{"string", "postgres", table + "COMMENT ON TABLE public.t IS 'kai_marker_9f31", 2, "string without an end"},
		{"dollar string", "postgres", table + "CREATE FUNCTION f() AS $x$ kai_marker_9f31 $$;", 2, "string without an end"},
		{"quoted name", "postgres", table + "CREATE TABLE \"kai_marker_9f31 (a text);", 2, "quoted name without an end"},
		{"comment", "postgres", table + "/* /* kai_marker_9f31 */", 2, "comment without an end"},
		{"bracket", "postgres", table + "CREATE TABLE public.kai_marker_9f31 (a text;\n", 2, "bracket without an end"},
		{"wrong bracket", "postgres", table + "CREATE TABLE public.kai_marker_9f31 (a text[);\n", 2, "bracket ("},
		{"truncated", "postgres", table + "CREATE TABLE public.kai_marker_9f31 (a text)", 2, "statement without an end"},

		{"alter", "mysql", my + "ALTER TABLE `t` ADD COLUMN `kai_marker_9f31` int;", 2, "statement: ALTER TABLE"},
		{"mysql like", "mysql", "CREATE TABLE `t` LIKE `kai_marker_9f31`;", 1, "CREATE TABLE form: LIKE"},
		{"mysql select", "mysql", "CREATE TABLE `t` (`a` int) ENGINE=InnoDB SELECT 'kai_marker_9f31' AS b;", 1, "table option: SELECT"},
		{"select behind a partition clause", "mysql", "CREATE TABLE `t` (`a` int) PARTITION BY HASH (a) PARTITIONS 4 (SELECT 'kai_marker_9f31' AS b);", 1, "table option"},
		{"folded duplicate", "mysql", my + "CREATE TABLE `T` (`kai_marker_9f31` int);", 2, "second definition of a table"},
		{"mysql type", "mysql", "CREATE TABLE `t` (\n`a` kai_marker_9f31);", 2, "column type"},
		{"mysql attribute", "mysql", "CREATE TABLE `t` (`a` int kai_marker_9f31);", 1, "column attribute"},
		{"attribute behind a default", "mysql", "CREATE TABLE `t` (`a` int DEFAULT 1 kai_marker_9f31);", 1, "column attribute"},
		{"column primary key", "mysql", "CREATE TABLE `t` (`a` int PRIMARY KEY);", 1, "column attribute: PRIMARY KEY"},
		{"no charset", "mysql", "CREATE TABLE `t` (`a` int,\n `kai_marker_9f31` varchar(9));", 2, "string column without a character set"},
		{"collation of another charset", "mysql", "CREATE TABLE `t` (`a` varchar(9) COLLATE gbk_bin) CHARSET=utf8mb4;", 1, "string column without a character set"},
		{"enum with a control character", "mysql", "CREATE TABLE `t` (`a` enum('kai_marker_9f31\\n')) CHARSET=utf8mb4;", 1, "column type"},
		{"enum with a format character", "mysql", "CREATE TABLE `t` (`a` enum('kai_marker_9f31\u200b')) CHARSET=utf8mb4;", 1, "column type"},
		{"delimiter", "mysql", my + "DELIMITER ;;\nkai_marker_9f31;;", 2, "client command: DELIMITER (this dump has routines or triggers, dump again with --skip-triggers and without --routines)"},
		{"ansi quotes", "mysql", "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO,ANSI_QUOTES' */;\nCREATE TABLE \"kai_marker_9f31\" (a int);", 1, "SQL mode (this dump was made in a SQL mode that changes quoting. Dump again without --compatible)"},
		{"no backslash escapes", "mysql", "SET SESSION sql_mode := 'no_backslash_escapes';", 1, "SQL mode ("},
		{"computed mode", "mysql", "SET @@SESSION.sql_mode = CONCAT(@@sql_mode, ',kai_marker_9f31');", 1, "SQL mode ("},
		{"set statement for", "mysql", "SET STATEMENT max_statement_time=1 FOR CREATE TABLE kai_marker_9f31 (a int);", 1, "statement: SET STATEMENT"},
		{"late sandbox", "mysql", my + "/*M!999999\\- enable the sandbox mode */\n", 2, "backslash outside a string"},
		{"late older sandbox", "mysql", my + "/*!999999\\- enable the sandbox mode */\n", 2, "version comment"},
		{"other sandbox text", "mysql", "/*M!999999 DROP TABLE kai_marker_9f31 */;", 1, "statement: DROP TABLE"},
		{"nested version comment", "mysql", "/*!50001 CREATE /*!50001 TABLE */ kai_marker_9f31 (a int) */;", 1, "nested version comment"},
		{"loose end of a comment", "mysql", my + "*/", 2, "end of a comment"},
		{"open version comment", "mysql", my + "/*!50001 SET NAMES kai_marker_9f31;", 2, "comment without an end"},
		{"histogram data", "mysql", my + "/*!80002 ANALYZE TABLE `t` UPDATE HISTOGRAM ON `org_id` USING DATA '{\"buckets\": [\"kai_marker_9f31\"]}' */;", 2,
			"statement: ANALYZE TABLE (this file has column statistics that can hold column values. Dump again with --skip-column-statistics)"},
		{"histogram with more", "mysql", my + "ANALYZE TABLE `t` UPDATE HISTOGRAM ON `org_id` WITH 16 BUCKETS kai_marker_9f31;", 2, "statement: ANALYZE TABLE"},
		{"plain analyze", "mysql", my + "ANALYZE TABLE `t`;", 2, "statement: ANALYZE TABLE"},
		{"dot", "mysql", "CREATE TABLE `kai_marker_9f31.x` (a int);", 1, "table or database name with a dot"},
		{"system database", "mysql", "USE `MySQL`;\nCREATE TABLE `kai_marker_9f31` (a int);", 2, "system database"},
	} {
		t.Run(tc.dialect+" "+tc.name, func(t *testing.T) {
			tables, _, err := readDDL(tc.dialect, tc.src, nil)
			var refused *DDLError
			if !errors.As(err, &refused) || tables != nil {
				t.Fatalf("not refused: %v %v", tables, err)
			}
			got := refused.Describe("schema.sql")
			if want := fmt.Sprintf("schema.sql:%d: unsupported %s", tc.line, tc.text); !strings.HasPrefix(got, want) {
				t.Errorf("got  %s\nwant %s", got, want)
			}
			if strings.Contains(got, "kai_marker") || strings.Contains(got, "9f31") {
				t.Errorf("repeats the input: %s", got)
			}
		})
	}
}

func TestDDLInputLimits(t *testing.T) {
	for name, src := range map[string]string{
		"size": strings.Repeat(" ", maxDDLBytes+1), "NUL": "CREATE TABLE t (a text);\x00", "UTF-8": "CREATE TABLE \"\xff\" (a text);",
		"no table": "SET a = 1;", "no database": "",
	} {
		if tables, _, err := PostgresDDL([]byte(src), nil); err == nil || tables != nil {
			t.Errorf("%s: %v", name, tables)
		}
	}
	if _, _, err := MySQLDDL([]byte("CREATE TABLE t (a int);"), "", nil); err == nil || !strings.Contains(err.Error(), "--database NAME") {
		t.Errorf("no database: %v", err)
	}
	many := strings.Repeat("TRUNCATE public.t;\n", 13)
	_, _, err := PostgresDDL([]byte(many), nil)
	if got := err.Error(); strings.Count(got, "unsupported") != 10 || !strings.HasSuffix(got, "\nand 3 more") {
		t.Errorf("limit of diagnostics: %s", got)
	}
}

func columnsOf(table kaizen.AkumaTable) string {
	var out []string
	for _, c := range table.Columns {
		entry := c.Name + " " + c.Type
		if !c.Nullable {
			entry += " not null"
		}
		out = append(out, entry)
	}
	return strings.Join(out, ", ")
}

func TestDDLReading(t *testing.T) {
	for _, tc := range []struct{ name, dialect, src, want string }{
		{"a default is not an attribute", "postgres", `CREATE TABLE t (a text DEFAULT 'NOT NULL', b boolean DEFAULT (NOT true), c text DEFAULT NULL::text COLLATE "C" NOT NULL);`,
			"a text, b boolean, c text not null"},
		{"semicolons inside", "postgres", `CREATE TABLE t (a text[] DEFAULT ARRAY['x;y', ')'], b text DEFAULT E'\';', "c;d" integer);`, "a ARRAY, b text, c;d integer"},
		{"folding", "postgres", `CREATE TABLE T ("OrgId" TEXT, OrgId INTEGER, "e" "char", f "text");`, `OrgId text, orgid integer, e "char", f USER-DEFINED`},
		{"nested comment", "postgres", "CREATE TABLE t (a text /* x /* , b text */ , c text */, d uuid) -- , e text\n;", "a text, d uuid"},
		{"dollar strings", "postgres", "CREATE FUNCTION f() AS $_$ CREATE TABLE t (z text); $$ ; $_$;CREATE TABLE t (a text);", "a text"},
		{"every key form", "postgres", "CREATE TABLE t (a integer PRIMARY KEY, b integer GENERATED ALWAYS AS IDENTITY (START WITH 1), c integer CONSTRAINT c1 CHECK (c > 0) NOT NULL);",
			"a integer not null, b integer, c integer not null"},
		{"exclude as a name", "postgres", "CREATE TABLE t (exclude text, a int4range, EXCLUDE USING gist (a WITH &&));", "exclude text, a int4range"},
		{"names that pg_dump does not print", "postgres", "CREATE TABLE t (a int, b varchar(3), c pg_catalog.text, d public.geometry(Point,4326), e interval year to month, f numeric(3)[2][]);",
			"a USER-DEFINED, b USER-DEFINED, c USER-DEFINED, d USER-DEFINED, e interval, f ARRAY"},
		{"table key", "postgres", "CREATE TABLE t (a text, b text); ALTER TABLE ONLY public.t ADD CONSTRAINT k PRIMARY KEY (b) INCLUDE (a);", "a text, b text not null"},

		{"two dashes", "mysql", "CREATE TABLE t (a int CHECK (a > 5--1), b int -- , c int\n, d int # , e int\n) CHARSET=ascii;", "a int, b int, d int"},
		{"comments do not nest", "mysql", "CREATE TABLE t (a int /* /* */, b int);", "a int, b int"},
		{"members", "mysql", "CREATE TABLE t (a ENUM('a,b','c'), b Set('x''y','(') NOT NULL) CHARSET=utf8mb4;", "a enum('a,b','c'), b set('x''y','(') not null"},
		{"charsets", "mysql", "CREATE TABLE t (a varchar(9) CHARACTER SET ucs2, b varchar(9), c text CHARACTER SET latin1, d int) DEFAULT CHARACTER SET = gbk;",
			"a varchar(9) character set ucs2, b varchar(9) character set gbk, c text, d int"},
		{"utf8mb3 names", "mysql", "CREATE TABLE t (a varchar(9) COLLATE utf8_bin, b varchar(9) CHARACTER SET utf8 COLLATE utf8mb3_bin) CHARSET=utf8mb3;", "a varchar(9), b varchar(9)"},
		{"version comments join", "mysql", "/*!50001 CREATE TABLE t */ /*M!100201 (a int */ /*!80023 INVISIBLE */, b int UNSIGNED ZEROFILL);", "a int, b int unsigned zerofill"},
		{"MariaDB types", "mysql", "CREATE TABLE t (a uuid, b inet4, c inet6, d int GENERATED ALWAYS AS (1) PERSISTENT);", "a uuid, b inet4, c inet6, d int"},
		{"checks", "mysql", "CREATE TABLE t (a int CONSTRAINT CHECK (a > 0) NOT ENFORCED, CONSTRAINT CHECK (a > 1) /*!80016 NOT ENFORCED */, CONSTRAINT k CHECK (a > 2) ENFORCED, CHECK (a > 3));", "a int"},
		{"defaults", "mysql", "CREATE TABLE t (a int DEFAULT -1, b bit(3) DEFAULT b'101' NOT NULL, c timestamp DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) NOT NULL, d json DEFAULT (json_array(1, _utf8mb4'a;b')));",
			"a int, b bit(3) not null, c timestamp not null, d json"},
	} {
		t.Run(tc.dialect+" "+tc.name, func(t *testing.T) {
			tables, _, err := readDDL(tc.dialect, tc.src, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := columnsOf(tables[0]); len(tables) != 1 || got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestDDLKeysAndPartitions(t *testing.T) {
	const src = `CREATE TABLE public.whole (org_id text, id bigint) PARTITION BY LIST (org_id);
		CREATE TABLE public.part_a PARTITION OF public.whole DEFAULT;
		CREATE TABLE public.part_b (org_id text, id bigint);
		CREATE TABLE public.child (org_id text, whole_id bigint REFERENCES public.whole (id) ON DELETE SET NULL DEFERRABLE NOT NULL,
		 FOREIGN KEY (org_id, whole_id) REFERENCES public.whole (org_id, id) MATCH FULL);
		ALTER TABLE ONLY public.whole ATTACH PARTITION public.part_b FOR VALUES IN ('a', 'b');
		ALTER INDEX public.a ATTACH PARTITION public.b;`
	tables, notes, err := PostgresDDL([]byte(src), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) != 2 || tables[0].Name != "public.whole" || tables[1].Name != "public.child" || !reflect.DeepEqual(notes.Partitioned, map[string]bool{"public.whole": true}) {
		t.Errorf("tables %+v, notes %+v", tables, notes)
	}
	if fks := tables[1].ForeignKeys; len(fks) != 2 || fks[0].RefTable != "public.whole" || !reflect.DeepEqual(fks[1].Columns, []string{"org_id", "whole_id"}) {
		t.Errorf("foreign keys %+v", tables[1].ForeignKeys)
	}
	_, _, err = PostgresDDL([]byte(src), map[string]bool{"public.part_b": true})
	if err == nil || err.Error() != "public.part_b is a partition of public.whole. Name public.whole in --tables instead" {
		t.Error(err)
	}
	// ATTACH PARTITION alone shows that the parent is partitioned.
	_, notes, err = PostgresDDL([]byte("CREATE TABLE a (x text); ALTER TABLE a ATTACH PARTITION b DEFAULT;"), nil)
	if err != nil || !notes.Partitioned["public.a"] {
		t.Errorf("%+v %v", notes, err)
	}

	// A foreign key to a table that is left out goes with it.
	tables, _, err = PostgresDDL([]byte(src), map[string]bool{"public.child": true})
	if err != nil || len(tables) != 1 || tables[0].ForeignKeys != nil {
		t.Errorf("%+v %v", tables, err)
	}
	_, _, err = PostgresDDL([]byte(src), map[string]bool{"public.Child": true})
	var missing *MissingTablesError
	if !errors.As(err, &missing) || missing.Spelling["public.Child"] != "public.child" {
		t.Error(err)
	}
	// What cannot be read inside a table does not matter when --tables leaves it out.
	const odd = "CREATE TABLE a (x text STORAGE plain); CREATE TABLE b (y text);"
	if tables, _, err = PostgresDDL([]byte(odd), map[string]bool{"public.b": true}); err != nil || len(tables) != 1 {
		t.Errorf("%+v %v", tables, err)
	}
	if _, _, err = PostgresDDL([]byte(odd), nil); err == nil {
		t.Error("an unread attribute passed")
	}
	const inherited = "CREATE TABLE a (x text) INHERITS (b); CREATE TABLE b (y text);"
	if _, _, err = PostgresDDL([]byte(inherited), map[string]bool{"public.b": true}); err == nil {
		t.Error("--tables hides an inherited child")
	}

	tables, notes, err = MySQLDDL([]byte("USE shop;CREATE TABLE a (x int) PARTITION BY KEY () PARTITIONS 4;USE `other`;"+
		"CREATE TABLE b (x int, PRIMARY KEY USING BTREE (x DESC) COMMENT 'c', CONSTRAINT FOREIGN KEY f (x) REFERENCES shop.a (x));"), "ignored", nil)
	if err != nil || len(tables) != 2 || tables[0].Name != "shop.a" || tables[1].Name != "other.b" || !notes.Partitioned["shop.a"] ||
		tables[1].Columns[0].Nullable || len(tables[1].ForeignKeys) != 1 || tables[1].ForeignKeys[0].RefTable != "shop.a" {
		t.Errorf("%+v %+v %v", tables, notes, err)
	}
}

// Mode 2 refuses a table that reads a foreign table (check C4). A dump shows the
// same thing, so Mode 1 must not print a receipt that assumes the opposite.
func TestDDLForeignPartitions(t *testing.T) {
	const root = "CREATE TABLE public.events (org_id text, id bigint) PARTITION BY LIST (org_id);\n"
	const foreign = "CREATE FOREIGN TABLE public.kai_marker_9f31 (org_id text, id bigint) SERVER s OPTIONS (table_name 'kai_marker_9f31');\n"
	const attach = "ALTER TABLE ONLY public.events ATTACH PARTITION public.kai_marker_9f31 FOR VALUES IN ('kai_marker_9f31');\n"
	const partition = "foreign table as a partition (Mode 1 refuses a table that has a foreign table as a partition, as Mode 2 does. Leave the partitioned table out with --tables)"
	const inherits = "foreign table option: INHERITS (Mode 1 refuses a table that has a foreign table as an inherited child, as Mode 2 does. Dump again without the two tables)"
	for name, tc := range map[string]struct {
		src  string
		line int
		text string // "" reads
	}{
		"partition of":           {root + "CREATE FOREIGN TABLE public.kai_marker_9f31 PARTITION OF public.events FOR VALUES IN ('kai_marker_9f31') SERVER s OPTIONS (table_name 'x');", 2, partition},
		"partition of, first":    {"CREATE FOREIGN TABLE public.kai_marker_9f31 PARTITION OF public.events DEFAULT SERVER s;\n" + root, 1, partition},
		"partition of, columns":  {root + "CREATE FOREIGN TABLE IF NOT EXISTS public.kai_marker_9f31 PARTITION OF public.events (org_id NOT NULL) DEFAULT SERVER s;", 2, partition},
		"attach":                 {root + foreign + attach, 2, partition},
		"attach before":          {root + attach + foreign, 3, partition},
		"attach, short name":     {root + foreign + "ALTER TABLE events ATTACH PARTITION kai_marker_9f31 DEFAULT;", 2, partition},
		"below a partition":      {root + "CREATE TABLE public.middle PARTITION OF public.events DEFAULT PARTITION BY LIST (id);\nCREATE FOREIGN TABLE public.kai_marker_9f31 PARTITION OF public.middle DEFAULT SERVER s;", 3, partition},
		"below, attached":        {root + "CREATE TABLE public.middle (org_id text, id bigint) PARTITION BY LIST (id);\n" + foreign + "ALTER TABLE public.middle ATTACH PARTITION public.kai_marker_9f31 DEFAULT;\nALTER TABLE public.events ATTACH PARTITION public.middle DEFAULT;", 3, partition},
		"inherits":               {"CREATE TABLE public.events (org_id text);\nCREATE FOREIGN TABLE public.kai_marker_9f31 (id bigint) INHERITS (public.events) SERVER s;", 2, inherits},
		"alone":                  {root + foreign, 0, ""},
		"alone, with statements": {root + foreign + "ALTER FOREIGN TABLE public.kai_marker_9f31 OWNER TO x;\nCOMMENT ON FOREIGN TABLE public.kai_marker_9f31 IS 'kai_marker_9f31';", 0, ""},
		"another table":          {root + foreign + "CREATE TABLE public.part (org_id text, id bigint);\nALTER TABLE public.events ATTACH PARTITION public.part DEFAULT;", 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			tables, notes, err := PostgresDDL([]byte(tc.src), nil)
			if tc.text == "" {
				if err != nil || len(tables) != 1 || tables[0].Name != "public.events" || !notes.Partitioned["public.events"] {
					t.Fatalf("%+v %+v %v", tables, notes, err)
				}
				return
			}
			var refused *DDLError
			if !errors.As(err, &refused) || tables != nil {
				t.Fatalf("not refused: %+v %v", tables, err)
			}
			got := refused.Describe("schema.sql")
			if want := fmt.Sprintf("schema.sql:%d: unsupported %s", tc.line, tc.text); got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
			if strings.Contains(got, "kai_marker") || strings.Contains(got, "9f31") {
				t.Errorf("repeats the input: %s", got)
			}
			// Naming the table alone does not hide what is below it.
			if _, _, err = PostgresDDL([]byte(tc.src), map[string]bool{"public.events": true}); err == nil || err.Error() != refused.Error() {
				t.Errorf("--tables public.events: %v", err)
			}
			// The remedy of the message works.
			other := tc.src + "\nCREATE TABLE public.other (org_id text);"
			tables, _, err = PostgresDDL([]byte(other), map[string]bool{"public.other": true})
			if strings.Contains(tc.text, "--tables") && (err != nil || len(tables) != 1) || !strings.Contains(tc.text, "--tables") && err == nil {
				t.Errorf("with --tables: %+v %v", tables, err)
			}
		})
	}
	// Nothing uploads a foreign table itself.
	if _, _, err := PostgresDDL([]byte(root+foreign), map[string]bool{"public.kai_marker_9f31": true}); err == nil {
		t.Error("a foreign table was read")
	}
	// Partitions that name each other end, and do not hang.
	if _, _, err := PostgresDDL([]byte(foreign+"CREATE TABLE public.a PARTITION OF public.b DEFAULT; CREATE TABLE public.b PARTITION OF public.a DEFAULT; ALTER TABLE public.a ATTACH PARTITION public.kai_marker_9f31 DEFAULT;"), nil); err == nil {
		t.Error("a ring of partitions was read")
	}
}

func TestDDLCollations(t *testing.T) {
	_, notes, err := PostgresDDL([]byte(`CREATE TABLE t (a text COLLATE pg_catalog."C" NOT NULL, b text NOT NULL COLLATE public.fold, c text COLLATE "de", d text);`), nil)
	want := map[string]map[string]Collation{"public.t": {"a": {"pg_catalog", "C"}, "b": {"public", "fold"}, "c": {"", "de"}}}
	if err != nil || !reflect.DeepEqual(notes.Collations, want) {
		t.Errorf("%+v %v", notes.Collations, err)
	}
}

func TestFingerprint(t *testing.T) {
	table := func(columns ...kaizen.AkumaColumn) kaizen.AkumaTable {
		return kaizen.AkumaTable{Name: "public.<a>", Columns: columns, PrimaryKey: []string{"b", "a"}}
	}
	a, b := kaizen.AkumaColumn{Name: "a", Type: "text", Nullable: true}, kaizen.AkumaColumn{Name: "b", Type: "uuid"}
	other := kaizen.AkumaTable{Name: "public.0", Columns: []kaizen.AkumaColumn{a}, ForeignKeys: []kaizen.AkumaForeignKey{
		{Columns: []string{"a"}, RefTable: "public.y", RefColumns: []string{"a"}}, {Columns: []string{"a"}, RefTable: "public.x", RefColumns: []string{"a"}}}}
	digest := func(dialect kaizen.SQLDialect, tables ...kaizen.AkumaTable) string {
		got, err := Fingerprint(dialect, tables)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := digest(kaizen.DialectPostgres, table(a, b), other)
	// SHA-256 of the canonical JSON, computed apart from this code.
	canonical := `{"format":"kai-ticket-schema-v1","dialect":"postgres","tables":[` +
		`{"name":"public.0","columns":[{"name":"a","type":"text","nullable":true}],"primaryKey":[],"foreignKeys":[{"columns":["a"],"refTable":"public.x","refColumns":["a"]},{"columns":["a"],"refTable":"public.y","refColumns":["a"]}]},` +
		`{"name":"public.<a>","columns":[{"name":"a","type":"text","nullable":true},{"name":"b","type":"uuid","nullable":false}],"primaryKey":["b","a"],"foreignKeys":[]}]}` + "\n"
	want := sha256.Sum256([]byte(canonical))
	if got != hex.EncodeToString(want[:]) {
		t.Errorf("got %s, want %x", got, want)
	}
	if got != digest(kaizen.DialectPostgres, other, table(b, a)) {
		t.Error("the order of columns or tables matters")
	}
	b.Type = "text"
	if got == digest(kaizen.DialectPostgres, table(a, b), other) || got == digest(kaizen.DialectMySQL, table(a, b), other) {
		t.Error("a changed type or dialect has the same fingerprint")
	}
}
