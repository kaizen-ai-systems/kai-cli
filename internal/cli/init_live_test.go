//go:build unix && !solaris && !aix

// kaizen-gated-suite: mysql_integration
package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A MySQL enum type has its member list in the schema, so the values leave the
// machine with it. The plan says so, and its hash covers them.
func TestNativeEnumDisclosure(t *testing.T) {
	for name, variable := range map[string]string{"mysql": "KZ_MYSQL_TEST_DSN", "mariadb": "KZ_MARIADB_TEST_DSN"} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(variable) == "" {
				t.Skip("KZ_MYSQL_TEST_DSN or KZ_MARIADB_TEST_DSN is not set")
			}
			db, dsn := mysqlDatabase(t, os.Getenv(variable))
			ticketExec(t, db, "CREATE TABLE invoices (id int PRIMARY KEY, org_id varchar(64) NOT NULL, state enum('a','b')); CREATE TABLE teams (id int PRIMARY KEY, org_id varchar(64) NOT NULL); INSERT INTO invoices VALUES (1, 'canary', 'a')")
			a := newAPI(t)
			t.Setenv("LOCAL_DB", dsn)
			args := []string{"init", "--db-env", "LOCAL_DB", "--dialect", name}
			document, _ := plan(t, append(args, "--dry-run")...)
			if document.NativeEnumTypes != 1 {
				t.Errorf("nativeEnumTypes is %d", document.NativeEnumTypes)
			}
			const disclosure = "Includes 1 native enum or set type definitions with their member lists."
			_, diag := runTicket(t, 0, "", append(args, "--dry-run")...)
			contains(t, diag, disclosure)
			a.want()

			_, diag = runTicket(t, 0, "", append(args, "--approve-metadata", "--expect-sha256", document.SHA256)...)
			contains(t, diag, disclosure)
			a.want(newSource...)
			body := a.body(postSchema)
			if contains(t, body, `"enum('a','b')"`); sha256Hex([]byte(body)) != document.Envelopes[0].SHA256 {
				t.Errorf("the body is not the one of the plan: %s", body)
			}
			if lacks(t, body, "canary"); !json.Valid([]byte(body)) || strings.Count(body, "enum(") != 1 {
				t.Error(body)
			}
		})
	}
}
