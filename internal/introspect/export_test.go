package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
	"github.com/lib/pq"
)

func TestSelect(t *testing.T) {
	col := func(names ...string) (columns []kaizen.AkumaColumn) {
		for _, name := range names {
			columns = append(columns, kaizen.AkumaColumn{Name: name, Type: "text"})
		}
		return columns
	}
	fk := func(ref string) kaizen.AkumaForeignKey {
		return kaizen.AkumaForeignKey{Columns: []string{"a"}, RefTable: ref, RefColumns: []string{"a"}}
	}
	src := []kaizen.AkumaTable{
		{Name: "public.x", Columns: col("a", "b"), PrimaryKey: []string{"a"}, ForeignKeys: []kaizen.AkumaForeignKey{fk("public.y"), fk("public.Z")}},
		{Name: "public.y", Columns: col("a"), PrimaryKey: []string{"gone"}},
		{Name: "public.Z", Columns: col("a")},
	}
	got, err := Select(src, map[string]bool{"public.x": true, "public.y": true})
	want := []kaizen.AkumaTable{
		{Name: "public.x", Columns: col("a", "b"), PrimaryKey: []string{"a"}, ForeignKeys: []kaizen.AkumaForeignKey{fk("public.y")}},
		{Name: "public.y", Columns: col("a")},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
	if got, err = Select(src, nil); err != nil || len(got) != 3 || len(got[0].ForeignKeys) != 2 {
		t.Errorf("%+v %v", got, err)
	}
	var missing *MissingTablesError
	_, err = Select(src, map[string]bool{"public.x": true, "public.z": true, "public.gone": true})
	if !errors.As(err, &missing) || !reflect.DeepEqual(missing.Names, []string{"public.gone", "public.z"}) || !reflect.DeepEqual(missing.Spelling, map[string]string{"public.z": "public.Z"}) {
		t.Errorf("%+v %v", missing, err)
	}
	for name, tables := range map[string][]kaizen.AkumaTable{
		"none":          nil,
		"no schema":     {{Name: "x", Columns: col("a")}},
		"twice":         {{Name: "public.x", Columns: col("a")}, {Name: "public.x", Columns: col("a")}},
		"no columns":    {{Name: "public.x"}},
		"empty column":  {{Name: "public.x", Columns: col("")}},
		"column twice":  {{Name: "public.x", Columns: col("a", "b", "a")}},
		"twice, unread": {{Name: "public.x", Columns: col("a")}, {Name: "public.y", Columns: col("a")}, {Name: "public.y", Columns: col("a")}},
	} {
		if _, err := Select(tables, nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	var limit LimitError
	full := make([]kaizen.AkumaTable, 101)
	for i := range full {
		full[i] = kaizen.AkumaTable{Name: fmt.Sprintf("public.t%d", i), Columns: make([]kaizen.AkumaColumn, 20)}
		for j := range full[i].Columns {
			full[i].Columns[j].Name = fmt.Sprintf("c%d", j)
		}
	}
	if got, err := Select(full[:100], nil); err != nil || len(got) != 100 {
		t.Error("100 tables with 2000 columns:", err)
	}
	if _, err := Select(full, nil); !errors.As(err, &limit) || !strings.Contains(limit.Error(), "100 tables") {
		t.Error("101 tables:", err)
	}
	full[0].Columns = append(full[0].Columns, kaizen.AkumaColumn{Name: "more"})
	if _, err := Select(full[:100], nil); !errors.As(err, &limit) || !strings.Contains(limit.Error(), "2000 columns") {
		t.Error("2001 columns:", err)
	}
	if got, err := Select(full, map[string]bool{"public.t100": true}); err != nil || len(got) != 1 {
		t.Error("a small selection from a large file:", err)
	}
}

func TestErrorCode(t *testing.T) {
	const secret = "m4rker"
	for want, err := range map[string]error{
		"SQLSTATE 57014, a timeout or a cancel request": &pq.Error{Code: "57014", Message: secret},
		"SQLSTATE 42P01": fmt.Errorf("query: %w", &pq.Error{Code: "42P01", Message: secret, Detail: secret}),
		"MySQL error 3024, the statement timeout": &mysql.MySQLError{Number: 3024, Message: secret},
		"MySQL error 1969, the statement timeout": &mysql.MySQLError{Number: 1969, Message: secret},
		"MySQL error 1146":                        fmt.Errorf("query: %w", &mysql.MySQLError{Number: 1146, Message: secret}),
		"timeout":                                 fmt.Errorf("%s: %w", secret, context.DeadlineExceeded),
		"canceled":                                fmt.Errorf("%s: %w", secret, context.Canceled),
		"the connection was lost":                 fmt.Errorf("%s: %w", secret, driver.ErrBadConn),
		"an error without a code":                 errors.New(secret),
	} {
		if got := ErrorCode(err); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	for _, err := range []error{mysql.ErrInvalidConn, sql.ErrConnDone} {
		if got := ErrorCode(err); got != "the connection was lost" {
			t.Errorf("%v: %q", err, got)
		}
	}
	// A code is a value from the server, so only the five known characters are shown.
	if got := ErrorCode(&pq.Error{Code: pq.ErrorCode(secret + "\x1b[2J")}); got != "an error without a code" {
		t.Errorf("%q", got)
	}
}
