package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// csvNotes counts what the reader of a CSV has to know.
type csvNotes struct{ binary, guarded, nulls int }

// A plain decimal number runs nothing in a spreadsheet.
var decimalNumber = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

// The first characters that the OWASP page on CSV injection names.
const formulaStarts = "=+-@\t\r\n\uff1d\uff0b\uff0d\uff20"

// csvFile renders rows with columns in byte order. encoding/csv cannot quote
// an empty field, so NULL and the empty string would be the same, and one
// column with an empty value would be a blank line that readers skip. Records
// end in LF.
func csvFile(rows []map[string]any, raw bool) (string, csvNotes) {
	var notes csvNotes
	if len(rows) == 0 {
		return "", notes
	}
	columns := slices.Sorted(maps.Keys(rows[0]))
	var b strings.Builder
	field := func(i int, s string, quote bool) {
		if i > 0 {
			b.WriteByte(',')
		}
		if quote || strings.ContainsAny(s, ",\"\r\n") || s != "" && (strings.IndexByte(" \t", s[0]) >= 0 || strings.IndexByte(" \t", s[len(s)-1]) >= 0) {
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		b.WriteString(s)
	}
	text := func(i int, s string) {
		first, _ := utf8.DecodeRuneInString(s)
		guard := !raw && s != "" && strings.ContainsRune(formulaStarts, first) && !decimalNumber.MatchString(s)
		if guard {
			notes.guarded++
			s = "'" + s
		}
		field(i, s, guard || s == "")
	}
	for i, column := range columns {
		text(i, column)
	}
	b.WriteByte('\n')
	for _, row := range rows {
		for i, column := range columns {
			switch v := row[column].(type) {
			case nil:
				if len(columns) == 1 {
					notes.nulls++
				}
				field(i, "", len(columns) == 1)
			case string:
				text(i, v)
			case []byte:
				notes.binary++
				field(i, `\x`+hex.EncodeToString(v), false)
			case float64:
				field(i, strconv.FormatFloat(v, 'f', -1, 64), false)
			case float32: // a MySQL FLOAT
				field(i, strconv.FormatFloat(float64(v), 'f', -1, 32), false)
			case time.Time:
				field(i, v.Format(time.RFC3339Nano), false)
			default: // int64 and bool
				field(i, fmt.Sprint(v), false)
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), notes
}

var slugRun = regexp.MustCompile(`[^a-z0-9]+`)
var slugTenant = regexp.MustCompile(`[^A-Za-z0-9_-]`)

// ticketSlug names the output files of a question.
func ticketSlug(question, tenant string) string {
	slug := strings.Trim(slugRun.ReplaceAllString(asciiLower(question), "-"), "-")
	if slug = slug[:min(len(slug), 48)]; slug == "" {
		slug = "ticket"
	}
	// Bytes, not characters, so that the cut is the documented one.
	id := slugTenant.ReplaceAllStringFunc(tenant, func(s string) string { return strings.Repeat("-", len(s)) })
	return slug + "-" + id[:min(len(id), 32)]
}

// ticketFiles are the outputs of one run. A .sql and a .csv with one base name
// belong to the same run, as long as no overlapping run on that name uses
// --force.
type ticketFiles struct {
	sql, csv string
	force    bool
}

// check refuses what a write would refuse, before anything is sent.
func (f ticketFiles) check() error {
	for _, name := range []string{f.sql, f.csv} {
		info, err := os.Lstat(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return usageError("cannot check the output file " + name)
		case !info.Mode().IsRegular():
			return usageError(name + " is not a regular file. Choose another --out")
		case !f.force:
			return usageError(name + " exists. Choose another --out, or pass --force to replace or remove it")
		}
	}
	if info, err := os.Stat(filepath.Dir(f.sql)); err != nil || !info.IsDir() {
		return usageError("the directory of " + f.sql + " does not exist")
	}
	return nil
}

// writeSQL claims the base name. With force it removes an older CSV first, so
// that a run which then fails leaves no CSV that belongs to other SQL.
func (f ticketFiles) writeSQL(sql string) (removed bool, err error) {
	if f.force {
		if removed, err = removeRegular(f.csv); err != nil {
			return false, fmt.Errorf("cannot remove %s from an earlier run. kai replaced nothing", f.csv)
		}
	}
	return removed, writePrivate(f.sql, sql+"\n", f.force)
}

func (f ticketFiles) writeCSV(data string) error {
	err := writePrivate(f.csv, data, f.force)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s was created during this run and is not from it. kai replaced nothing. The verified SQL is in %s", f.csv, f.sql)
	}
	if err != nil {
		return fmt.Errorf("%w. The verified SQL is in %s", err, f.sql)
	}
	return nil
}

func removeRegular(name string) (bool, error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil {
		err = os.Remove(name)
	}
	return err == nil, err
}

// beforePublish lets a test start a second run between the check and the link.
var beforePublish = func(string) {}

// existsError is a name that another run took. It matches os.ErrExist.
type existsError struct{ name string }

func (e existsError) Error() string {
	return e.name + " was created by another run. kai replaced nothing."
}
func (existsError) Unwrap() error { return os.ErrExist }

// writePrivate puts a complete file with mode 0600 in place. Without force a
// hard link claims the name, which fails when the name is taken.
func writePrivate(name, data string, force bool) error {
	failed := fmt.Errorf("cannot write %s", name)
	f, err := os.CreateTemp(filepath.Dir(name), ".kai-ticket-*")
	if err != nil {
		return failed
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(data)
	for _, step := range []func() error{func() error { return f.Chmod(0600) }, f.Sync, f.Close} {
		err = errors.Join(err, step())
	}
	if err != nil {
		return failed
	}
	beforePublish(name)
	if !force {
		if err := os.Link(f.Name(), name); errors.Is(err, os.ErrExist) {
			return existsError{name}
		} else if err != nil {
			return fmt.Errorf("cannot write %s. A run without --force needs a file system with hard links", name)
		}
		return nil
	}
	if info, err := os.Lstat(name); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file. kai replaced nothing", name)
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return failed
	}
	return nil
}
