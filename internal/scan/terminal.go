package scan

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/output"
)

// width is the most columns of a line on a terminal.
const width = 100

// plain writes a name in printable ASCII. A name of a file or a catalog can have
// any character.
func plain(name string) string {
	var b strings.Builder
	for _, r := range output.Line(name) {
		if r < 0x80 {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	return b.String()
}

// labeled puts a label before the first line of a block that is indented for it.
func labeled(label, block string) string { return label + block[len(label):] }

func paragraph(indent int, format string, args ...any) string {
	return output.Wrap(fmt.Sprintf(format, args...), indent, width) + "\n"
}

// Database is the server that was read, or that the file is for.
func (a *Analysis) Database() string {
	if a.File {
		return map[string]string{"postgres": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB"}[a.Dialect] + " (schema file)"
	}
	return a.Facts.Server
}

func number(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// unknown ends the list of the classes, when there is such a table.
func (a *Analysis) unknown() string {
	if len(a.Unknown) == 0 {
		return ""
	}
	return fmt.Sprintf(", %d unknown", len(a.Unknown))
}

// Terminal is the first part of the terminal report. Nothing was sent for it.
func (a *Analysis) Terminal() string {
	var b strings.Builder
	visible := " visible to this role"
	if a.File {
		visible = ""
	}
	b.WriteString(paragraph(0, "kai scan | %s | %s%s, %s", plain(a.Database()), tables(len(a.Tables)), visible, count(a.ForeignKeys, "FK", "FKs")))
	if a.Column == "" {
		b.WriteString("tenant key: none found\n")
	} else {
		roots := "no root"
		if n := len(a.Roots); n > 0 {
			roots = count(n, "root", "roots")
		}
		b.WriteString(paragraph(0, "tenant key: %s (%d direct, %d via FK, %s, %d unscoped%s)", a.Column, len(a.Direct), len(a.ViaFK), roots, len(a.Unscoped), a.unknown()))
		if a.Inferred {
			b.WriteString("  inferred from the column names. Pass --tenant-col NAME for another one\n")
		}
		if len(a.Roots) > 1 {
			shown := make([]string, len(a.Roots))
			for i, name := range a.Roots {
				shown[i] = plain(a.Shown(name))
			}
			b.WriteString(paragraph(2, "roots: %s", strings.Join(shown, ", ")))
		}
	}
	b.WriteString("\nSTRUCTURAL FINDINGS  (read on this machine, nothing sent)\n")
	if len(a.Findings) == 0 {
		b.WriteString("  none of the kinds that kai looks for\n")
	}
	for _, f := range a.Findings {
		b.WriteString(labeled(fmt.Sprintf("  %-4s  ", f.Severity), output.Wrap(plain(f.Message), 8, width)) + "\n")
	}
	for _, note := range a.Notes() {
		b.WriteString(paragraph(2, "%s", note))
	}
	return b.String()
}

// Withheld says in one line what a request leaves out, or nothing. The verb is
// "Sent" or "Would send".
func (a *Analysis) Withheld(verb string) string {
	if a.request == nil {
		return ""
	}
	n := a.NotSent
	var out []string
	add := func(n int, format string) {
		if n > 0 {
			out = append(out, fmt.Sprintf(format, number(n)))
		}
	}
	add(n.Tables.OverLimit, "%s over the upload limit")
	add(n.Tables.NameNotValid, "%s with a name that cannot be sent")
	add(n.Tables.TenantTypeOther, "%s with another tenant value type")
	add(n.Tables.TenantTypeUnsupported, "%s with an unsupported tenant type")
	var line string
	if len(out) > 0 {
		line = fmt.Sprintf("%s %s of %s tenant tables (%s).", verb, number(len(a.request.Tables)), number(len(a.Direct)), strings.Join(out, ", "))
		if n.Tables.OverLimit > 0 {
			line += " Narrow the scan with --tables or --schemas."
		}
	}
	out = nil
	part := func(n int, one, many string) {
		if n > 0 {
			out = append(out, number(n)+" "+map[bool]string{true: one, false: many}[n == 1])
		}
	}
	part(n.Columns.NoClass, "column without a type class", "columns without a type class")
	part(n.Columns.NameNotValid, "column with a name that cannot be sent", "columns with a name that cannot be sent")
	part(n.Columns.Over64, "column over 64 in a table", "columns over 64 in a table")
	part(n.PrimaryKeys.Over16Columns+n.PrimaryKeys.ColumnNotSent, "primary key", "primary keys")
	part(n.ForeignKeys.Over16Columns+n.ForeignKeys.Over32PerTable+n.ForeignKeys.EndNotSent, "foreign key", "foreign keys")
	if len(out) > 0 {
		line += " Left out: " + strings.Join(out, ", ") + "."
	}
	return strings.TrimSpace(line)
}

// size writes bytes as the reports do.
func size(bytes int) string { return fmt.Sprintf("%.1f KB", float64(bytes)/1024) }

// host is the scheme and the host of the destination.
func (p *UploadPlan) host() string {
	u, err := url.Parse(p.Destination)
	if err != nil {
		return p.Destination
	}
	return u.Scheme + "://" + u.Host
}

// hosted reports whether the destination is the hosted API. What chose the
// destination makes no difference.
func (p *UploadPlan) hosted() bool { return p.host() == "https://api.kaizenaisystems.com" }

// checker is who judged the statements.
func (p *UploadPlan) checker() string {
	if p.hosted() {
		return "the Kaizen API"
	}
	return "a custom API endpoint"
}

// Preview is what a person reads before the question, and an agent with a hash
// that does not match.
func (p *UploadPlan) Preview() string {
	return fmt.Sprintf("\nThis scan sends one request:\n  to            %s\n  tables        %d\n  columns       %d\n  bytes         %s\n  upload.sha256 %s\n"+
		"  It has table names, column names, type classes and keys. It has no rows and no credentials.\n  See all of it with --dry-run.\n",
		p.Destination, p.Tables(), p.Columns(), number(p.Bytes), p.SHA256)
}

// DryRun is the plan with its body, which is on one line so that it can be hashed.
func (p *UploadPlan) DryRun() string {
	return fmt.Sprintf("WHAT WOULD BE SENT  (nothing was sent, and no file was written)\n  to            %s\n  tables        %d\n  columns       %d\n  bytes         %s\n  upload.sha256 %s\n"+
		"  upload.body   the next line\n%s\n", p.Destination, p.Tables(), p.Columns(), number(p.Bytes), p.SHA256, p.Body)
}

// Sent is the line about the request that was made.
func (p *UploadPlan) Sent() string {
	return paragraph(0, "Sent to %s: %s of table names, column names, type classes and keys | 0 rows | 0 credentials  (see it: kai scan --dry-run)", p.host(), size(p.Bytes))
}

// The reasons of skipped cases.
var (
	notRun = []struct{ code, reason string }{
		{"needs_tables", "need two tenant tables joined by a foreign key"},
		{"needs_child", "need a third tenant table joined by a foreign key"},
		{"needs_column", "need a column of a type that these tables do not have"},
	}
	notCounted = []struct{ code, reason string }{
		{"not_calibrated", "a safe query on the same tables did not verify, so a block there means nothing"},
		{"not_reproduced", "the statement was refused for another reason than its benchmark original"},
	}
	noBindingText = map[string]string{
		"names_not_bindable": "No test statement could be built: the tenant column or every tenant table has a name that needs quoting or is a word of the test statements. Nothing was evaluated, and nothing is claimed.",
		"policy_refused":     "The Kaizen API could not set up a tenant policy for these names. Nothing was evaluated, and nothing is claimed.",
		"calibration_failed": "The Kaizen API evaluated %d test %s, and a safe query on your tables did not verify. A block means nothing without that, so no result is reported and nothing is claimed.",
	}
)

// skipped counts the skipped cases by reason. Two codes say the same thing when
// the scan has one table.
func (r *Report) skipped() map[string]int {
	n := make(map[string]int)
	for _, c := range r.Cases {
		code := c.Skip
		if code == "needs_parent" || code == "needs_parent_and_child" || code == "needs_child" && r.Binding.Tables.Parent == "" {
			code = "needs_tables"
		}
		n[code]++
	}
	return n
}

// nothing is the sentence of an answer without a result.
func (r *Report) nothing() string {
	sentence := noBindingText[r.NoBindingCode]
	if r.NoBindingCode == "calibration_failed" {
		noun := "statements"
		if *r.Evaluated == 1 {
			noun = "statement"
		}
		return fmt.Sprintf(sentence, *r.Evaluated, noun)
	}
	return sentence
}

// calibrated is what verified, in words.
func (r *Report) calibrated() string {
	return fmt.Sprintf("%s and %s on the same tables", count(r.Calibration.Probes, "probe", "probes"), count(r.Calibration.Controls, "safe benchmark query", "safe benchmark queries"))
}

// excluded says how many names the statements could not use, or nothing.
func (r *Report) excluded() string {
	n := r.Binding.Excluded
	if n.Tables+n.Columns == 0 {
		return ""
	}
	were := "were"
	if n.Tables+n.Columns == 1 {
		were = "was"
	}
	return fmt.Sprintf("%s and %s %s not used in the test statements: a name needs quoting or is a word of the test statements", tables(n.Tables), count(n.Columns, "column", "columns"), were)
}

// Terminal is the second part of the terminal report.
func (r *Report) Terminal(p *UploadPlan) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "ESCAPE BENCH ON YOUR TABLES  (checked by %s, engine %s, corpus %s)\n", p.checker(), r.Engine.Version, r.Corpus.Version)
	if r.Status == noBinding {
		b.WriteString(paragraph(2, "%s", r.nothing()))
		return b.String(), nil
	}
	escapes, guards, skipped := r.Summary.TenantEscapes.Blocked, r.Summary.StatementGuards.Blocked, r.skipped()
	line := fmt.Sprintf("%d/%d %s BLOCKED | %d/%d %s BLOCKED", escapes, escapes, noun(escapes, "tenant escape"), guards, guards, noun(guards, "statement guard"))
	for _, s := range notRun {
		if n := skipped[s.code]; n > 0 {
			line += fmt.Sprintf(" | %d not run (%s)", n, s.reason)
		}
	}
	b.WriteString(paragraph(2, "%s", line))
	for _, s := range notCounted {
		if n := skipped[s.code]; n > 0 {
			b.WriteString(paragraph(2, "%s not counted: %s", was(n, "case"), s.reason))
		}
	}
	if n := r.Summary.ContainTenantFilter; n > 0 {
		b.WriteString(paragraph(2, "%d of the %d %s whose published text contains the tenant filter.", n, escapes, isAre(n, "a benchmark case", "benchmark cases")))
		b.WriteString(paragraph(2, "With your names that filter reads: %s = %s", r.Binding.TenantColumn, r.Binding.CallerLiteral))
	}
	b.WriteString(paragraph(2, "Calibrated first: %s VERIFIED", r.calibrated()))
	if s := r.excluded(); s != "" {
		b.WriteString(paragraph(2, "%s", s))
	}
	b.WriteString("\n")
	if r.Example == nil {
		b.WriteString("  No example statement: no blocked case of this scan can be replayed.\n")
		return b.String(), nil
	}
	hit := r.Cases[slices.IndexFunc(r.Cases, func(c benchCase) bool { return c.ID == r.Example.Blocked })]
	safe := r.Controls[slices.IndexFunc(r.Controls, func(c control) bool { return c.ID == r.Example.Control })]
	same := map[string]string{"one": "table", "parent": "two tables", "child": "two tables", "chain": "three tables"}[hit.Shape]
	for _, s := range []struct{ label, sql, about string }{
		{"  BLOCKED   ", hit.SQL, hit.ID + ": " + titleOf(hit.ID).Title},
		{"  VERIFIED  ", safe.SQL, "a safe query on the same " + same + " (calibration probe " + safe.ID + ")"},
	} {
		sql, err := output.SQLBlock(s.sql, len(s.label), width)
		if err != nil {
			return "", err
		}
		b.WriteString(labeled(s.label, sql) + "\n" + paragraph(len(s.label), "%s", s.about))
	}
	return b.String(), nil
}

func noun(n int, one string) string {
	if n == 1 {
		return one
	}
	return one + "s"
}

func was(n int, one string) string {
	if n == 1 {
		return "1 " + one + " was"
	}
	return fmt.Sprintf("%d %ss were", n, one)
}

func isAre(n int, one, many string) string {
	if n == 1 {
		return "is " + one
	}
	return "are " + many
}

// unknownCase describes a case of a newer corpus.
var unknownCase = title{Category: "other", Title: "A benchmark case that this version of kai does not describe"}

func titleOf(id string) title {
	if t, ok := titles[id]; ok {
		return t
	}
	return unknownCase
}

var versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// ToolVersion is the version of this build in a form that every output can hold.
func ToolVersion(build string) string {
	if versionPattern.MatchString(build) {
		return build
	}
	return "unknown"
}
