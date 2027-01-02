package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Run is what the two files and the JSON output say about one scan.
type Run struct {
	ID   string // 16 lower-case hexadecimal characters
	Time time.Time
	Tool string // version of this build
}

// Markdown is kai-scan.md: a summary for people. Each line is a constant of this
// file around a number, a date, a version, a digest, a known case id or a name
// that markdownNames wrote. Nothing in it was written by the server.
type Markdown struct {
	Run
	*Analysis
	Plan   *UploadPlan // nil when nothing can be sent
	Report *Report     // nil in a dry run
	Redact bool
}

const reportMarker = "kaizen.scan_report/v1"

var (
	markerLine  = regexp.MustCompile(`^<!-- kaizen\.scan_report/v1 scan:([0-9a-f]{16}) -->$`)
	trailerLine = regexp.MustCompile(`^<!-- kaizen\.scan_report/v1 sha256:([0-9a-f]{64}) -->$`)
	plainName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$`)
)

// limitText has a sentence for each limitation of an answer.
var limitText = map[string]string{
	"benchmark_cases_only": "These statements are the public benchmark's cases with your table and column names. They are not your application's queries.",
	"no_model_no_database": "The checks ran without a model and without running SQL on any database.",
	"not_an_audit":         "It is not a third-party audit, certification, or penetration test.",
}

// markdownNames writes the names of a report. A name that could be more than a
// name in Markdown gets an ordinal, and so does every name with --redact-names.
type markdownNames struct {
	a      *Analysis
	redact bool
	given  [columnName + 1][]string // names with an ordinal, by kind
}

func (m *markdownNames) ordinal(kind nameKind, name string) string {
	i := slices.Index(m.given[kind], name)
	if i < 0 {
		i = len(m.given[kind])
		m.given[kind] = append(m.given[kind], name)
	}
	return fmt.Sprintf("%s_%02d", [...]string{tableName: "table", viewName: "view", columnName: "column"}[kind], i+1)
}

// name is a name without its code span.
func (m *markdownNames) name(kind nameKind, name string) string {
	switch {
	case m.redact && kind == columnName:
		return "tenant_column" // the one column that a finding names
	case m.redact || !plainName.MatchString(name):
		return m.ordinal(kind, name)
	case kind == columnName:
		return name
	}
	return m.a.Shown(name)
}

// mdName is the one way for a name into the file.
func (m *markdownNames) mdName(w word) string {
	name := m.name(w.kind, w.name)
	if w.col != "" {
		name += "." + m.name(columnName, w.col)
	}
	return "`" + name + "`"
}

func (m *markdownNames) sentence(words []word) string {
	var b strings.Builder
	for _, w := range words {
		if w.kind == 0 {
			b.WriteString(w.text)
		} else {
			b.WriteString(m.mdName(w))
		}
	}
	return b.String()
}

// Bytes is the file, with its marker and its trailer.
func (m *Markdown) Bytes() []byte {
	names := &markdownNames{a: m.Analysis, redact: m.Redact}
	if m.Redact {
		// Ordinals follow the sorted names, not the order of the findings.
		for _, t := range m.Tables {
			names.ordinal(tableName, t.Name)
		}
		for _, v := range m.Facts.Views {
			names.ordinal(viewName, v.Name)
		}
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	visible := " visible to the scanning role"
	if m.File {
		visible = ""
	}
	key := "none found"
	if m.Column != "" {
		roots := "no root"
		if n := len(m.Roots); n > 0 {
			roots = count(n, "root", "roots")
		}
		key = fmt.Sprintf("%s: %d direct, %d through a foreign key, %s, %d unscoped%s", names.sentence(named(columnName, m.Column)), len(m.Direct), len(m.ViaFK), roots, len(m.Unscoped), m.unknown())
	}
	line("<!-- %s scan:%s -->\n# Tenant isolation scan\n\n| | |\n| --- | --- |", reportMarker, m.ID)
	line("| Scanned | %s, kai %s |", m.Time.UTC().Format(time.DateOnly), ToolVersion(m.Tool))
	line("| Database | %s, %s%s, %s |", m.Database(), tables(len(m.Tables)), visible, count(m.ForeignKeys, "foreign key", "foreign keys"))
	line("| Tenant key | %s |\n\n## Structural findings\n", key)
	if len(m.Findings) == 0 {
		line("None of the kinds that kai looks for.")
	} else {
		line("| Severity | Finding |\n| --- | --- |")
	}
	for _, f := range m.Findings {
		line("| %s | %s |", f.Severity, names.sentence(f.words))
	}
	if notes := m.Notes(); len(notes) > 0 {
		line("")
		for _, note := range notes {
			line("- %s", note)
		}
	}
	hidden := len(names.given[tableName]) + len(names.given[viewName]) + len(names.given[columnName])
	switch {
	case m.Redact || hidden == 0:
	case hidden == 1:
		line("\n1 name is not shown because it contains characters outside letters, digits, _ and $.")
	default:
		line("\n%d names are not shown because they contain characters outside letters, digits, _ and $.", hidden)
	}
	if m.Report != nil {
		m.bench(line)
	}
	m.sent(line, names)
	m.limits(line)
	if m.Redact {
		line("\n## What this file still contains\n\nThe names of tables, views and columns were replaced. The file still has the number of tables and foreign keys, the kinds and counts of findings, " +
			"the database version, the engine and corpus versions, the upload hash and size, the date and the kai version.")
	}
	line("")
	sum := sha256.Sum256([]byte(b.String()))
	line("<!-- %s sha256:%s -->", reportMarker, hex.EncodeToString(sum[:]))
	return []byte(b.String())
}

func (m *Markdown) bench(line func(string, ...any)) {
	r := m.Report
	line("\n## Escape bench on these tables\n\nChecked by %s, engine %s, benchmark corpus %s.\n", m.Plan.checker(), r.Engine.Version, r.Corpus.Version)
	if r.Status == noBinding {
		line("%s", r.nothing())
		return
	}
	escapes, guards, skipped := r.Summary.TenantEscapes.Blocked, r.Summary.StatementGuards.Blocked, r.skipped()
	line("- %d of %d %s blocked. %d of %d %s blocked.", escapes, escapes, noun(escapes, "tenant escape"), guards, guards, noun(guards, "statement guard"))
	for _, s := range notRun {
		if n := skipped[s.code]; n > 0 {
			line("- %s did not run (%s).", count(n, "case", "cases"), s.reason)
		}
	}
	for _, s := range notCounted {
		if n := skipped[s.code]; n > 0 {
			line("- %s not counted: %s.", was(n, "case"), s.reason)
		}
	}
	if n := r.Summary.ContainTenantFilter; n > 0 {
		line("- %d of the %d %s whose published text contains the tenant filter.", n, escapes, isAre(n, "a benchmark case", "benchmark cases"))
	}
	line("- Before any block was counted, %s verified.", r.calibrated())
	if s := r.excluded(); s != "" {
		line("- %s.", s)
	}
	if escapes+guards > 0 {
		line("\n| Case | Category | What it is |\n| --- | --- | --- |")
	}
	unknown := 0
	for _, c := range r.Cases {
		if c.Verdict != blocked {
			continue
		}
		// An id that this kai does not know could be a word, so it is not printed.
		id := c.ID
		if _, ok := titles[id]; !ok {
			id = "-"
			unknown++
		}
		line("| %s | %s | %s |", id, titleOf(c.ID).Category, titleOf(c.ID).Title)
	}
	if unknown == 1 {
		line("\n1 case belongs to a newer benchmark than this kai describes. Update kai to see its description.")
	} else if unknown > 1 {
		line("\n%d cases belong to a newer benchmark than this kai describes. Update kai to see their descriptions.", unknown)
	}
}

func (m *Markdown) sent(line func(string, ...any), names *markdownNames) {
	if m.Plan == nil {
		line("\n## What was sent\n\n%s", names.sentence(m.nothingToSend()))
		return
	}
	heading, verb := "What was sent", "Sent"
	if m.Report == nil {
		heading, verb = "What would be sent", "Would send"
	}
	label := m.Plan.checker()
	if m.Plan.hosted() {
		label += " (api.kaizenaisystems.com)"
	}
	// The digest has its own line: after "credentials" on the same line, secret scanners take it for a key.
	line("\n## %s\n\n%s of table names, column names, type classes and keys, to %s. No rows and no credentials.\n\nUpload SHA-256: `%s`.", heading, size(m.Plan.Bytes), label, m.Plan.SHA256)
	if s := m.Withheld(verb); s != "" {
		line("\n%s", s)
	}
}

func (m *Markdown) limits(line func(string, ...any)) {
	line("\n## Limits of this report\n")
	if m.Report == nil {
		line("- The findings say what the metadata shows. They are no verdict about the application.")
		return
	}
	for _, code := range m.Report.Limitations {
		line("- %s", limitText[code])
	}
}

// reportID is the scan id of a report that kai wrote and nobody edited since.
func reportID(data []byte) (id string, ok bool) {
	s, found := strings.CutSuffix(string(data), "\n")
	first, _, _ := strings.Cut(s, "\n")
	i := strings.LastIndexByte(s, '\n') + 1
	marker, trailer := markerLine.FindStringSubmatch(first), trailerLine.FindStringSubmatch(s[i:])
	if !found || marker == nil || trailer == nil {
		return "", false
	}
	sum := sha256.Sum256(data[:i])
	return marker[1], trailer[1] == hex.EncodeToString(sum[:])
}
