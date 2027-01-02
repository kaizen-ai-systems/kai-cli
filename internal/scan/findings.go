package scan

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
)

// Finding is one fact of the metadata. Its sentence says what the metadata shows
// and where it stops. It is no verdict about the application.
type Finding struct {
	ID       string     `json:"id"`
	Severity string     `json:"severity"`
	Objects  []string   `json:"objects"`
	Path     []PathView `json:"path,omitempty"`
	Message  string     `json:"message"`

	words []word
}

// PathView is a view above the one that reads the table.
type PathView struct {
	Relation        string `json:"relation"`
	Kind            string `json:"kind"` // view or materialized_view
	SecurityInvoker bool   `json:"securityInvoker"`
}

// word is a piece of a sentence. A name keeps its kind, so that each output can
// write it in its own way.
type word struct {
	text string // of kai, when kind is zero
	kind nameKind
	name string
	col  string // for a column of a table
}

type nameKind byte

const (
	tableName nameKind = iota + 1
	viewName
	columnName
)

const (
	high = "HIGH"
	med  = "MED"
	info = "INFO"
)

const (
	maxListed = 5 // names in a sentence
	maxViews  = 8 // views followed on one path
)

func text(format string, args ...any) []word { return []word{{text: fmt.Sprintf(format, args...)}} }

func named(kind nameKind, name string) []word { return []word{{kind: kind, name: name}} }

func columnOfTable(table, column string) []word {
	return []word{{kind: tableName, name: table, col: column}}
}

// listed shows five names and counts the others.
func listed(kind nameKind, names []string) (out []word) {
	for i, name := range names[:min(len(names), maxListed)] {
		if i > 0 {
			out = append(out, text(", ")...)
		}
		out = append(out, named(kind, name)...)
	}
	if more := len(names) - maxListed; more > 0 {
		out = append(out, text(" and %d more", more)...)
	}
	return out
}

// count writes a number with its noun.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func tables(n int) string { return count(n, "table", "tables") }

// Shown is how a terminal and a message name a table or a view. Names of the
// schema public are short, as PostgreSQL itself writes them.
func (a *Analysis) Shown(name string) string {
	if short, ok := strings.CutPrefix(name, "public."); ok && a.Dialect == "postgres" && !strings.Contains(short, ".") {
		return short
	}
	return name
}

func (a *Analysis) sentence(words []word) string {
	var b strings.Builder
	for _, w := range words {
		switch {
		case w.kind == 0:
			b.WriteString(w.text)
		case w.col != "":
			b.WriteString(a.Shown(w.name) + "." + w.col)
		case w.kind == columnName:
			b.WriteString(w.name)
		default:
			b.WriteString(a.Shown(w.name))
		}
	}
	return b.String()
}

func (a *Analysis) report(id, severity string, objects []string, words ...[]word) *Finding {
	joined := slices.Concat(words...)
	a.Findings = append(a.Findings, Finding{ID: id, Severity: severity, Objects: objects, Message: a.sentence(joined), words: joined})
	return &a.Findings[len(a.Findings)-1]
}

// find writes every finding, in the order of severity.
func (a *Analysis) find(types tenantTypes) {
	column := named(columnName, a.Column)
	if len(a.Unscoped) > 0 {
		a.report("unscoped_table", high, a.Unscoped, listed(tableName, a.Unscoped), text(": no "), column,
			text(", and no foreign-key path to a table that has it among the %s scanned", tables(len(a.Tables))))
	}
	rls := make(map[string]bool)
	for _, t := range a.Tables {
		if s := a.Facts.RowSecurity[t.Name]; s.Enabled {
			rls[t.Name] = true
			if !s.Forced {
				a.report("rls_not_forced", high, []string{t.Name}, named(tableName, t.Name),
					text(": row-level security is enabled without FORCE. The table's owner is not subject to its policies, and neither is a role with BYPASSRLS"))
			}
		}
	}
	for _, t := range a.Tables {
		if c := columnOf(t, a.Column); c != nil && c.Nullable {
			a.report("nullable_tenant_column", med, []string{t.Name}, columnOfTable(t.Name, a.Column),
				text(" is nullable (a row with NULL matches no tenant filter)"))
		}
	}
	if len(rls) > 0 {
		a.findViews(rls)
	}
	if len(types.other) > 0 {
		var covers []string
		for _, valueType := range []string{"uuid", "text", "int64"} {
			if n := types.cover[valueType]; n > 0 {
				covers = append(covers, valueType+" on "+tables(n))
			}
		}
		were := " were not sent: "
		if len(types.other) == 1 {
			were = " was not sent: "
		}
		a.report("tenant_type_mixed", med, types.other, column,
			text(" is not of one tenant value type: %s. The scan used %s, and %s%s", strings.Join(covers, ", "), types.chosen, tables(len(types.other)), were),
			listed(tableName, types.other))
	}
	for _, table := range types.unsupported {
		a.report("tenant_type_unsupported", info, []string{table}, columnOfTable(table, a.Column),
			text(": this column type is not one of the tenant types Kai compares exactly, so the table was not sent"))
	}
	for _, t := range a.Tables {
		if rls[t.Name] && a.Facts.RowSecurity[t.Name].Policies == 0 {
			a.report("rls_no_policy", info, []string{t.Name}, named(tableName, t.Name),
				text(": row-level security is enabled with no policy, so roles that are subject to it read no rows (default deny)"))
		}
	}
	if n := len(a.ViaFK); n > 0 {
		reach := " reach "
		if n == 1 {
			reach = " reaches "
		}
		a.report("via_fk", info, a.ViaFK, text("%s%s", tables(n), reach), column,
			text(" only through a foreign key. That is a structural relationship. It does not show how the application authorizes access to them"))
	}
	if n := len(a.Unknown); n > 0 {
		these := "these tables"
		if n == 1 {
			these = "this table"
		}
		a.report("fk_path_unknown", info, a.Unknown, listed(tableName, a.Unknown), text(": no "), column,
			text(", and a foreign-key path that kai could not follow (not visible to this role). Nothing is concluded about %s", these))
	}
	slices.SortStableFunc(a.Findings, func(x, y Finding) int { return severityOrder(x.Severity) - severityOrder(y.Severity) })
}

func severityOrder(severity string) int { return slices.Index([]string{high, med, info}, severity) }

// findViews judges only the view that reads a table directly. What is above it is
// listed with its own setting and is not judged.
func (a *Analysis) findViews(rls map[string]bool) {
	if a.File {
		for _, v := range a.Facts.Views {
			if !v.Invoker && !v.Materialized {
				a.report("view_unknown_tables", info, []string{v.Name}, named(viewName, v.Name),
					text(": no security_invoker. kai did not read which tables it selects from. Run with --db-env to check"))
			}
		}
		return
	}
	g := &viewGraph{views: make(map[string]introspect.View), below: make(map[string][]string), above: make(map[string][]string), depths: make(map[string]int)}
	for _, v := range a.Facts.Views {
		g.views[v.Name] = v
	}
	scanned := make(map[string]bool)
	for _, t := range a.Tables {
		scanned[t.Name] = true
	}
	reads, unknown := make(map[string][]string), make(map[string][]string)
	for _, r := range a.Facts.Reads {
		_, isView := g.views[r.Relation]
		cause := ""
		switch {
		case r.Relation == "":
			cause = "not visible to this role"
		case isView:
			g.below[r.View] = append(g.below[r.View], r.Relation)
			g.above[r.Relation] = append(g.above[r.Relation], r.View)
		case !scanned[r.Relation]:
			cause = "outside the scanned tables"
		case rls[r.Relation]:
			reads[r.View] = append(reads[r.View], r.Relation)
		}
		if cause != "" && !slices.Contains(unknown[r.View], cause) {
			unknown[r.View] = append(unknown[r.View], cause)
		}
	}
	option := "security_invoker is off"
	if !a.Facts.InvokerOption {
		option = "this server version has no security_invoker option"
	}
	for _, v := range a.Facts.Views {
		if v.Materialized {
			for _, table := range g.tables(v.Name, reads) {
				f := a.report("matview_stored_rows", med, []string{v.Name, table}, named(viewName, v.Name), text(": a materialized view over "), named(tableName, table),
					text(". Its rows were stored when it was last refreshed, and the table's row-level security policies are not applied when the materialized view is read. kai did not read who may select from it."),
					g.alsoReached(v.Name))
				f.Path = g.path(v.Name)
			}
		} else if !v.Invoker {
			for _, table := range reads[v.Name] {
				f := a.report("view_owner_rights", med, []string{v.Name, table}, named(viewName, v.Name), text(": reads "), named(tableName, table),
					text(" directly, and %s. PostgreSQL applies the permissions and the row-level security policies of the view's owner to that read, not those of the role that queries the view. kai did not read who the owner is or what the owner may read.", option),
					g.alsoReached(v.Name))
				f.Path = g.path(v.Name)
			}
		}
	}
	for _, v := range a.Facts.Views {
		if g.depth(v.Name) > maxViews {
			unknown[v.Name] = append(unknown[v.Name], "more than eight views deep")
		}
		for _, cause := range unknown[v.Name] {
			a.report("view_path_unknown", info, []string{v.Name}, named(viewName, v.Name),
				text(": reads a relation that kai could not follow (%s). Nothing is concluded about this view", cause))
		}
	}
}

// viewGraph has the edges between the selected views.
type viewGraph struct {
	views        map[string]introspect.View
	below, above map[string][]string
	depths       map[string]int
}

// depth counts the views on the longest path down from a view, itself included.
func (g *viewGraph) depth(view string) int {
	if n, ok := g.depths[view]; ok {
		return n
	}
	g.depths[view] = 1 // ends a cycle, which a server does not allow
	deepest := 0
	for _, next := range g.below[view] {
		deepest = max(deepest, g.depth(next))
	}
	g.depths[view] = deepest + 1
	return deepest + 1
}

// walk visits what is at most eight views away, the start included.
func (g *viewGraph) walk(view string, edges map[string][]string, visit func(string) bool) {
	seen, level := map[string]bool{view: true}, []string{view}
	for range maxViews {
		var next []string
		for _, name := range level {
			if !visit(name) {
				continue
			}
			for _, other := range edges[name] {
				if !seen[other] {
					seen[other] = true
					next = append(next, other)
				}
			}
		}
		level = next
	}
}

// tables are what a view reads, directly or through other views.
func (g *viewGraph) tables(view string, reads map[string][]string) (out []string) {
	g.walk(view, g.below, func(name string) bool {
		out = append(out, reads[name]...)
		return true
	})
	slices.Sort(out)
	return slices.Compact(out)
}

// path lists the views above a view. It stops at a materialized view: what is
// above that one reads stored rows, and its own finding says so.
func (g *viewGraph) path(view string) (out []PathView) {
	g.walk(view, g.above, func(name string) bool {
		if name == view {
			return true
		}
		v := g.views[name]
		kind := "view"
		if v.Materialized {
			kind = "materialized_view"
		}
		out = append(out, PathView{name, kind, v.Invoker})
		return !v.Materialized
	})
	slices.SortFunc(out, func(x, y PathView) int { return strings.Compare(x.Relation, y.Relation) })
	return out
}

func (g *viewGraph) alsoReached(view string) (out []word) {
	path := g.path(view)
	for i, v := range path[:min(len(path), maxListed)] {
		lead := ", "
		if i == 0 {
			lead = " Also reached through: "
		}
		setting := " (security_invoker off)"
		if v.Kind == "materialized_view" {
			setting = " (materialized view)"
		} else if v.SecurityInvoker {
			setting = " (security_invoker on)"
		}
		out = slices.Concat(out, text("%s", lead), named(viewName, v.Relation), text("%s", setting))
	}
	if more := len(path) - maxListed; more > 0 {
		out = append(out, text(" and %d more", more)...)
	}
	return out
}

// Unfollowed is the number of foreign keys that the scanning role cannot follow.
// ForeignKeys does not have them.
func (a *Analysis) Unfollowed() (n int) {
	for _, keys := range a.Facts.Unfollowed {
		n += keys
	}
	return n
}

// Notes are the fixed lines under the findings.
func (a *Analysis) Notes() (out []string) {
	if n := a.Unfollowed(); n == 1 {
		out = append(out, "1 foreign key has a table or a column that this role cannot see, so kai could not follow it.")
	} else if n > 1 {
		out = append(out, fmt.Sprintf("%d foreign keys have a table or a column that this role cannot see, so kai could not follow them.", n))
	}
	if n := len(a.Facts.Unlisted); n > 0 {
		out = append(out, "MariaDB lists no foreign keys for "+tables(n)+" to this role, because its grants there are on columns and not on the table. kai cannot tell if there are any.")
	}
	if a.Dialect != "postgres" {
		return append(out, "MySQL and MariaDB have no row-level security, so there is no finding about it.")
	}
	enabled, unread := false, 0
	for _, t := range a.Tables {
		s, ok := a.Facts.RowSecurity[t.Name]
		enabled = enabled || s.Enabled
		if !ok {
			unread++
		}
	}
	if unread > 0 {
		out = append(out, "Row-level security was not read for "+tables(unread)+". Nothing is concluded about it there.")
	}
	if enabled {
		out = append(out, "Views in schemas that hold no scanned table were not read, even if they select from these tables.")
	}
	return out
}
