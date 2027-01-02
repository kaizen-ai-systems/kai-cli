package cli

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai.policy.yaml is the tenant policy that kai init saves. It is compiled in
// two stages.
//
//   - Stage A is compilePolicy. It judges the file alone, for a dialect.
//   - Stage B is the planner of kai ticket, with the lists of the file as its
//     input (planPolicy). It judges them against the whole schema.
//
// The server reads a policy without a list of tables as every table. So a file
// without one is refused, and the draft denies every table that it does not
// list.

const maxPolicyTables = 100

type deniedTable struct{ name, reason string }

type policyFile struct {
	path                   string
	root                   *kyaml.Node // nil in a draft
	column, valueType, rls string
	allowed, shared        []string // in the order of the file
	denied                 []deniedTable
}

// systemSchema reports whether a tenant policy never takes a schema.
func systemSchema(dialect kaizen.SQLDialect, schema string) bool {
	return strings.HasPrefix(strings.ToLower(schema), "pg_") || strings.EqualFold(schema, "information_schema") ||
		dialect == kaizen.DialectMySQL && slices.ContainsFunc(introspect.MySQLSystemSchemas, func(s string) bool { return strings.EqualFold(s, schema) })
}

func validPolicyTable(dialect kaizen.SQLDialect, name string) bool {
	schema, _, _ := strings.Cut(name, ".")
	return config.ValidTicketTable(name) && !systemSchema(dialect, schema)
}

func compilePolicy(data []byte, dialect kaizen.SQLDialect) (*policyFile, error) {
	const unsupported = "policy_member_unsupported"
	root, err := kyaml.Parse(data)
	if err != nil {
		return nil, err
	}
	if err := object(root, unsupported, "version", "policy", "denied?"); err != nil {
		return nil, err
	}
	if err := fileVersion(root); err != nil {
		return nil, err
	}
	policy := root.Get("policy")
	if err := object(policy, unsupported, "mode", "tenantColumn", "tenantValueType", "allowedTables?", "sharedReferenceTables?", "rlsSessionSetting?"); err != nil {
		return nil, err
	}
	f := &policyFile{root: root}
	var mode string
	if err := textMember(policy, "mode", &mode); err != nil {
		return nil, err
	}
	if mode != "column_scope" {
		return nil, policy.Get("mode").Refuse(unsupported, "this file holds a policy of mode column_scope only")
	}
	if err := textMember(policy, "tenantColumn", &f.column); err != nil {
		return nil, err
	}
	if !config.ValidTicketIdentifier(f.column) {
		return nil, policy.Get("tenantColumn").Refuse("policy_name_invalid", "a column is letters, digits and _, at most 63")
	}
	if err := textMember(policy, "tenantValueType", &f.valueType); err != nil {
		return nil, err
	}
	if !slices.Contains(tenantValueTypes, f.valueType) {
		return nil, policy.Get("tenantValueType").Refuse("policy_value_type_invalid", "the type is text, uuid or int64")
	}
	if setting := policy.Get("rlsSessionSetting"); setting != nil {
		if err := textMember(policy, "rlsSessionSetting", &f.rls); err != nil {
			return nil, err
		}
		if dialect == kaizen.DialectMySQL {
			return nil, setting.Refuse(unsupported, "MySQL and MariaDB have no row-level security")
		}
		if !config.ValidTicketSetting(f.rls) {
			return nil, setting.Refuse("policy_rls_setting_invalid", "the setting is a lower-case name in two parts, such as app.tenant_id")
		}
	}

	spelling := make(map[string]string) // on MySQL, of every table of the file
	read := func(list *kyaml.Node, name func(*kyaml.Node) (*kyaml.Node, error)) ([]string, error) {
		if list == nil {
			return nil, nil
		}
		if list.Kind != kyaml.Sequence {
			return nil, list.Refuse("invalid_type", "a list belongs here")
		}
		if len(list.Items) > maxPolicyTables {
			return nil, list.Refuse("policy_table_limit", "a list has at most 100 tables. Narrow the run with --tables")
		}
		var names []string
		for _, item := range list.Items {
			node, err := name(item)
			if err != nil {
				return nil, err
			}
			table, err := node.AsString()
			if err != nil {
				return nil, err
			}
			if !validPolicyTable(dialect, table) {
				return nil, node.Refuse("policy_name_invalid", "a table is schema.table with letters, digits and _ only, and not in a system schema")
			}
			if lower := strings.ToLower(table); dialect == kaizen.DialectMySQL {
				if other := spelling[lower]; other != "" && other != table {
					return nil, node.Refuse("policy_name_invalid", "two names differ only in case, and Kaizen withholds every answer on such a catalog")
				}
				spelling[lower] = table
			}
			if slices.Contains(names, table) {
				return nil, node.Refuse("policy_table_duplicate", "the list has this table twice")
			}
			names = append(names, table)
		}
		return names, nil
	}
	itself := func(n *kyaml.Node) (*kyaml.Node, error) { return n, nil }

	allowed := policy.Get("allowedTables")
	if f.allowed, err = read(allowed, itself); err != nil {
		return nil, err
	}
	if len(f.allowed) == 0 {
		if allowed == nil {
			allowed = policy
		}
		return nil, allowed.Refuse("policy_allowlist_empty", "allowedTables names no table, and the server reads an empty list as every table. List the tables that tenants can query")
	}
	shared := policy.Get("sharedReferenceTables")
	if f.shared, err = read(shared, itself); err != nil {
		return nil, err
	}
	for i, table := range f.shared {
		if !slices.Contains(f.allowed, table) {
			return nil, shared.Items[i].Refuse("policy_shared_not_allowed", "a shared table is in allowedTables too")
		}
	}
	if len(f.shared) == len(f.allowed) {
		return nil, shared.Refuse("policy_no_tenant_table", "every allowed table is shared, so nothing is scoped to a tenant")
	}
	denied := root.Get("denied")
	names, err := read(denied, func(n *kyaml.Node) (*kyaml.Node, error) {
		if err := object(n, unsupported, "table", "reason"); err != nil {
			return nil, err
		}
		return n.Get("table"), nil
	})
	if err != nil {
		return nil, err
	}
	for i, table := range names {
		item := denied.Items[i]
		if slices.Contains(f.allowed, table) {
			return nil, item.Refuse("policy_denied_overlap", "a denied table is not in allowedTables")
		}
		entry := deniedTable{name: table}
		if err := textMember(item, "reason", &entry.reason); err != nil {
			return nil, err
		}
		f.denied = append(f.denied, entry)
	}
	return f, nil
}

// draftPolicy allows the tables that have the tenant column with one type, and
// denies every other one. unlisted counts the tables whose names the file
// cannot hold. They are denied too, because nothing allows them.
func draftPolicy(schema []kaizen.AkumaTable, dialect kaizen.SQLDialect, column string) (f *policyFile, unlisted int, err error) {
	f = &policyFile{column: column}
	fits := func(table kaizen.AkumaTable) (types []string, has bool) {
		for _, col := range table.Columns {
			if col.Name == column || dialect == kaizen.DialectMySQL && asciiLower(col.Name) == asciiLower(column) {
				return introspect.TenantTypes(string(dialect), col.Type), true
			}
		}
		return nil, false
	}
	// The type that the most tables have. Of two, the first one of the list.
	most := 0
	for _, valueType := range tenantValueTypes {
		n := 0
		for _, table := range schema {
			if types, _ := fits(table); validPolicyTable(dialect, table.Name) && slices.Contains(types, valueType) {
				n++
			}
		}
		if n > most {
			most, f.valueType = n, valueType
		}
	}
	for _, table := range schema {
		types, has := fits(table)
		switch {
		case !validPolicyTable(dialect, table.Name):
			unlisted++
		case !has:
			f.denied = append(f.denied, deniedTable{table.Name, "no_tenant_column"})
		case most == 0 || !slices.Contains(types, f.valueType):
			f.denied = append(f.denied, deniedTable{table.Name, "tenant_column_type_differs"})
		default:
			f.allowed = append(f.allowed, table.Name)
		}
	}
	if most == 0 {
		return nil, 0, usageError("policy_allowlist_empty: no table has the tenant column " + column + " with a type that Kaizen compares exactly, so there is nothing that a tenant can query. Name another column with --tenant-col")
	}
	slices.Sort(f.allowed)
	slices.SortFunc(f.denied, func(a, b deniedTable) int { return strings.Compare(a.name, b.name) })
	return f, unlisted, nil
}

// refuse points at the member of the policy that holds name, or at the member
// itself. A draft has no lines yet.
func (f *policyFile) refuse(member, name, code, text string) error {
	if f.root == nil {
		return usageError(code + ": " + text)
	}
	at := f.root.Get("policy").Get(member)
	if i := slices.IndexFunc(at.Items, func(n *kyaml.Node) bool { return n.Text == name }); i >= 0 {
		at = at.Items[i]
	}
	return fileError(f.path, at.Refuse(code, text))
}

// planPolicy is stage B. It gives the lists of the file to the planner of kai
// ticket, with the tables that this run has read. The plan has exactly the
// allowed tables, and no key that names another one.
func (t *ticket) planPolicy(f *policyFile, notes introspect.DDLNotes) error {
	wanted, others := make(map[string]bool), make(map[string]bool)
	for _, table := range f.allowed {
		wanted[table] = true
	}
	var tables []kaizen.AkumaTable
	for _, table := range t.plan.schema {
		if wanted[table.Name] {
			tables = append(tables, table)
			delete(wanted, table.Name)
		} else {
			others[table.Name] = true
		}
	}
	for _, table := range f.allowed {
		if wanted[table] {
			return f.missing(table, otherCase(others, table))
		}
	}
	var err error
	if t.plan.schema, err = introspect.Select(tables, nil); err != nil {
		return usageError(err.Error())
	}
	t.tenantCol, t.tenantType, t.plan.rls = f.column, f.valueType, f.rls
	t.plan.shared = slices.Sorted(slices.Values(f.shared))
	err = t.preflight(notes)
	var refused planError
	if !errors.As(err, &refused) {
		return err
	}
	member := map[string]string{"policy_shared_has_tenant_column": "sharedReferenceTables", "policy_table_unscoped": "allowedTables"}[refused.code]
	return f.refuse(cmp.Or(member, "tenantValueType"), refused.table, refused.code, refused.detail)
}

// missing refuses an allowed table that the schema does not have.
func (f *policyFile) missing(table, spelling string) error {
	text := "the schema has no table " + table
	if spelling != "" {
		text += ". It has " + spelling + ", and names are exact"
	}
	return f.refuse("allowedTables", table, "policy_table_missing", text)
}

// render writes a draft as a file that compilePolicy accepts.
func (f *policyFile) render() ([]byte, error) {
	w := new(yamlWriter)
	w.line(0, "# The tables that a tenant can query. Kaizen refuses every other table.")
	w.line(0, "# Review the list. To share a table that has no tenant column with every tenant,")
	w.line(0, "# move it from denied to allowedTables and also list it under sharedReferenceTables.")
	w.line(0, "version: 1")
	w.line(0, "policy:")
	w.line(1, "mode: column_scope")
	w.member(1, "tenantColumn", f.column)
	w.member(1, "tenantValueType", f.valueType)
	w.line(1, "allowedTables:")
	for _, table := range f.allowed {
		w.line(2, "- "+w.quote(table))
	}
	if len(f.denied) != 0 {
		w.line(0, "denied:")
	}
	for _, table := range f.denied {
		w.line(1, "- {table: "+w.quote(table.name)+", reason: "+w.quote(table.reason)+"}")
	}
	return []byte(w.String()), w.err
}
