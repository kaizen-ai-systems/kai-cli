package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// addCodes adds an enum, or the codes that it lacks, to the text of a file. It
// keeps every other byte, comments included, except that a mapping between braces
// becomes a block when something has to go into it that fits on no single line: a
// member, or a code with a note. The file can be a draft, whose empty labels the
// compiler refuses, so this reads its form only.
func addCodes(data []byte, schema, table, column string, enum *kaizen.AkumaColumnEnum, notes []string) ([]byte, error) {
	root, err := kyaml.Parse(data)
	if err != nil {
		return nil, err
	}
	e := &yamlEdit{lines: strings.SplitAfter(string(data), "\n"), eol: "\n"}
	if strings.HasSuffix(e.lines[0], "\r\n") {
		e.eol = "\r\n"
	}
	if e.lines[len(e.lines)-1] == "" {
		e.lines = e.lines[:len(e.lines)-1]
	}

	// Go down to the deepest member that exists.
	path := []string{"tables", schema, table, "columns", column, "enum"}
	node, key, depth := root, (*kyaml.Node)(nil), 0
	var braces *kyaml.Node // the outermost of them that is not empty
	for _, name := range path {
		next := node.Get(name)
		if next == nil {
			break
		}
		if next.Kind != kyaml.Mapping && !(next.Kind == kyaml.Scalar && next.Style == kyaml.Plain && next.Text == "") {
			return nil, next.Refuse("invalid_type", "a mapping belongs here")
		}
		key, node = next, next
		depth++
		if braces == nil && e.inline(node) && len(node.Members) > 0 {
			braces = node
		}
	}
	open := false
	if depth == len(path) {
		if open, err = openType(node, enum); err != nil {
			return nil, err
		}
		complete, values := hasCodes(root, path, enum), node.Get("values")
		if complete && !open {
			return data, nil
		}
		if braces == nil && !complete && len(notes) > 0 && values != nil && e.inline(values) && len(values.Members) > 0 {
			braces = values
		}
	}
	if braces != nil {
		e.expand(braces)
		return addCodes([]byte(strings.Join(e.lines, "")), schema, table, column, enum, notes)
	}
	w := new(yamlWriter)
	if depth < len(path) {
		// The members from there down to the column, and its block.
		for at := depth; at < len(path)-2; at++ {
			w.line(at, w.quote(path[at])+":")
		}
		block := kaizen.AkumaReportingContractColumn{Enum: enum}
		if depth == len(path)-1 { // the column has a unit or a timestamp
			w.enum(enum, notes)
		} else {
			w.notes(4, notes)
			w.column(column, block)
		}
		if w.err != nil {
			return nil, w.err
		}
		e.append(node, key, w.String())
	} else {
		err = e.addValues(node, enum, open, notes)
	}
	if err != nil {
		return nil, err
	}
	changed := []byte(strings.Join(e.lines, ""))
	if !written(changed, path, enum) {
		return nil, errors.New("kai cannot add the codes to this file. Add them by hand")
	}
	return changed, nil
}

// written reports whether the text has the codes and the type of an enum.
func written(text []byte, path []string, enum *kaizen.AkumaColumnEnum) bool {
	root, err := kyaml.Parse(text)
	if err != nil || !hasCodes(root, path, enum) {
		return false
	}
	for _, name := range append(slices.Clone(path), "type") {
		root = root.Get(name) // hasCodes found each member above the type
	}
	return root != nil && root.Kind == kyaml.Scalar && (enum.Type == "" || root.Text == enum.Type)
}

func hasCodes(root *kyaml.Node, path []string, enum *kaizen.AkumaColumnEnum) bool {
	for _, name := range append(slices.Clone(path), "values") {
		if root = root.Get(name); root == nil {
			return false
		}
	}
	for code := range enum.Values {
		if root.Get(code) == nil {
			return false
		}
	}
	return true
}

type yamlEdit struct {
	lines []string // each with its line break
	eol   string
}

// inline reports whether a mapping stands between braces on the line of its key.
func (e *yamlEdit) inline(n *kyaml.Node) bool {
	return n.Kind == kyaml.Mapping && e.lines[n.Line-1][e.at(n)] == '{'
}

// at is the byte offset of a node in its line.
func (e *yamlEdit) at(n *kyaml.Node) int {
	line, at := e.lines[n.Line-1], 0
	for range n.Col - 1 {
		_, size := utf8.DecodeRuneInString(line[at:])
		at += size
	}
	return at
}

func endLine(n *kyaml.Node) int {
	last := n.Line
	for _, m := range n.Members {
		last = max(last, m.Key.Line, endLine(m.Value))
	}
	for _, item := range n.Items {
		last = max(last, endLine(item))
	}
	return last
}

// insert puts whole lines after a line.
func (e *yamlEdit) insert(after int, text string) {
	if line := &e.lines[after-1]; !strings.HasSuffix(*line, "\n") {
		*line += e.eol
	}
	var added []string
	for _, line := range strings.SplitAfter(text, "\n") {
		if line != "" {
			added = append(added, strings.TrimSuffix(line, "\n")+e.eol)
		}
	}
	e.lines = slices.Insert(e.lines, after, added...)
}

// expand writes a mapping between braces as a block. Its key starts the line. Each
// member keeps its own text, and a comment stays beside the key.
func (e *yamlEdit) expand(n *kyaml.Node) {
	line, at := e.lines[n.Line-1], e.at(n)
	end := flowEnd(line, at)
	indent := strings.Repeat(" ", len(line)-len(strings.TrimLeft(line, " "))+2)
	var block strings.Builder
	for i, m := range n.Members {
		to := end
		if i+1 < len(n.Members) {
			to = e.at(n.Members[i+1].Key)
		}
		text := strings.TrimRight(line[e.at(m.Key):to], " ")
		block.WriteString(indent + strings.TrimRight(strings.TrimSuffix(text, ","), " ") + "\n")
	}
	e.lines[n.Line-1] = strings.TrimRight(line[:at], " ") + line[end+1:]
	e.insert(n.Line, block.String())
}

// append puts members at the end of a block. An empty {} becomes a block.
func (e *yamlEdit) append(n, key *kyaml.Node, text string) {
	if key != nil && e.inline(n) {
		line, at := e.lines[n.Line-1], e.at(n)
		end := at + strings.IndexByte(line[at:], '}') + 1
		e.lines[n.Line-1] = strings.TrimRight(line[:at], " ") + line[end:]
	}
	e.insert(endLine(n), text)
}

// openType reports whether the enum in the file has no type yet and this one has: an
// earlier suggestion without a database left it open. Another type is refused.
func openType(n *kyaml.Node, enum *kaizen.AkumaColumnEnum) (bool, error) {
	kind := n.Get("type")
	switch {
	case kind == nil:
		return false, n.Refuse("missing_member", "the member type is missing")
	case enum.Type == "" || kind.Text == enum.Type:
		return false, nil
	case kind.Kind != kyaml.Scalar || kind.Text != "":
		return false, kind.Refuse("invalid_value", "the database column is "+map[string]string{"integer": "an integer", "string": "a string"}[enum.Type]+", and this enum has another type")
	}
	return true, nil
}

// addValues adds the codes that an enum does not have.
func (e *yamlEdit) addValues(n *kyaml.Node, enum *kaizen.AkumaColumnEnum, open bool, notes []string) error {
	kind, values := n.Get("type"), n.Get("values")
	if open {
		line, at := e.lines[kind.Line-1], e.at(kind)
		rest := strings.TrimPrefix(strings.TrimPrefix(line[at:], `""`), `''`)
		if strings.HasPrefix(rest, "#") { // without quotes, the parser puts an empty scalar at the comment
			rest = " " + rest
		}
		e.lines[kind.Line-1] = strings.TrimRight(line[:at], " ") + " " + enum.Type + rest
	}
	w := new(yamlWriter)
	var missing []string
	for _, code := range w.codes(enum) {
		if values == nil || values.Get(code) == nil {
			missing = append(missing, code)
		}
	}
	if values == nil {
		w.values(enum, notes)
		if w.err == nil {
			e.insert(endLine(n), w.String())
		}
		return w.err
	}
	if len(missing) == 0 {
		return nil
	}
	if values.Kind == kyaml.Mapping && e.inline(values) && len(values.Members) > 0 {
		line := e.lines[values.Line-1]
		end := flowEnd(line, e.at(values))
		before := strings.TrimRight(line[:end], " ")
		for i, code := range missing {
			if i > 0 || !strings.HasSuffix(before, ",") {
				before += ","
			}
			before += " " + w.enumKey(enum.Type, code) + `: ""`
		}
		e.lines[values.Line-1] = before + line[end:]
		return w.err
	}
	w.notes(7, notes)
	for _, code := range missing {
		w.line(7, w.enumKey(enum.Type, code)+`: ""`)
	}
	if w.err != nil {
		return w.err
	}
	e.append(values, values, w.String())
	return nil
}

// flowEnd is the offset of the brace that closes the one at from. The parser has
// accepted the line.
func flowEnd(line string, from int) int {
	depth, start := 0, true // start: a scalar can begin here, and with it a quote
	for i := from; i < len(line); i++ {
		switch c := line[i]; {
		case start && (c == '"' || c == '\''):
			for i++; line[i] != c; i++ {
				if c == '"' && line[i] == '\\' {
					i++
				}
			}
			start = false // '' inside single quotes starts a second scalar here, which ends at the same quote
			if c == '\'' && i+1 < len(line) && line[i+1] == '\'' {
				start = true
			}
		case c == '{' || c == '[':
			depth++
			start = true
		case c == '}' || c == ']':
			if depth--; depth == 0 {
				return i
			}
		case c == ',' || c == ':':
			start = true
		case c != ' ':
			start = false
		}
	}
	return len(line)
}

const diffContext = 3

// unifiedDiff is the change as one hunk, in the form that git apply reads. It is
// empty when nothing changed.
func unifiedDiff(name, before, after string, created bool) string {
	split := func(text string) []string {
		lines := strings.SplitAfter(text, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		return lines
	}
	a, b := split(before), split(after)
	from := 0
	for from < len(a) && from < len(b) && a[from] == b[from] {
		from++
	}
	same := 0
	for same < len(a)-from && same < len(b)-from && a[len(a)-1-same] == b[len(b)-1-same] {
		same++
	}
	if from == len(a) && from == len(b) {
		return ""
	}
	first, last := max(0, from-diffContext), max(0, same-diffContext)
	var out strings.Builder
	line := func(mark, text string) {
		out.WriteString(mark + text)
		if !strings.HasSuffix(text, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
	}
	slash := filepath.ToSlash(name)
	if created {
		out.WriteString("--- /dev/null\n")
	} else {
		out.WriteString("--- a/" + slash + "\n")
	}
	out.WriteString("+++ b/" + slash + "\n")
	hunk := func(total int) string {
		if n := total - last - first; n > 0 {
			return fmt.Sprintf("%d,%d", first+1, n)
		}
		return "0,0"
	}
	fmt.Fprintf(&out, "@@ -%s +%s @@\n", hunk(len(a)), hunk(len(b)))
	for _, text := range a[first:from] {
		line(" ", text)
	}
	for _, text := range a[from : len(a)-same] {
		line("-", text)
	}
	for _, text := range b[from : len(b)-same] {
		line("+", text)
	}
	for _, text := range a[len(a)-same : len(a)-last] {
		line(" ", text)
	}
	return out.String()
}

// replaceFile puts a whole file in the place of another one and keeps its mode. A
// link stays a link.
func replaceFile(path string, data []byte) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return errors.New(cause(err))
	}
	info, err := os.Stat(target)
	if err != nil {
		return errors.New(cause(err))
	}
	if !info.Mode().IsRegular() {
		return errors.New("it is not a regular file")
	}
	f, err := os.CreateTemp(filepath.Dir(target), ".kai-new-*")
	if err != nil {
		return errors.New(cause(err))
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	for _, step := range []func() error{func() error { return f.Chmod(info.Mode().Perm()) }, f.Sync, f.Close} {
		err = errors.Join(err, step())
	}
	if err == nil {
		err = os.Rename(f.Name(), target)
	}
	if err != nil {
		return errors.New(cause(err))
	}
	return nil
}
