// Package kyaml reads a strict subset of YAML that every parser reads alike.
//
// Parse resolves no type. It returns each scalar as its text and its style, and
// the compiler of a file says what a path holds: AsString for a string,
// AsInteger for a number, which stays the decimal text of the file. What a
// YAML 1.1 parser, a YAML 1.2 parser and the compiler could read in two ways is
// refused. A diagnostic names a line, a column and a code, and repeats no byte
// of the file.
package kyaml

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxBytes     = 256 << 10
	maxDepth     = 8    // collections inside one another, the document included
	maxFlowDepth = 2    // of them, the ones between brackets
	maxKey       = 1024 // the limit of YAML for a key on one line, in characters
)

type Kind int

const (
	Scalar Kind = iota
	Mapping
	Sequence
)

type Style int

const (
	Plain Style = iota
	SingleQuoted
	DoubleQuoted
)

// Node is one value. Line and Col count from one, and Col counts characters.
type Node struct {
	Kind      Kind
	Style     Style
	Text      string
	Members   []Member // of a mapping, in the order of the file
	Items     []*Node  // of a sequence
	Line, Col int
}

// Member is a key and its value. The text of a key is unique in its mapping.
type Member struct{ Key, Value *Node }

// Error is a refusal.
type Error struct {
	Line, Col  int
	Code, Text string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%d:%d: %s: %s", e.Line, e.Col, e.Code, e.Text)
}

// Refuse is the refusal of a node by the compiler of a file.
func (n *Node) Refuse(code, text string) error { return &Error{n.Line, n.Col, code, text} }

// Get returns the value of a member, or nil.
func (n *Node) Get(name string) *Node {
	for _, m := range n.Members {
		if m.Key.Text == name {
			return m.Value
		}
	}
	return nil
}

// line is one that is neither blank nor only a comment.
type line struct {
	text       string
	no, indent int
}

type parser struct {
	lines []line // that are not read yet
	line         // the one that is being read
	pos   int    // in its text
}

// Parse reads one document, which is a block mapping.
func Parse(data []byte) (*Node, error) {
	lines, err := split(data)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, &Error{1, 1, "document_empty", "the file has no members"}
	}
	p := &parser{lines: lines}
	return p.mapping(0, 1)
}

func split(data []byte) ([]line, error) {
	if len(data) > MaxBytes {
		return nil, &Error{1, 1, "file_too_large", "the file is larger than 256 KiB"}
	}
	if bytes.HasPrefix(data, []byte("\ufeff")) {
		return nil, &Error{1, 1, "bom_unsupported", "the file starts with a byte order mark"}
	}
	var lines []line
	all := strings.Split(string(data), "\n")
	for i, text := range all {
		if i < len(all)-1 {
			text = strings.TrimSuffix(text, "\r")
		}
		l := line{text: text, no: i + 1, indent: len(text) - len(strings.TrimLeft(text, " "))}
		col := 0
		for at, r := range text {
			col++
			switch {
			case r == utf8.RuneError && !strings.HasPrefix(text[at:], "\ufffd"):
				return nil, &Error{l.no, col, "encoding_invalid", "the file is not valid UTF-8"}
			// Two versions of YAML do not agree on which of these end a line.
			case r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029':
				return nil, &Error{l.no, col, "line_break_unsupported", "a line ends with LF or CRLF, and with nothing else"}
			case r < ' ' && r != '\t' || r >= 0x7f && r < 0xa0 || r == '\ufeff' || r == '\ufffe' || r == '\uffff':
				return nil, &Error{l.no, col, "character_unsupported", "the file has a control character"}
			}
		}
		rest := text[l.indent:]
		if strings.HasPrefix(rest, "\t") {
			return nil, &Error{l.no, l.indent + 1, "tab_unsupported", "a line is indented with spaces"}
		}
		if rest == "" || rest[0] == '#' {
			continue
		}
		if l.indent == 0 && (strings.HasPrefix(rest, "---") || strings.HasPrefix(rest, "...")) && (len(rest) == 3 || rest[3] == ' ' || rest[3] == '\t') {
			return nil, &Error{l.no, 1, "document_marker_unsupported", "the file is one document without a marker"}
		}
		lines = append(lines, l)
	}
	return lines, nil
}

func (p *parser) refuse(code, text string) error {
	return &Error{p.no, utf8.RuneCountInString(p.text[:p.pos]) + 1, code, text}
}

func (p *parser) node(kind Kind) *Node {
	return &Node{Kind: kind, Line: p.no, Col: utf8.RuneCountInString(p.text[:p.pos]) + 1}
}

// advance moves to the next line.
func (p *parser) advance() {
	p.line, p.lines = p.lines[0], p.lines[1:]
	p.pos = p.indent
}

// belongs reports whether the next line is one of a collection at indent. A
// deeper line has nothing to belong to there.
func (p *parser) belongs(indent int) (bool, error) {
	if len(p.lines) == 0 || p.lines[0].indent < indent {
		return false, nil
	}
	if next := p.lines[0]; next.indent > indent {
		return false, &Error{next.no, next.indent + 1, "indentation_invalid", "a nested block is indented by two spaces"}
	}
	return true, nil
}

func (p *parser) mapping(indent, depth int) (*Node, error) {
	var n *Node
	seen := make(map[string]bool)
	for {
		if ok, err := p.belongs(indent); err != nil || !ok {
			return n, err
		}
		p.advance()
		if n == nil {
			n = p.node(Mapping)
			if depth > maxDepth {
				return nil, p.refuse("depth_limit", "the file is nested more than 8 deep")
			}
		}
		key, err := p.key(seen, false)
		if err != nil {
			return nil, err
		}
		value, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if value.empty() && len(p.lines) > 0 && p.lines[0].indent == indent+2 {
			if next := p.lines[0].text[indent+2:]; next == "-" || strings.HasPrefix(next, "- ") {
				value, err = p.sequence(indent+2, depth+1)
			} else {
				value, err = p.mapping(indent+2, depth+1)
			}
			if err != nil {
				return nil, err
			}
		}
		n.Members = append(n.Members, Member{key, value})
	}
}

// empty reports whether nothing was written where a value goes.
func (n *Node) empty() bool { return n.Kind == Scalar && n.Style == Plain && n.Text == "" }

func (p *parser) sequence(indent, depth int) (*Node, error) {
	var n *Node
	for {
		if ok, err := p.belongs(indent); err != nil || !ok {
			return n, err
		}
		p.advance()
		if n == nil {
			n = p.node(Sequence)
			if depth > maxDepth {
				return nil, p.refuse("depth_limit", "the file is nested more than 8 deep")
			}
		}
		if rest := p.rest(); rest != "-" && !strings.HasPrefix(rest, "- ") {
			return nil, p.refuse("sequence_item_unsupported", "a list has only items that start with a dash and a space")
		}
		p.pos++
		item, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if item.Kind == Sequence {
			return nil, item.Refuse("sequence_item_unsupported", "an item is a scalar or a mapping between braces on one line")
		}
		n.Items = append(n.Items, item)
	}
}

func (p *parser) rest() string { return p.text[p.pos:] }

// at reports whether the next byte is one of chars.
func (p *parser) at(chars string) bool {
	return p.pos < len(p.text) && strings.IndexByte(chars, p.text[p.pos]) >= 0
}

func (p *parser) spaces() {
	for p.at(" ") {
		p.pos++
	}
}

// ends reports whether the text after the spaces here is the end of the line
// or a comment.
func (p *parser) ends() bool {
	from := p.pos
	p.spaces()
	return p.pos == len(p.text) || p.pos > from && p.at("#")
}

// key reads a key and the colon after it.
func (p *parser) key(seen map[string]bool, flow bool) (*Node, error) {
	rest := p.rest()
	switch {
	case rest == "?" || strings.HasPrefix(rest, "? "):
		return nil, p.refuse("complex_key_unsupported", "a key is one scalar on one line")
	case !flow && (rest == "-" || strings.HasPrefix(rest, "- ")):
		return nil, p.refuse("indentation_invalid", "the items of a list are indented by two spaces more than its member")
	}
	from := p.pos
	key, err := p.scalar(flow)
	if err != nil {
		return nil, err
	}
	p.spaces()
	if !p.at(":") || p.pos+1 < len(p.text) && p.text[p.pos+1] != ' ' {
		return nil, key.Refuse("syntax_invalid", "a member is a key, a colon and a space, and a value")
	}
	if utf8.RuneCountInString(p.text[from:p.pos]) > maxKey {
		return nil, key.Refuse("key_too_long", "a key has at most 1,024 characters")
	}
	p.pos++
	if key.Text == "<<" {
		return nil, key.Refuse("merge_key_unsupported", "merge keys are not read")
	}
	if seen[key.Text] {
		return nil, key.Refuse("duplicate_key", "the mapping has this key twice")
	}
	seen[key.Text] = true
	return key, nil
}

// value reads what stands on the rest of a line of a block. An empty rest is an
// empty plain scalar.
func (p *parser) value(depth int) (*Node, error) {
	if p.ends() {
		return p.node(Scalar), nil
	}
	var n *Node
	var err error
	if p.at("{[") {
		n, err = p.flow(depth, 1)
	} else {
		n, err = p.scalar(false)
	}
	if err != nil {
		return nil, err
	}
	if !p.ends() {
		if n.Kind == Scalar && n.Style == Plain && p.at(":") {
			return nil, n.ambiguous()
		}
		return nil, p.refuse("syntax_invalid", "a value has nothing after it but a comment, which starts with a space and #")
	}
	return n, nil
}

// flow reads a collection between brackets, which ends on its line.
func (p *parser) flow(depth, level int) (*Node, error) {
	kind, end := Sequence, "]"
	if p.at("{") {
		kind, end = Mapping, "}"
	}
	n := p.node(kind)
	if level > maxFlowDepth {
		return nil, p.refuse("flow_depth_limit", "collections between brackets are nested at most 2 deep")
	}
	if depth > maxDepth {
		return nil, p.refuse("depth_limit", "the file is nested more than 8 deep")
	}
	p.pos++
	seen := make(map[string]bool)
	for {
		if p.ends() {
			return nil, n.Refuse("flow_multiline_unsupported", "a collection between brackets ends on its own line")
		}
		if p.at(end) {
			p.pos++
			return n, nil
		}
		var key *Node
		var err error
		if kind == Mapping {
			if key, err = p.key(seen, true); err != nil {
				return nil, err
			}
			if p.ends() {
				return nil, n.Refuse("flow_multiline_unsupported", "a collection between brackets ends on its own line")
			}
		}
		var item *Node
		switch {
		case p.at("{["):
			item, err = p.flow(depth+1, level+1)
		case kind == Mapping && p.at(",}"):
			item = p.node(Scalar)
		default:
			item, err = p.scalar(true)
		}
		if err != nil {
			return nil, err
		}
		if kind == Mapping {
			n.Members = append(n.Members, Member{key, item})
		} else {
			n.Items = append(n.Items, item)
		}
		if p.ends() {
			return nil, n.Refuse("flow_multiline_unsupported", "a collection between brackets ends on its own line")
		}
		if p.at(",") {
			p.pos++
		} else if !p.at(end) {
			return nil, p.refuse("syntax_invalid", "a comma or the closing bracket belongs here")
		}
	}
}

// scalar reads one scalar. It stops after the closing quote, or before the
// spaces that end a plain scalar.
func (p *parser) scalar(flow bool) (*Node, error) {
	n := p.node(Scalar)
	switch {
	case p.at(`"`):
		n.Style = DoubleQuoted
	case p.at("'"):
		n.Style = SingleQuoted
	case p.at("&"):
		return nil, p.refuse("anchor_unsupported", "anchors are not read")
	case p.at("*"):
		return nil, p.refuse("alias_unsupported", "aliases are not read")
	case p.at("!"):
		return nil, p.refuse("tag_unsupported", "tags are not read")
	case p.at("|>"):
		return nil, p.refuse("block_scalar_unsupported", "block scalars are not read")
	default:
		return n, p.plain(n, flow)
	}
	quote := p.text[p.pos]
	var text strings.Builder
	for p.pos++; p.pos < len(p.text); p.pos++ {
		c := p.text[p.pos]
		switch {
		case c == '\\' && quote == '"':
			if p.pos++; !p.at(`"\`) {
				p.pos--
				return nil, p.refuse("escape_unsupported", `between double quotes, only \" and \\ are read`)
			}
			c = p.text[p.pos]
		case c == quote && quote == '\'' && strings.HasPrefix(p.rest(), "''"):
			p.pos++
		case c == quote:
			p.pos++
			n.Text = text.String()
			return n, nil
		}
		text.WriteByte(c)
	}
	return nil, n.Refuse("quote_unclosed", "a quoted scalar ends on its own line")
}

// plain reads up to a comment, a colon that makes a key, and in a flow
// collection up to a bracket or a comma.
func (p *parser) plain(n *Node, flow bool) error {
	from := p.pos
	if p.at("-") && (p.pos+1 == len(p.text) || p.text[p.pos+1] == ' ') || p.at("?:,[]{}#%@`") {
		return n.ambiguous()
	}
	for ; p.pos < len(p.text); p.pos++ {
		switch c := p.text[p.pos]; {
		case c == '\t':
			return p.refuse("tab_unsupported", "outside quotes, only spaces separate text")
		case c == ':' && (p.pos+1 == len(p.text) || p.text[p.pos+1] == ' '):
			n.Text = strings.TrimRight(p.text[from:p.pos], " ")
			return nil
		case c == '#' && p.text[p.pos-1] == ' ':
			// A comment to YAML. Without the space after it, the author
			// can have meant a part of the text.
			if p.pos+1 < len(p.text) && p.text[p.pos+1] != ' ' {
				return n.ambiguous()
			}
			n.Text = strings.TrimRight(p.text[from:p.pos], " ")
			p.pos = from + len(n.Text)
			return nil
		case flow && strings.IndexByte(",]}", c) >= 0:
			n.Text = strings.TrimRight(p.text[from:p.pos], " ")
			return nil
		// Older parsers end a plain scalar at these, or refuse the file.
		case flow && strings.IndexByte("[{:?", c) >= 0:
			return n.ambiguous()
		}
	}
	n.Text = strings.TrimRight(p.text[from:], " ")
	p.pos = from + len(n.Text)
	return nil
}

func (n *Node) ambiguous() error {
	return n.Refuse("scalar_ambiguous", "another reader can take this scalar for something else, so quote it")
}

// At returns the node that a JSON pointer names: the key of a member, or an
// item. Where the document has no such node, it is the closest one above it.
func (n *Node) At(pointer string) *Node {
	at, in := n, n
	for _, name := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		name = strings.NewReplacer("~1", "/", "~0", "~").Replace(name)
		var next *Node
		for _, m := range in.Members {
			if m.Key.Text == name {
				at, next = m.Key, m.Value
			}
		}
		if i, err := strconv.Atoi(name); in.Kind == Sequence && err == nil && i >= 0 && i < len(in.Items) {
			at, next = in.Items[i], in.Items[i]
		}
		if next == nil {
			break
		}
		in = next
	}
	return at
}
