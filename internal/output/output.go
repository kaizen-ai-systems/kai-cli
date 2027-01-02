// Package output handles terminal diagnostics and human-readable query results.
package output

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const passwordKey = `(?:\w*(?:password|passwd)|pass|pwd)`

// MySQL passwords can contain spaces. When a colon precedes whitespace,
// stop at another colon so "failed: user:..." keeps the diagnostic prefix.
// URI passwords may include raw /, @, ? and #, so match through the last @.
// A complete key is one wherever it stands, also inside a longer word.
var credentials = regexp.MustCompile(`(?i)` +
	`(?:\S+:(?:\S[^\r\n]*?|[^:\r\n]*?)|\S*)@(?:(?:tcp[46]?|unix)[(/]|/)\S*|://\S+@|` + namedSecret)

const namedSecret = `"` + passwordKey + `"\s*:\s*"(?:\\.|[^"\\])*"|` +
	`\b` + passwordKey + `[ \t]*=[ \t]*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|(?:\\.|[^\s])+)|` +
	`\b(?:bearer[ \t]+\S+|kz_\S+|kzt_v1\.\S+)|kz_(?:live|mint)_[0-9a-f]{64}\S*`

// In an http URL the user information ends before the path, so a later @ is part
// of an ordinary name, as in /@team.
var (
	httpURL         = regexp.MustCompile(`(?i)^https?://`)
	httpCredentials = regexp.MustCompile(`(?i)://[^\s/?#]+@|` + namedSecret)
)

// What MaskCredentials takes for a key inside a longer word, complete or not.
// After a letter or a digit it needs its kind, because there kz_ can be the end of
// an ordinary name, as in workz_123.
var embeddedKey = regexp.MustCompile(`(?i)(\b|_)kz_\S+|(?:kz_(?:live|mint|test)_|kzt_v1\.)\S+`)

var basicAuth = regexp.MustCompile(`(?i)\bbasic[ \t]+[a-z0-9+/=]+`)

var controls = regexp.MustCompile(`(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x{9d})[^\x07\x1b\n]*(?:\x07|\x1b\\)|[\x00-\x08\x0b-\x1f\x7f-\x{9f}]`)

// Terminal removes escape sequences and control characters except tabs and newlines.
func Terminal(s string) string { return controls.ReplaceAllString(s, "") }

// Line makes one line of s: Terminal, and then a space for every tab and line break.
func Line(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return ' '
		}
		return r
	}, Terminal(s))
}

// Wrap breaks each line of s at spaces, so that it has at most width characters
// with the indent in front of it. It cuts a word that does not fit, and changes no
// other character.
func Wrap(s string, indent, width int) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		rest := []rune(line)
		for len(rest) > width-indent {
			room := width - indent
			cut := room
			for cut > 0 && rest[cut] != ' ' {
				cut--
			}
			next := cut + 1
			if cut == 0 {
				cut, next = room, room
			}
			lines = append(lines, strings.Repeat(" ", indent)+string(rest[:cut]))
			rest = rest[next:]
		}
		lines = append(lines, strings.Repeat(" ", indent)+string(rest))
	}
	return strings.Join(lines, "\n")
}

var statement = regexp.MustCompile(`^[\n -~]+$`)

// SQLBlock is Wrap for a statement. It refuses anything but printable ASCII and
// line feeds.
func SQLBlock(sql string, indent, width int) (string, error) {
	if !statement.MatchString(sql) {
		return "", errors.New("the statement has characters that kai does not print")
	}
	return Wrap(sql, indent, width), nil
}

// RedactingWriter buffers incomplete lines so secrets can span writes.
// Flush before waiting for input and at the end of the invocation.
type RedactingWriter struct {
	W       io.Writer
	Secrets []string
	pending strings.Builder
}

const mask = "[REDACTED]"

func redactCredentials(s string) string { return redact(credentials, s) }

// MaskCredentials gives the form in which one value of the configuration is
// shown, such as an endpoint, a profile name or a path. It masks what has the form
// of a credential and depends on nothing but s. A value that is shown before and
// after a secret was typed is the same both times, so it tells nothing about it.
func MaskCredentials(s string) string {
	s = Terminal(s)
	pattern := credentials
	if httpURL.MatchString(s) {
		pattern = httpCredentials
	}
	// Whole credentials first. embeddedKey matches to the next white space, so a
	// key in a password would take the @ or the quote that ends the password.
	return embeddedKey.ReplaceAllString(redact(pattern, s), "${1}"+mask)
}

func redact(pattern *regexp.Regexp, s string) string {
	s = pattern.ReplaceAllString(s, mask)
	return basicAuth.ReplaceAllStringFunc(s, func(match string) string {
		token := strings.TrimLeft(match[len("Basic"):], " \t")
		encoding := base64.StdEncoding
		if !strings.HasSuffix(token, "=") {
			encoding = base64.RawStdEncoding
		}
		if decoded, err := encoding.DecodeString(token); err == nil && bytes.ContainsRune(decoded, ':') {
			return mask
		}
		return match
	})
}

func (w *RedactingWriter) Redact(s string) string {
	// Match whole credentials even if a configured key is a prefix of one.
	// Apply the same transformation to DSNs to remove their remaining text.
	s = redactCredentials(s)
	for _, secret := range w.Secrets {
		cleaned := redactCredentials(secret)
		if cleaned == mask {
			// Known secrets must also be hidden without a word boundary.
			cleaned = secret
		}
		if cleaned != "" {
			s = strings.ReplaceAll(s, cleaned, mask)
		}
	}
	return s
}

// Changes counts the places where Write would show something other than s.
func (w *RedactingWriter) Changes(s string) int {
	clean := Terminal(s)
	shown := w.Redact(clean)
	if shown == s {
		return 0
	}
	return max(1, len(controls.FindAllStringIndex(s, -1))+strings.Count(shown, mask)-strings.Count(clean, mask))
}

func (w *RedactingWriter) Write(p []byte) (int, error) {
	end := bytes.LastIndexByte(p, '\n') + 1
	if end > 0 {
		w.pending.Write(p[:end])
		if err := w.Flush(); err != nil {
			return 0, err
		}
	}
	w.pending.Write(p[end:])
	return len(p), nil
}

func (w *RedactingWriter) Flush() error {
	if w.pending.Len() == 0 {
		return nil
	}
	s := w.pending.String()
	w.pending.Reset()
	_, err := io.WriteString(w.W, w.Redact(Terminal(s)))
	return err
}

// Plain writes text that Write would damage: to Write, the public prefix of a
// key looks like a key. s holds only fixed text of kai and the result of
// KeyPrefix. Every other value that stands between such texts goes to Value.
func (w *RedactingWriter) Plain(s string) error { return w.write(Terminal(s)) }

// Value writes one value of the configuration as MaskCredentials shows it. Unlike
// Write, it does not look at Secrets. One of them can be a word from a wrong
// paste, and the gaps that Write makes in a well-known value would show that word.
func (w *RedactingWriter) Value(s string) error { return w.write(MaskCredentials(s)) }

// write keeps the order of what was written before.
func (w *RedactingWriter) write(s string) error {
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w.W, s)
	return err
}

// The errors that a terminal or a file system gives. Package syscall has a text
// for each and no name.
var errnoNames = map[syscall.Errno]string{
	syscall.EACCES: "EACCES", syscall.EBADF: "EBADF", syscall.EDQUOT: "EDQUOT", syscall.EINTR: "EINTR",
	syscall.EINVAL: "EINVAL", syscall.EIO: "EIO", syscall.ENODEV: "ENODEV", syscall.ENOSPC: "ENOSPC",
	syscall.ENOTTY: "ENOTTY", syscall.ENXIO: "ENXIO", syscall.EPERM: "EPERM", syscall.EROFS: "EROFS",
}

// ErrnoName gives the name of the system error in err.
func ErrnoName(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "unknown error"
	}
	if name, ok := errnoNames[errno]; ok {
		return name
	}
	return fmt.Sprintf("errno %d", int(errno))
}

var issuedKey = regexp.MustCompile(`^kz_(?:live|mint)_[0-9a-f]{64}$`)

// IsIssuedKey reports whether key has the form of a key that the API issues.
func IsIssuedKey(key string) bool { return issuedKey.MatchString(key) }

func KeyPrefix(key string) string {
	if key == "" {
		return "(unset)"
	}
	if !IsIssuedKey(key) {
		return "***"
	}
	// The dashboard stores the first 16 ASCII characters of an issued key
	// as its public key_prefix. Other credentials have no known safe prefix.
	return key[:16] + "…"
}

// Rows is a table of the rows with its columns in byte order, or empty.
func Rows(rows []map[string]any) string {
	if len(rows) == 0 {
		return ""
	}
	cell := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
	var columns []string
	seen := map[string]bool{}
	for _, row := range rows {
		for col := range row {
			if !seen[col] {
				columns = append(columns, col)
				seen[col] = true
			}
		}
	}
	slices.Sort(columns)
	var b strings.Builder
	table := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	headers := make([]string, len(columns))
	for i, col := range columns {
		headers[i] = Terminal(cell.Replace(col))
	}
	fmt.Fprintln(table, strings.Join(headers, "\t"))
	for _, row := range rows {
		cells := make([]string, len(columns))
		for i, col := range columns {
			if row[col] == nil {
				cells[i] = "NULL"
			} else {
				cells[i] = Terminal(cell.Replace(fmt.Sprint(row[col])))
			}
		}
		fmt.Fprintln(table, strings.Join(cells, "\t"))
	}
	table.Flush()
	return b.String()
}

func Query(r *kaizen.AkumaInteractiveQueryResponse) string {
	var b strings.Builder
	result := r.Result
	b.WriteString(Rows(result.Rows))
	fmt.Fprintf(&b, "SQL: %s\n", result.SQL)
	if result.Explanation != "" {
		fmt.Fprintln(&b, result.Explanation)
	}
	for _, w := range result.Warnings {
		fmt.Fprintln(&b, "Warning:", w)
	}
	for _, m := range r.ConfirmedSemantics {
		fmt.Fprintf(&b, "Confirmed meaning: %s.%s.%s (v%d, %s, %s)\n", m.SourceSchema, m.SourceTable, m.SourceColumn, m.Version, m.ProofKind, m.ID)
	}
	for _, d := range r.DriftedSemantics {
		fmt.Fprintln(&b, "Meaning not used:", d.Reason)
	}
	if s := r.TenantScope; s != nil {
		fmt.Fprintf(&b, "Tenant scope: verified=%t mode=%s scopedTables=%d sharedReferenceTables=%d rlsArmed=%t checker=%s\n", s.Verified, s.Mode, s.ScopedTables, s.SharedReferenceTables, s.RLSArmed, s.Checker)
	}
	return Terminal(b.String())
}
