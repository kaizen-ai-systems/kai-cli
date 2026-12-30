// Package output handles terminal diagnostics and human-readable query results.
package output

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const passwordKey = `(?:\w*(?:password|passwd)|pass|pwd)`

// MySQL passwords can contain spaces. When a colon precedes whitespace,
// stop at another colon so "failed: user:..." keeps the diagnostic prefix.
// URI passwords may include raw /, @, ? and #, so match through the last @.
var credentials = regexp.MustCompile(`(?i)` +
	`(?:\S+:(?:\S[^\r\n]*?|[^:\r\n]*?)|\S*)@(?:(?:tcp[46]?|unix)[(/]|/)\S*|://\S+@|` +
	`"` + passwordKey + `"\s*:\s*"(?:\\.|[^"\\])*"|` +
	`\b` + passwordKey + `[ \t]*=[ \t]*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|(?:\\.|[^\s])+)|` +
	`\b(?:bearer[ \t]+\S+|kz_\S+|kzt_v1\.\S+)`)

var basicAuth = regexp.MustCompile(`(?i)\bbasic[ \t]+[a-z0-9+/=]+`)

var controls = regexp.MustCompile(`(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x{9d})[^\x07\x1b\n]*(?:\x07|\x1b\\)|[\x00-\x08\x0b-\x1f\x7f-\x{9f}]`)

// Terminal removes escape sequences and control characters except tabs and newlines.
func Terminal(s string) string { return controls.ReplaceAllString(s, "") }

// RedactingWriter buffers incomplete lines so secrets can span writes.
// Flush before waiting for input and at the end of the invocation.
type RedactingWriter struct {
	W       io.Writer
	Secrets []string
	pending strings.Builder
}

const mask = "[REDACTED]"

func redactCredentials(s string) string {
	s = credentials.ReplaceAllString(s, mask)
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

var issuedKey = regexp.MustCompile(`^kz_(?:live|mint)_[0-9a-f]{64}$`)

func KeyPrefix(key string) string {
	if key == "" {
		return "(unset)"
	}
	if !issuedKey.MatchString(key) {
		return "***"
	}
	// The dashboard stores the first 16 ASCII characters of an issued key
	// as its public key_prefix. Other credentials have no known safe prefix.
	return key[:16] + "…"
}

func Query(r *kaizen.AkumaInteractiveQueryResponse) string {
	var b strings.Builder
	result := r.Result
	if len(result.Rows) > 0 {
		cell := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
		var columns []string
		seen := map[string]bool{}
		for _, row := range result.Rows {
			for col := range row {
				if !seen[col] {
					columns = append(columns, col)
					seen[col] = true
				}
			}
		}
		slices.Sort(columns)
		table := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		headers := make([]string, len(columns))
		for i, col := range columns {
			headers[i] = Terminal(cell.Replace(col))
		}
		fmt.Fprintln(table, strings.Join(headers, "\t"))
		for _, row := range result.Rows {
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
	}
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
