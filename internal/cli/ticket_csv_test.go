//go:build unix && !solaris && !aix

package cli

import (
	"math"
	"strings"
	"testing"
	"time"
)

// Each case compares bytes. encoding/csv would rewrite CRLF and skip blank
// lines, so reading the file back could pass a wrong one.
func TestCSVFile(t *testing.T) {
	zone := time.FixedZone("", 2*3600)
	row := func(values ...any) map[string]any {
		out := make(map[string]any)
		for i, v := range values {
			out[string(rune('a'+i))] = v
		}
		return out
	}
	for name, tc := range map[string]struct {
		rows  []map[string]any
		raw   bool
		want  string
		notes csvNotes
	}{
		"none":            {nil, false, "", csvNotes{}},
		"plain":           {[]map[string]any{row("x", int64(1))}, false, "a,b\nx,1\n", csvNotes{}},
		"comma and quote": {[]map[string]any{row(`a,b`, `a"b`)}, false, "a,b\n\"a,b\",\"a\"\"b\"\n", csvNotes{}},
		"line breaks":     {[]map[string]any{row("a\nb", "a\r\nb"), row("a\rb", "z")}, false, "a,b\n\"a\nb\",\"a\r\nb\"\n\"a\rb\",z\n", csvNotes{}},
		"spaces":          {[]map[string]any{row(" a", "a\t"), row("a b", "")}, false, "a,b\n\" a\",\"a\t\"\na b,\"\"\n", csvNotes{}},
		"null and empty":  {[]map[string]any{row("a", nil), row("a", ""), row(nil, nil)}, false, "a,b\na,\na,\"\"\n,\n", csvNotes{}},
		"one column":      {[]map[string]any{row(nil), row(""), row("x")}, false, "a\n\"\"\n\"\"\nx\n", csvNotes{nulls: 1}},
		"types": {[]map[string]any{row(int64(9007199254740993), "12345678901234567890.10", 0.1, 1e21, true, time.Date(2026, 1, 2, 3, 4, 5, 600, zone))}, false,
			"a,b,c,d,e,f\n9007199254740993,12345678901234567890.10,0.1,1000000000000000000000,true,2026-01-02T03:04:05.0000006+02:00\n", csvNotes{}},
		// lib/pq gives a real as a float64, and the MySQL driver a FLOAT as a float32.
		"float32": {[]map[string]any{row(float32(1234567), float32(0.1), float32(1e21), float32(16777216), float32(-2.5), float32(0)), row(float32(1e-7), float32(math.MaxFloat32), 0.1, 1e21, nil, "")}, false,
			"a,b,c,d,e,f\n1234567,0.1,1000000000000000000000,16777216,-2.5,0\n0.0000001,340282350000000000000000000000000000000,0.1,1000000000000000000000,,\"\"\n", csvNotes{}},
		"binary":   {[]map[string]any{row([]byte{0, 0xff}, []byte("ok"))}, false, "a,b\n\\x00ff,\\x6f6b\n", csvNotes{binary: 2}},
		"negative": {[]map[string]any{row(int64(-1), -2.5)}, false, "a,b\n-1,-2.5\n", csvNotes{}},
		"header":   {[]map[string]any{{"=x": "1", "@y": "2"}}, false, "\"'=x\",\"'@y\"\n1,2\n", csvNotes{guarded: 2}},
	} {
		if got, notes := csvFile(tc.rows, tc.raw); got != tc.want || notes != tc.notes {
			t.Errorf("%s: %q %+v, want %q", name, got, notes, tc.want)
		}
	}
	for _, cell := range []string{"=1+1", "+x", "-x", "@x", "\tx", "\rx", "\nx", "\uff1dx", "\uff0bx", "\uff0dx", "\uff20x", "-", "+1 2", "-1-1", "=1", "+", "1\n"[:0] + "-0x1"} {
		got, notes := csvFile([]map[string]any{row(cell, "z")}, false)
		if want := "a,b\n\"'" + cell + "\",z\n"; got != want || notes.guarded != 1 {
			t.Errorf("%q: %q %+v", cell, got, notes)
		}
		if got, notes := csvFile([]map[string]any{row(cell, "z")}, true); strings.Contains(got, "'") || notes.guarded != 0 {
			t.Errorf("%q raw: %q", cell, got)
		}
	}
	for _, cell := range []string{"-5.20", "+3", "1e5", "-.5", "+1.", "-1E-7", "x=1", "'=1"} {
		if got, notes := csvFile([]map[string]any{row(cell, "z")}, false); got != "a,b\n"+cell+",z\n" || notes.guarded != 0 {
			t.Errorf("%q: %q", cell, got)
		}
	}
	// Column order does not depend on the map.
	for range 50 {
		if got, _ := csvFile([]map[string]any{{"b": "2", "a": "1", "C": "3", "_": "4"}}, false); got != "C,_,a,b\n3,4,1,2\n" {
			t.Fatal(got)
		}
	}
}

func TestTicketSlug(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"active seats by team, monthly, 2026", "org_4f1c9e"}: "active-seats-by-team-monthly-2026-org_4f1c9e",
		{"  ??? ", "a/b.c"}: "ticket-a-b-c",
		{strings.Repeat("x", 60), strings.Repeat("y", 40)}: strings.Repeat("x", 48) + "-" + strings.Repeat("y", 32),
		{"Umsatz \u00fcber 2026", "\u00e9"}:                "umsatz-ber-2026---",
		{"../../etc/passwd", ".."}:                         "etc-passwd---",
	} {
		if got := ticketSlug(in[0], in[1]); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}
