package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func reply(status int, header http.Header, body io.Reader) *http.Response {
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(body)}
}

func post(ctx context.Context, url, body string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	return req
}

func lines(t *testing.T, l *Ledger) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("%q: %v", scanner.Text(), err)
		}
		out = append(out, line)
	}
	return out
}

func newLedger(t *testing.T) *Ledger {
	l := NewLedger(filepath.Join(t.TempDir(), ".kai"))
	t.Cleanup(l.Close)
	return l
}

const api = "https://api.example/secret-base"

func TestLedgerLines(t *testing.T) {
	ledger := newLedger(t)
	const body = `{"canary":"tenant-7"}`
	var got string
	var during int
	rt := New(roundTrip(func(r *http.Request) (*http.Response, error) {
		data, _ := io.ReadAll(r.Body)
		got, during = string(data), len(lines(t, ledger)) // the line is on disk before the request
		return reply(201, nil, strings.NewReader("ok")), nil
	}), ledger)

	sum := sha256.Sum256([]byte(body))
	for i, tc := range []struct{ kind, path, route, hash string }{
		{Schema, "/v1/akuma/schema", "/v1/akuma/schema", hex.EncodeToString(sum[:])},
		{Policy, "/v1/akuma/sources/5b0f6c1e/tenant-policy", "/v1/akuma/sources/{id}/tenant-policy", hex.EncodeToString(sum[:])},
		{Contract, "/v1/akuma/sources/5b0f6c1e/reporting-contract", "/v1/akuma/sources/{id}/reporting-contract", hex.EncodeToString(sum[:])},
		{ContractValidate, "/v1/akuma/sources/5b0f6c1e/reporting-contract/validate", "/v1/akuma/sources/{id}/reporting-contract/validate", hex.EncodeToString(sum[:])},
		{Mint, "/v1/akuma/sources/5b0f6c1e/tenant-tokens", "/v1/akuma/sources/{id}/tenant-tokens", ""},
		{Ask, "/v1/akuma/queries/interactive", "/v1/akuma/queries/interactive", ""},
		{Verify, "/v1/akuma/queries/verify", "/v1/akuma/queries/verify", ""},
		{Schema, "/elsewhere", "other", hex.EncodeToString(sum[:])},
	} {
		call := &Call{Command: "init", Kind: tc.kind}
		resp, err := rt.RoundTrip(post(With(t.Context(), call), api+tc.path, body))
		if err != nil || got != body || during != 2*i+1 {
			t.Fatalf("%s: %v, body %q, %d lines during the request", tc.kind, err, got, during)
		}
		if data, _ := io.ReadAll(resp.Body); string(data) != "ok" {
			t.Errorf("%s: reply %q", tc.kind, data)
		}
		all := lines(t, ledger)
		attempt, outcome := all[2*i], all[2*i+1]
		id, _ := attempt["id"].(string)
		at, err := time.Parse(time.RFC3339, attempt["time"].(string))
		if len(id) != 16 || err != nil || time.Since(at) > time.Minute {
			t.Errorf("%s: id %q, time %v %v", tc.kind, id, at, err)
		}
		delete(attempt, "time")
		want := map[string]any{"event": "attempt", "id": id, "command": "init", "method": "POST", "route": tc.route, "kind": tc.kind, "bodyBytes": float64(len(body))}
		if tc.hash != "" {
			want["sha256"] = tc.hash
		}
		if !reflect.DeepEqual(attempt, want) {
			t.Errorf("attempt %v\nwant %v", attempt, want)
		}
		if want := (map[string]any{"event": "outcome", "id": id, "status": 201.0, "delivery": Replied}); !reflect.DeepEqual(outcome, want) {
			t.Errorf("outcome %v\nwant %v", outcome, want)
		}
		if trip := call.Last(); len(call.Trips) != 1 || trip.ID != id || trip.Status != 201 || trip.BodyBytes != int64(len(body)) || trip.Delivery != Replied || call.Ledger != nil {
			t.Errorf("%s: %+v", tc.kind, call)
		}
	}
	data, _ := os.ReadFile(ledger.Path())
	for _, secret := range []string{"canary", "tenant-7", "secret-base", "5b0f6c1e", "api.example"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("the ledger has %q", secret)
		}
	}
	// On Windows the directory decides who can read a file.
	if info, err := os.Stat(ledger.Path()); err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v %v", info.Mode(), err)
	}
}

// A read and a request of another command leave no line, and the second one works
// where no ledger can be.
func TestNoLedgerLine(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ledger := NewLedger(filepath.Join(blocked, ".kai"))
	sent := 0
	rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
		sent++
		return reply(200, nil, strings.NewReader("")), nil
	}), ledger)
	if _, err := rt.RoundTrip(post(t.Context(), api+"/v1/akuma/sources/x/tenant-policy", "{}")); err != nil || sent != 1 {
		t.Errorf("without a call: %v, sent %d", err, sent)
	}
	call := &Call{Kind: Read}
	if _, err := rt.RoundTrip(httptest.NewRequest("GET", api+"/v1/akuma/sources", nil).WithContext(With(t.Context(), call))); err != nil || sent != 2 || len(call.Trips) != 1 || call.Last().Status != 200 {
		t.Errorf("a read: %v, sent %d, %+v", err, sent, call)
	}
	call = &Call{Kind: Schema}
	_, err := rt.RoundTrip(post(With(t.Context(), call), api+"/v1/akuma/schema", "{}"))
	var failed *LedgerError
	if !errors.As(err, &failed) || sent != 2 || len(call.Trips) != 0 || call.Ledger == nil {
		t.Errorf("a body without a ledger: %v, sent %d, %+v", err, sent, call)
	}
	if err := ledger.Open(); !errors.As(err, &failed) {
		t.Errorf("open: %v", err)
	}
}

func TestLedgerPlace(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink("real", filepath.Join(dir, "link"))
	if err != nil && runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		t.Skip("Windows did not let the test make a symbolic link:", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := NewLedger(filepath.Join(dir, "link")).Open(); err == nil {
		t.Error("the directory is a symbolic link")
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "real", ledgerFile)); err != nil {
		t.Fatal(err)
	}
	if err := NewLedger(filepath.Join(dir, "real")).Open(); err == nil {
		t.Error("the file is a symbolic link")
	}
	if _, err := os.Lstat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("the target of the link was made")
	}
}

// What a server can do after it got a part of a request, over a real connection.
func TestUnknownDelivery(t *testing.T) {
	body := `{"rows":"` + strings.Repeat("x", 4<<20) + `"}`
	serve := func(t *testing.T, handle func(net.Conn)) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				handle(conn)
			}
		}()
		return "http://" + ln.Addr().String()
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + closed.Addr().String()
	closed.Close()
	for name, url := range map[string]string{
		"refused": refused,
		"reset after half": serve(t, func(c net.Conn) {
			io.CopyN(io.Discard, c, int64(len(body)/2))
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}),
		"timeout": serve(t, func(c net.Conn) { io.Copy(io.Discard, c) }),
		"headers that break off": serve(t, func(c net.Conn) {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: appl")
			io.CopyN(io.Discard, c, int64(len(body)/2))
			c.Close()
		}),
	} {
		t.Run(name, func(t *testing.T) {
			ledger := newLedger(t)
			inner := &http.Transport{}
			defer inner.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			call := &Call{Kind: Ask}
			if resp, err := New(inner, ledger).RoundTrip(post(With(ctx, call), url+"/v1/akuma/queries/interactive", body)); err == nil {
				resp.Body.Close()
				t.Fatal("a reply")
			}
			all := lines(t, ledger)
			if trip := call.Last(); trip == nil || trip.Status != 0 || trip.Delivery != Unknown || trip.BodyBytes != int64(len(body)) {
				t.Errorf("%+v", trip)
			}
			if len(all) != 2 || all[0]["bodyBytes"] != float64(len(body)) || all[1]["status"] != 0.0 || all[1]["delivery"] != Unknown || all[0]["sha256"] != nil {
				t.Errorf("%v", all)
			}
		})
	}
}

func TestLedgerFailures(t *testing.T) {
	sent := 0
	ledger := newLedger(t)
	var during func()
	rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
		sent++
		if during != nil {
			during()
		}
		return reply(200, nil, strings.NewReader("kept")), nil
	}), ledger)
	if err := ledger.Open(); err != nil {
		t.Fatal(err)
	}
	// The line of the outcome cannot be written: the request is gone, its reply is
	// still read, and nothing is sent after it, a read included.
	during = func() { ledger.file.Close() }
	call := &Call{Kind: Policy}
	resp, err := rt.RoundTrip(post(With(t.Context(), call), api, "{}"))
	if err != nil || call.Ledger == nil || call.Last().Status != 200 || sent != 1 {
		t.Fatalf("%v %+v", err, call)
	}
	if data, _ := io.ReadAll(resp.Body); string(data) != "kept" {
		t.Errorf("reply %q", data)
	}
	for _, req := range []*http.Request{post(With(t.Context(), &Call{Kind: Policy}), api, "{}"), httptest.NewRequest("GET", api, nil).WithContext(With(t.Context(), &Call{Kind: Read}))} {
		if _, err := rt.RoundTrip(req); err == nil || sent != 1 {
			t.Errorf("%s was sent after a failure: %v", req.Method, err)
		}
	}
	if all := lines(t, ledger); len(all) != 1 || all[0]["event"] != "attempt" {
		t.Errorf("%v", all)
	}
	// The line of the attempt cannot be written: nothing is sent.
	ledger.Close()
	if err := ledger.Open(); err != nil {
		t.Fatal(err)
	}
	ledger.file.Close()
	call = &Call{Kind: Policy}
	if _, err := rt.RoundTrip(post(With(t.Context(), call), api, "{}")); err == nil || call.Ledger == nil || sent != 1 || len(call.Trips) != 0 {
		t.Errorf("sent without a line: %v %+v", err, call)
	}
}

func TestRefuseRedirects(t *testing.T) {
	ledger := newLedger(t)
	for _, status := range []int{300, 301, 302, 303, 304, 307, 308, 399} {
		closed := false
		rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: closer{&closed}}, nil
		}), ledger)
		call := &Call{Kind: Ask}
		_, err := rt.RoundTrip(post(With(t.Context(), call), api, "{}"))
		if !errors.Is(err, ErrRedirect) || !closed || call.Last().Status != status || call.Last().Delivery != Replied {
			t.Errorf("%d: %v %+v", status, err, call)
		}
		if _, err := rt.RoundTrip(post(t.Context(), api, "{}")); !errors.Is(err, ErrRedirect) {
			t.Errorf("%d without a call: %v", status, err)
		}
	}
}

type closer struct{ closed *bool }

func (closer) Read([]byte) (int, error) { return 0, io.EOF }
func (c closer) Close() error           { *c.closed = true; return nil }

func TestVerifyBodies(t *testing.T) {
	broken := errors.New("reset")
	object := func(size int) string { return `{"a":"` + strings.Repeat("x", size-8) + `"}` }
	for name, tc := range map[string]struct {
		kind         string
		status       int
		body         io.Reader
		want         string
		err          error
		errBody      bool
		unique, json bool
	}{
		"400":                  {Verify, 400, strings.NewReader("plain"), "plain", nil, true, false, true},
		"400 of 1 KiB":         {Verify, 400, strings.NewReader(object(1 << 10)), object(1 << 10), nil, true, false, true},
		"400 over 1 KiB":       {Verify, 400, strings.NewReader(object(1<<10 + 1)), object(1<<10 + 1), nil, false, false, true},
		"400 that breaks off":  {Verify, 400, io.MultiReader(strings.NewReader("{}"), failing{broken}), "{}", broken, false, false, true},
		"400 of another kind":  {Ask, 400, strings.NewReader("{}"), "{}", nil, false, false, true},
		"500":                  {Verify, 500, strings.NewReader("{}"), "{}", nil, false, false, true},
		"202":                  {Verify, 202, strings.NewReader("{}"), "{}", nil, false, false, true},
		"200":                  {Verify, 200, strings.NewReader(`{"a":[{"b":1},{"b":1}]}`), `{"a":[{"b":1},{"b":1}]}`, nil, false, true, true},
		"200 of another kind":  {Ask, 200, strings.NewReader("{}"), "{}", nil, false, false, true},
		"200 of 1 MiB":         {Verify, 200, strings.NewReader(object(1 << 20)), object(1 << 20), nil, false, true, true},
		"200 over 1 MiB":       {Verify, 200, strings.NewReader(object(1<<20 + 1)), object(1<<20 + 1), nil, false, false, true},
		"200 that breaks off":  {Verify, 200, io.MultiReader(strings.NewReader("{}"), failing{broken}), "{}", broken, false, false, true},
		"200 with a repeat":    {Verify, 200, strings.NewReader(`{"a":1,"\u0061":2}`), `{"a":1,"\u0061":2}`, nil, false, false, true},
		"200 with a deep one":  {Verify, 200, strings.NewReader(`[{"x":{"a":1,"a":1}}]`), `[{"x":{"a":1,"a":1}}]`, nil, false, false, true},
		"200 with another A":   {Verify, 200, strings.NewReader(`{"a":1,"A":1e999}`), `{"a":1,"A":1e999}`, nil, false, true, true},
		"200 with two values":  {Verify, 200, strings.NewReader(`{} {}`), `{} {}`, nil, false, false, true},
		"200 with half a pair": {Verify, 200, strings.NewReader(`{"a":"\ud800"}`), `{"a":"\ud800"}`, nil, false, false, true},
		"200 not UTF-8":        {Verify, 200, strings.NewReader("{\"a\":\"\xff\"}"), "{\"a\":\"\xff\"}", nil, false, false, true},
	} {
		call := &Call{Kind: tc.kind}
		rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
			return reply(tc.status, http.Header{"Content-Type": {"application/json; charset=utf-8"}, "Retry-After": {"7"}, "X-Request-Id": {"req-1"}}, tc.body), nil
		}), newLedger(t))
		resp, err := rt.RoundTrip(post(With(t.Context(), call), api, "{}"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		trip := call.Last()
		if string(got) != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: the client got %d bytes and %v", name, len(got), err)
		}
		if (trip.ErrBody != nil) != tc.errBody || tc.errBody && string(trip.ErrBody) != tc.want ||
			trip.Unique != tc.unique || (trip.OKBody != nil) != tc.unique || tc.unique && string(trip.OKBody) != tc.want ||
			trip.JSON != tc.json || trip.RetryAfter != "7" || trip.RequestID != "req-1" {
			t.Errorf("%s: %+v", name, trip)
		}
	}
}

// The label of an answer depends on its whole body, so a part of one is never kept.
func TestAskBodies(t *testing.T) {
	broken := errors.New("reset")
	large := `["` + strings.Repeat("x", 3<<20) + `"]`
	for name, tc := range map[string]struct {
		kind   string
		status int
		body   io.Reader
		want   string
		err    error
		kept   bool
	}{
		"200":                 {Ask, 200, strings.NewReader(`{"a":1,"a":2}`), `{"a":1,"a":2}`, nil, true},
		"no JSON":             {Ask, 200, strings.NewReader("<html>"), "<html>", nil, true},
		"empty":               {Ask, 200, strings.NewReader(""), "", nil, true},
		"large":               {Ask, 200, strings.NewReader(large), large, nil, true},
		"202":                 {Ask, 202, strings.NewReader("{}"), "{}", nil, true},
		"400":                 {Ask, 400, strings.NewReader("{}"), "{}", nil, false},
		"500":                 {Ask, 500, strings.NewReader("{}"), "{}", nil, false},
		"200 that breaks off": {Ask, 200, io.MultiReader(strings.NewReader("{}"), failing{broken}), "{}", broken, false},
		"another kind":        {Mint, 200, strings.NewReader("{}"), "{}", nil, false},
		"verify":              {Verify, 200, strings.NewReader("{}"), "{}", nil, false},
	} {
		call, closed := &Call{Kind: tc.kind}, false
		rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: struct {
				io.Reader
				io.Closer
			}{tc.body, closer{&closed}}}, nil
		}), newLedger(t))
		resp, err := rt.RoundTrip(post(With(t.Context(), call), api, "{}"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if trip := call.Last(); string(got) != tc.want || !errors.Is(err, tc.err) || !closed || (trip.Body != nil) != tc.kept || tc.kept && string(trip.Body) != tc.want {
			t.Errorf("%s: the client got %d bytes and %v, kai kept %d, closed %v", name, len(got), err, len(trip.Body), closed)
		}
	}
}

func TestTotals(t *testing.T) {
	ledger := newLedger(t)
	if _, _, err := ledger.Totals(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no ledger: %v", err)
	}
	status := 200
	rt := New(roundTrip(func(*http.Request) (*http.Response, error) {
		if status == 0 {
			return nil, errors.New("gone")
		}
		return reply(status, nil, strings.NewReader("")), nil
	}), ledger)
	send := func(kind, body string, code int) {
		status = code
		rt.RoundTrip(post(With(t.Context(), &Call{Kind: kind}), api, body))
	}
	send(Ask, "12345", 200)
	send(Schema, "123", 201)
	send(Schema, "1234", 0)
	send(Ask, "1", 503)
	// A killed process leaves an attempt without an outcome, and half a line.
	ledger.Close()
	f, err := os.OpenFile(ledger.Path(), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(f, `{"event":"attempt","id":"aaaaaaaaaaaaaaaa","kind":"ask","bodyBytes":100}`+"\n"+`{"event":"att`)
	f.Close()
	send(Policy, "12", 200)
	totals, skipped, err := ledger.Totals()
	if err != nil || skipped != 1 {
		t.Fatalf("%v, %d skipped", err, skipped)
	}
	for i, hashes := range []int{2, 1, 0} {
		if len(totals) != 3 || len(totals[i].SHA256) != hashes {
			t.Fatalf("%+v", totals)
		}
		totals[i].SHA256 = nil
	}
	want := []Total{{Schema, 2, 1, 7, nil}, {Policy, 1, 0, 2, nil}, {Ask, 3, 1, 106, nil}}
	if !reflect.DeepEqual(totals, want) {
		t.Errorf("%+v, want %+v", totals, want)
	}
}
