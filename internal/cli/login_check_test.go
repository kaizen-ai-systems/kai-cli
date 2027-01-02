//go:build darwin || linux

package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const checkEndpoint = "https://check.example/base"

// checkOnce runs checkKey against one answer and returns its error text. The
// request must be the only one, and exactly the one that the login may send.
func checkOnce(t *testing.T, answer func(*http.Request) (*http.Response, error)) (bool, string) {
	t.Helper()
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls := 0
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "GET" || req.URL.String() != checkEndpoint+"/v1/akuma/sources" || req.Body != nil ||
			len(req.Header) != 2 || req.Header.Get("Authorization") != "Bearer the-key" || req.Header.Get("Accept") != "application/json" {
			t.Errorf("request %s %s %v", req.Method, req.URL, req.Header)
		}
		if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 15*time.Second || time.Until(deadline) < 14*time.Second {
			t.Errorf("deadline %v", deadline)
		}
		return answer(req)
	})
	mintOnly, err := checkKey(t.Context(), checkEndpoint, "the-key")
	if calls != 1 {
		t.Errorf("%d requests", calls)
	}
	if err == nil {
		return mintOnly, ""
	}
	var failure loginError
	if !errors.As(err, &failure) || failure.exit != 1 || mintOnly {
		t.Errorf("error %#v, mint-only %t", err, mintOnly)
	}
	return false, err.Error()
}

func TestLoginCheckKey(t *testing.T) {
	const (
		owner    = "owner"
		mint     = "mint-only"
		foreign  = checkEndpoint + " did not answer like the Kaizen API. Nothing was saved."
		rejected = "The API at " + checkEndpoint + " did not accept this key. Nothing was saved."
		refused  = "The API at " + checkEndpoint + " refused this key (403). Nothing was saved."
		scope    = `{"error": "canary", "code": "key_scope_insufficient", "request_id": "canary"}`
	)
	unknown := func(class string) string {
		return "Could not check the key with " + checkEndpoint + ": " + class + ". Nothing was saved. Try again, or pipe the key to 'kai auth login --api-key-stdin', which saves without a check."
	}
	padded := func(size int) string { return emptyList + strings.Repeat(" ", size-len(emptyList)) }
	for _, tc := range []struct {
		name   string
		status int
		media  string // "" is application/json, "-" is none, and a line is one header
		body   string
		want   string
	}{
		{"new account", 200, "", emptyList, owner},
		{"one source", 200, "application/json; charset=utf-8", `{"sources":[ {"id":"s","nothing":null} ],"sampleAvailable":true}`, owner},
		{"unknown member", 200, "APPLICATION/JSON", "\n" + `{"later":[null,1],"sources":[]}` + "\n ", owner},
		{"4 MiB", 200, "", padded(4 << 20), owner},

		{"201", 201, "", emptyList, foreign},
		{"202", 202, "", emptyList, foreign},
		{"204", 204, "", emptyList, foreign},
		{"206", 206, "", emptyList, foreign},
		{"304", 304, "", emptyList, foreign},
		{"302", 302, "", emptyList, foreign},
		{"html", 200, "text/html", emptyList, foreign},
		{"no media type", 200, "-", emptyList, foreign},
		{"json by suffix", 200, "application/problem+json", emptyList, foreign},
		{"json and html", 200, "application/json\ntext/html", emptyList, foreign},
		{"html and json", 200, "text/html\napplication/json", emptyList, foreign},
		{"json twice", 200, "application/json\napplication/json", emptyList, foreign},
		{"json and html in one header", 200, "application/json, text/html", emptyList, foreign},
		{"broken UTF-8 in an unknown member", 200, "", `{"sources":[],"later":"` + "\xff" + `"}`, foreign},
		{"broken UTF-8 in a source", 200, "", `{"sources":[{"name":"` + "\xc3\x28" + `"}]}`, foreign},
		{"broken UTF-8 in a name", 200, "", `{"sources":[],"` + "\xed\xa0\x80" + `":1}`, foreign},
		{"other letters in a source", 200, "", `{"sources":[{"name":"Größe 大"}]}`, owner},
		{"two values", 200, "", emptyList + emptyList, foreign},
		{"value and text", 200, "", emptyList + "x", foreign},
		{"cut", 200, "", emptyList[:10], foreign},
		{"empty", 200, "", "", foreign},
		{"null", 200, "", "null", foreign},
		{"array", 200, "", "[]", foreign},
		{"string", 200, "", `"ok"`, foreign},
		{"number", 200, "", "0", foreign},
		{"no sources", 200, "", "{}", foreign},
		{"null sources", 200, "", `{"sources": null}`, foreign},
		{"object sources", 200, "", `{"sources": {}}`, foreign},
		{"string sources", 200, "", `{"sources": "x"}`, foreign},
		{"other case", 200, "", `{"Sources": []}`, foreign},
		{"inner sources", 200, "", `{"data": {"sources": []}}`, foreign},
		{"sources twice", 200, "", `{"sources": [], "sources": []}`, foreign},
		{"number in sources", 200, "", `{"sources": [1]}`, foreign},
		{"null in sources", 200, "", `{"sources": [null]}`, foreign},
		{"array after an object", 200, "", `{"sources": [{}, []]}`, foreign},
		{"4 MiB and a byte", 200, "", padded(4<<20 + 1), foreign},

		{"mint-only", 403, "", scope, mint},
		{"403 with another code", 403, "", `{"code": "forbidden"}`, refused},
		{"403 without a code", 403, "", `{"error": "key_scope_insufficient"}`, refused},
		{"403 with a null code", 403, "", `{"code": null}`, refused},
		{"403 in upper case", 403, "", `{"code": "KEY_SCOPE_INSUFFICIENT"}`, refused},
		{"403 with another name", 403, "", `{"Code": "key_scope_insufficient"}`, refused},
		{"403 html", 403, "text/html", "<html>canary</html>", refused},
		{"403 html with the code", 403, "text/html", scope, refused},
		{"403 json and html", 403, "application/json\ntext/html", scope, refused},
		{"403 html and json", 403, "text/html\napplication/json", scope, refused},
		{"403 json twice", 403, "application/json\napplication/json", scope, refused},
		{"403 broken UTF-8", 403, "", `{"error": "` + "\xff" + `", "code": "key_scope_insufficient"}`, refused},
		{"403 broken UTF-8 in a name", 403, "", `{"` + "\xff" + `": 1, "code": "key_scope_insufficient"}`, refused},
		{"200 with the code", 200, "", scope, foreign},
		{"401 with the code", 401, "", scope, rejected},

		{"401", 401, "", `{"error": "canary"}`, rejected},
		{"400", 400, "", scope, foreign},
		{"404", 404, "", emptyList, foreign},
		{"429", 429, "", "canary", unknown("rate limited")},
		{"500", 500, "", emptyList, unknown("server error")},
		{"503", 503, "text/html", "canary", unknown("server error")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mintOnly, got := checkOnce(t, func(*http.Request) (*http.Response, error) {
				resp, err := response(tc.status, tc.body)
				resp.Header.Set("X-Request-Id", "canary")
				resp.Header.Set("Location", "https://canary.example/")
				if tc.media != "-" {
					for line := range strings.SplitSeq(cmp.Or(tc.media, "application/json"), "\n") {
						resp.Header.Add("Content-Type", line)
					}
				}
				return resp, err
			})
			if got == "" {
				got = map[bool]string{false: owner, true: mint}[mintOnly]
			}
			if got != tc.want || strings.Contains(got, "canary") {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	broken := func(err error) func(*http.Request) (*http.Response, error) {
		return func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(io.MultiReader(strings.NewReader("{"), failingReader{err}))}, nil
		}
	}
	fails := func(err error) func(*http.Request) (*http.Response, error) {
		return func(*http.Request) (*http.Response, error) { return nil, err }
	}
	for name, tc := range map[string]struct {
		answer func(*http.Request) (*http.Response, error)
		want   string
	}{
		"redirect in the real program": {fails(ErrRedirect), foreign},
		"timeout":                      {fails(context.DeadlineExceeded), unknown("timed out")},
		"timeout of the transport":     {fails(&net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}), unknown("timed out")},
		"network":                      {fails(errors.New("canary")), unknown("could not connect")},
		"cut body":                     {broken(io.ErrUnexpectedEOF), unknown("could not connect")},
		"slow body":                    {broken(context.DeadlineExceeded), unknown("timed out")},
	} {
		if _, got := checkOnce(t, tc.answer); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// net/http reads a connection that it keeps also after the answer, and writes
// what it finds to the standard logger, which is stderr by default. The server
// puts a canary behind a complete answer.
func TestLoginCheckKeyBytesAfterTheAnswer(t *testing.T) {
	const canary = "canary"
	for _, answer := range []string{
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 304 Not Modified\r\n\r\n",
		"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
	} {
		t.Run(strings.Fields(answer)[1], func(t *testing.T) {
			var logged bytes.Buffer // no lock: the logger has one, and the connection ends before the read
			old := log.Writer()
			log.SetOutput(&logged)
			defer log.SetOutput(old)
			server, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ended := make(chan error, 1)
			go func() {
				conn, err := server.Accept()
				if err != nil {
					ended <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				in := bufio.NewReader(conn)
				if _, err := http.ReadRequest(in); err != nil {
					ended <- err
					return
				}
				if _, err := io.WriteString(conn, answer+canary+"\r\n"); err != nil {
					ended <- err
					return
				}
				// kai closes the connection, and not before it has logged.
				if _, err := in.ReadByte(); errors.Is(err, os.ErrDeadlineExceeded) {
					ended <- err
					return
				}
				ended <- nil
			}()
			_, err = checkKey(t.Context(), "http://"+server.Addr().String(), "the-key")
			if err == nil || strings.Contains(err.Error(), canary) {
				t.Errorf("error %v", err)
			}
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
			if logged.Len() != 0 {
				t.Errorf("net/http logged %q", &logged)
			}
		})
	}
}

// The network errors of the real transport, each with its own word.
func TestLoginCheckKeyConnections(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	secure, plain := httptest.NewUnstartedServer(handler), httptest.NewServer(handler)
	quiet := log.New(io.Discard, "", 0)
	secure.Config.ErrorLog, plain.Config.ErrorLog = quiet, quiet
	secure.StartTLS()
	defer secure.Close()
	defer plain.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	swap(t, &keyCheckTimeout, 200*time.Millisecond)
	for endpoint, class := range map[string]string{
		secure.URL:                         "TLS error",
		"https" + plain.URL[4:]:            "TLS error",
		"http://" + closed.Addr().String(): "could not connect",
		plain.URL:                          "timed out",
	} {
		_, err := checkKey(t.Context(), endpoint, "the-key")
		if err == nil || !strings.HasPrefix(err.Error(), "Could not check the key with "+endpoint+": "+class+". ") {
			t.Errorf("%s: %v, want %s", endpoint, err, class)
		}
	}
}

// What each answer does to the profile file, through the whole command.
func TestLoginSavesOnlyAfterAnAnswer(t *testing.T) {
	key := issued("mint", "9")
	for _, tc := range []struct {
		status int
		body   string
		says   string
	}{
		{403, `{"error":"canary","code":"key_scope_insufficient"}`, "The key works (mint-only key kz_mint_99999999…). It can mint tenant tokens. Most kai commands need an owner key.\n"},
		{403, `{"error":"canary","code":"other"}`, ""},
		{401, `{"error":"canary"}`, ""},
		{200, `{}`, ""},
		{200, `null`, ""},
		{201, emptyList, ""},
		{302, emptyList, ""},
		{429, `{"error":"canary"}`, ""},
		{500, `{"error":"canary"}`, ""},
	} {
		p := atTerminal(t, key)
		p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(tc.status, tc.body) }
		code := 1
		if tc.says != "" {
			code = 0
		}
		p.runs(code, "login")
		if all := p.diag.String() + p.out.String(); strings.Contains(all, "canary") || strings.Contains(all, key[16:]) || !strings.Contains(all, tc.says) {
			t.Errorf("%d: %s", tc.status, all)
		}
		if len(p.requests) != 1 {
			t.Errorf("%d: requests %q", tc.status, p.requests)
		}
		if tc.says == "" {
			p.savedNothing()
			if strings.Contains(p.diag.String(), "The key works") {
				t.Errorf("%d: %s", tc.status, &p.diag)
			}
		} else if p.saved("default").APIKey != key {
			t.Errorf("%d: nothing was saved", tc.status)
		}
	}
}
