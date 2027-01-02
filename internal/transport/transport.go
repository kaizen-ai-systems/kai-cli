// Package transport observes the requests of kai and keeps the ledger of what it
// offered to a connection. It sends nothing itself.
//
// Invariants:
//
//   - A redirect is refused for every request, before a client can send a
//     credential or a body again.
//   - A request without a *Call gets that refusal and nothing else: no ledger
//     line, and no new way to fail.
//   - With a *Call, a request that has a body is an attempt. Its line is on disk
//     before the request reaches the connection, or the request is not sent.
//   - A Trip says what was seen. Without a response nothing is known about the
//     request: the server can hold all of it, a part of it or none.
//   - No body is written to the ledger. The hash is written only for the kinds
//     whose body holds no tenant ID, question or SQL, which a hash could reveal.
package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// The kinds of a Call. Read is a request without a body, which the ledger does
// not have.
const (
	Read             = "read"
	Schema           = "schema"
	Policy           = "policy"
	Contract         = "contract"
	ContractValidate = "contract_validate"
	Mint             = "mint"
	Ask              = "ask"
	Verify           = "verify"
)

func hashed(kind string) bool {
	return kind == Schema || kind == Policy || kind == Contract || kind == ContractValidate
}

const (
	Replied = "replied"
	Unknown = "unknown"

	maxErrBody = 1 << 10
	maxOKBody  = 1 << 20
)

// ErrRedirect is the error for every 3xx.
var ErrRedirect = errors.New("redirects are not allowed")

// Trip is one attempt: one call of RoundTrip.
type Trip struct {
	ID         string // random, 16 hex digits
	Status     int    // of the response that the inner transport returned, or 0
	JSON       bool   // the media type of the reply was application/json
	RetryAfter string // the header as received
	RequestID  string // the X-Request-ID header of the reply
	ErrBody    []byte // the body of a 400 to a verify call when it has at most 1 KiB, else nil
	Unique     bool   // a 200 to a verify call: one JSON value that reads in one way only
	OKBody     []byte // the bytes of that 200 when Unique is true, else nil
	Body       []byte // the whole body of a reply below 300 to an ask call, else nil
	BodyBytes  int64  // the length of the request body that was offered
	Delivery   string // Replied when a response was returned, else Unknown
}

// Call is one call of the SDK by a command. RoundTrip appends to Trips.
type Call struct {
	Command, Kind string
	Trips         []Trip
	// Ledger is why a line of this call could not be written.
	Ledger error
}

// Last returns the last attempt, or nil.
func (c *Call) Last() *Trip {
	if len(c.Trips) == 0 {
		return nil
	}
	return &c.Trips[len(c.Trips)-1]
}

type callKey struct{}

// With returns a context whose requests belong to c.
func With(ctx context.Context, c *Call) context.Context { return context.WithValue(ctx, callKey{}, c) }

// New wraps the transport that every request of the process uses.
func New(next http.RoundTripper, ledger *Ledger) http.RoundTripper {
	return roundTripper((&recorder{next, ledger}).send)
}

// roundTripper is a transport that is one function. recorder has no RoundTrip of
// its own, because CodeQL reads every program of the repository as one: to it, a
// call of any http.RoundTripper can reach each type with that method. A request
// of another program, with a credential in its URL, then seems to be hashed here.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type recorder struct {
	next   http.RoundTripper
	ledger *Ledger
}

// send is the RoundTrip of the transport that New returns.
func (r *recorder) send(req *http.Request) (*http.Response, error) {
	call, _ := req.Context().Value(callKey{}).(*Call)
	if call == nil {
		resp, err := r.next.RoundTrip(req)
		return noRedirect(resp, err)
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	trip := Trip{ID: newID(), BodyBytes: int64(len(body)), Delivery: Unknown}
	if len(body) > 0 {
		line := attempt{Event: "attempt", ID: trip.ID, Command: call.Command, Method: req.Method, Route: route(req.URL.Path), Kind: call.Kind, BodyBytes: trip.BodyBytes}
		if hashed(call.Kind) {
			sum := sha256.Sum256(body)
			line.SHA256 = hex.EncodeToString(sum[:])
		}
		if err := r.ledger.attempt(line); err != nil {
			call.Ledger = err
			return nil, err
		}
	} else if err := r.ledger.stopped(); err != nil {
		return nil, err
	}

	resp, err := r.next.RoundTrip(req)
	if resp != nil && err == nil {
		mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		trip.Status, trip.Delivery, trip.JSON = resp.StatusCode, Replied, mediaType == "application/json"
		trip.RetryAfter, trip.RequestID = resp.Header.Get("Retry-After"), resp.Header.Get("X-Request-ID")
		trip.keep(resp, call.Kind)
	}
	call.Trips = append(call.Trips, trip)
	if len(body) > 0 {
		// The request is gone. The command reports the outcome and stops.
		if err := r.ledger.outcome(outcome{"outcome", trip.ID, trip.Status, trip.Delivery}); err != nil {
			call.Ledger = err
		}
	}
	return noRedirect(resp, err)
}

func noRedirect(resp *http.Response, err error) (*http.Response, error) {
	if err == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if resp.Body != nil {
			resp.Body.Close()
		}
		return nil, ErrRedirect
	}
	return resp, err
}

// keep reads the body that decides the class of a verify call or the label of an
// answer, and leaves the response with a body that gives the same bytes and the same
// error. The body of an answer has no limit, because the SDK reads all of it too.
func (t *Trip) keep(resp *http.Response, kind string) {
	limit := int64(0)
	switch {
	case kind == Ask && resp.StatusCode < 300:
		limit = math.MaxInt64 - 1
	case kind == Verify && resp.StatusCode == http.StatusOK:
		limit = maxOKBody
	case kind == Verify && resp.StatusCode == http.StatusBadRequest:
		limit = maxErrBody
	default:
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	rest := io.Reader(resp.Body)
	if err != nil {
		rest = failing{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(data), rest), resp.Body}
	switch {
	case err != nil || int64(len(data)) > limit:
	case kind == Ask:
		t.Body = data
	case resp.StatusCode == http.StatusBadRequest:
		t.ErrBody = data
	case strictjson.Unique(data):
		t.Unique, t.OKBody = true, data
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func newID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
