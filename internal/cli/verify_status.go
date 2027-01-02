package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// What one call of the verify route proved. The class comes from the bytes of the
// last reply and never from the decoded reply of the SDK: encoding/json takes SQL
// for sql and the last of two equal members, and keeps no presence. Everything
// that is not one of the two exact forms is unresolved. kai verify, which needs
// the next SDK, is the caller.

type verifyClass string

const (
	verified    verifyClass = "verified"
	notVerified verifyClass = "not_verified"
	unresolved  verifyClass = "unresolved"
)

// proofCodes are the abstentions that name a failed proof. A root test compares
// them with the codes of the server.
var proofCodes = []string{"tenant_scope_unproven", "row_bound_unproven", "reporting_contract_unproven", "join_fanout_unproven"}

var serverRequestID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func classifyVerify(trip *egress.Trip, sql string, err error) verifyClass {
	switch {
	case trip == nil:
	case trip.Status == 200 && trip.Unique && err == nil:
		return classifyReply(trip.OKBody, sql)
	case trip.Status == 400 && trip.JSON && trip.ErrBody != nil:
		var api *kaizen.KaizenError
		if errors.As(err, &api) && api.Status == 400 && invalidStatement(trip.ErrBody, trip.RequestID) {
			return notVerified
		}
	}
	return unresolved
}

// exactMembers reads the members of an object by their exact names. It fails when
// another member folds to one of them, which a struct decoder would take for it.
func exactMembers(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil || members == nil {
		return nil, false
	}
	for name := range members {
		if !slices.Contains(names, name) && slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
			return nil, false
		}
	}
	return members, true
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

// classifyReply judges the bytes of a 200, in which no member repeats.
func classifyReply(data []byte, sql string) verifyClass {
	reply, ok := exactMembers(data, "status", "code", "tenantScope", "rowBound", "scopeSummary", "result")
	if !ok {
		return unresolved
	}
	hasResult := reply["result"] != nil && string(reply["result"]) != "null"
	var result map[string]json.RawMessage
	if hasResult {
		if result, ok = exactMembers(reply["result"], "sql", "error"); !ok {
			return unresolved
		}
	}
	status, _ := jsonString(reply["status"])
	code, _ := jsonString(reply["code"])
	got, isText := jsonString(result["sql"])
	switch {
	case status == "completed" && reply["code"] == nil && reply["tenantScope"] != nil && reply["rowBound"] != nil && reply["scopeSummary"] != nil &&
		isText && got == sql && result["error"] == nil:
		return verified
	case status == "abstained" && slices.Contains(proofCodes, code) && reply["tenantScope"] == nil && (!hasResult || isText && got == ""):
		return notVerified
	}
	return unresolved
}

// invalidStatement reports whether a body is exactly the server's refusal of a
// statement that it cannot read: {"error":"sql_validation","request_id":...}.
func invalidStatement(body []byte, requestID string) bool {
	if !json.Valid(body) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	members := make(map[string]string)
	for dec.More() {
		name, err := dec.Token()
		value, err2 := dec.Token()
		key, isName := name.(string)
		text, isText := value.(string)
		if _, repeats := members[key]; err != nil || err2 != nil || !isName || !isText || repeats {
			return false
		}
		members[key] = text
	}
	if _, err := dec.Token(); err != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	id := members["request_id"]
	return len(members) == 2 && members["error"] == "sql_validation" && serverRequestID.MatchString(id) && id == requestID
}

const (
	maxVerifyRetries = 3
	maxVerifyWait    = 120 * time.Second // of one run, in all its retries
)

// verifyRetries sends the cases of one run. A 503 that says when to come back is
// sent again. A 503 that does not, and a 429, are not.
type verifyRetries struct {
	waited time.Duration
	sleep  func(context.Context, time.Duration) error
}

func sleepContext(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// send runs one case and classifies its last attempt.
func (v *verifyRetries) send(ctx context.Context, call *egress.Call, sql string, once func(context.Context) error) (verifyClass, error) {
	for try := 0; ; try++ {
		before := len(call.Trips)
		err := once(egress.With(ctx, call))
		if call.Ledger != nil {
			return unresolved, call.Ledger
		}
		if err := ctx.Err(); err != nil {
			return unresolved, err
		}
		var trip *egress.Trip
		if len(call.Trips) > before {
			trip = call.Last()
		}
		wait, again := retryAfter(trip)
		if !again || try == maxVerifyRetries || v.waited+wait > maxVerifyWait {
			return classifyVerify(trip, sql, err), nil
		}
		v.waited += wait
		if err := v.sleep(ctx, wait); err != nil {
			return unresolved, err
		}
	}
}

var wholeSeconds = regexp.MustCompile(`^[0-9]{1,9}$`)

func retryAfter(trip *egress.Trip) (time.Duration, bool) {
	if trip == nil || trip.Status != 503 || !wholeSeconds.MatchString(trip.RetryAfter) {
		return 0, false
	}
	seconds, _ := strconv.Atoi(trip.RetryAfter)
	return time.Duration(min(max(seconds, 1), 30)) * time.Second, true
}
