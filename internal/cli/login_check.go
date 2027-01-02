package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxKeyAnswer = 4 << 20

var keyCheckTimeout = 15 * time.Second // for the whole exchange

// checkKey asks the API at endpoint about key, with one request. No error is a
// key that works there, and mintOnly says that it can only mint tenant tokens.
// An error is a loginError, and never holds text of the answer.
//
// This is not the SDK's ListSources, which takes {}, null and every status below
// 400 for a list.
func checkKey(ctx context.Context, endpoint, key string) (mintOnly bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, keyCheckTimeout)
	defer cancel()
	var tlsFailed atomic.Bool // a dial can go on after the request has ended
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				tlsFailed.Store(true)
			}
		},
	}), http.MethodGet, endpoint+"/v1/akuma/sources", nil)
	if err != nil {
		return false, notKaizen(endpoint)
	}
	// A connection that is kept for a second request is also read after the answer,
	// and net/http writes what it finds there to the standard logger.
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")

	unknown := func(class words) error {
		return loginFailure(1, "Could not check the key with %s: "+class+". Nothing was saved. Try again, or "+pipeTheKey+", which saves without a check.", endpoint)
	}
	failed := func(err error) error {
		var timeout net.Error
		switch {
		case errors.Is(err, ErrRedirect):
			return notKaizen(endpoint)
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
			return unknown("timed out")
		case tlsFailed.Load():
			return unknown("TLS error")
		}
		return unknown("could not connect")
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false, failed(err)
	}
	defer resp.Body.Close()
	switch status := resp.StatusCode; {
	case status == http.StatusOK, status == http.StatusForbidden:
	case status == http.StatusUnauthorized:
		return false, loginFailure(1, "The API at %s did not accept this key. Nothing was saved.", endpoint)
	case status == http.StatusTooManyRequests:
		return false, unknown("rate limited")
	case status >= 500 && status < 600:
		return false, unknown("server error")
	default:
		return false, notKaizen(endpoint)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyAnswer+1))
	if err != nil {
		return false, failed(err)
	}
	if len(body) > maxKeyAnswer {
		return false, notKaizen(endpoint)
	}
	isJSON := false
	if types := resp.Header.Values("Content-Type"); len(types) == 1 { // Get would take the first of several
		media, _, err := mime.ParseMediaType(types[0])
		isJSON = err == nil && media == "application/json"
	}
	if resp.StatusCode == http.StatusOK {
		if !isJSON || !listsSources(body) {
			return false, notKaizen(endpoint)
		}
		return false, nil
	}
	// The API checks what a key may do after it has accepted the key.
	if !isJSON || !scopeInsufficient(body) {
		return false, loginFailure(1, "The API at %s refused this key (403). Nothing was saved.", endpoint)
	}
	return true, nil
}

func notKaizen(endpoint string) error {
	return loginFailure(1, "%s did not answer like the Kaizen API. Nothing was saved.", endpoint)
}

// listsSources reports whether body is an object whose member sources is an
// array of objects. A new account has an empty one.
func listsSources(body []byte) bool {
	var sources []json.RawMessage
	if json.Unmarshal(member(body, "sources"), &sources) != nil || sources == nil { // null gives nil
		return false
	}
	for _, source := range sources {
		if !bytes.HasPrefix(source, []byte("{")) {
			return false
		}
	}
	return true
}

func scopeInsufficient(body []byte) bool {
	var code string
	return json.Unmarshal(member(body, "code"), &code) == nil && code == "key_scope_insufficient"
}

// member returns the value of the one member called name when body is exactly one
// JSON object, and nil otherwise. It walks the tokens, because decoding into a
// struct matches names without regard to case. json.Valid takes a string with
// broken UTF-8, which no JSON text has.
func member(body []byte, name string) json.RawMessage {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return nil
	}
	var found json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		var value json.RawMessage
		if err != nil || dec.Decode(&value) != nil {
			return nil
		}
		if key == name {
			if found != nil {
				return nil // given twice
			}
			found = value
		}
	}
	return found
}
