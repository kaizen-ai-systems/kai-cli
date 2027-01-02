package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"

	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

// ErrRedirect is the error of main's transport for a redirect.
var ErrRedirect = egress.ErrRedirect

// send makes the one request of a scan, and never a second one. It keeps the answer
// only when it is a valid report.
func (s *schemaScan) send() error {
	ctx, cancel := context.WithTimeout(s.ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.plan.Destination, bytes.NewReader(s.plan.Body))
	if err != nil {
		return s.stop(1, "request_failed", "kai could not build the request. Nothing was sent.")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s.sent = true
	resp, err := client.Do(req)
	var body []byte
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			err = ErrRedirect
		} else {
			body, err = io.ReadAll(io.LimitReader(resp.Body, scan.MaxAnswerBytes+1))
		}
	}
	switch {
	case s.ctx.Err() != nil:
		return s.ctx.Err()
	case errors.Is(err, ErrRedirect):
		return s.stop(1, "redirect", "The Kaizen API answered with a redirect, and redirects are not allowed. Nothing was sent again.")
	case err != nil:
		return s.stop(1, "request_failed", "No answer from the Kaizen API: %s. Nothing is claimed about these tables.", noAnswer(err))
	case resp.StatusCode != http.StatusOK:
		code, sentence := scan.Refused(resp.StatusCode, resp.Header.Get("Retry-After"), body)
		return s.stop(1, code, "%s", sentence)
	}
	report, err := scan.ParseAnswer(s.plan, body)
	if err != nil {
		return s.stop(1, "invalid_report", "%s", err)
	}
	s.answer, s.report = body, report
	return nil
}

// noAnswer names the kind of a network error. Its own text can have an address.
func noAnswer(err error) string {
	var host *net.DNSError
	var certificate *tls.CertificateVerificationError
	var wait net.Error
	switch {
	case errors.As(err, &host):
		return "its host name was not found"
	case errors.As(err, &certificate):
		return "its TLS certificate could not be verified"
	case errors.As(err, &wait) && wait.Timeout():
		return "the request took longer than --timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "the answer stopped early"
	}
	return "the connection failed"
}
