package cli

import (
	"context"
	"errors"
	"fmt"

	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

// openLedger makes the ledger ready before the first request of a run that sends
// a body.
func openLedger() error {
	if err := Ledger.Open(); err != nil {
		return ticketFailure(2, "%v. Nothing was sent.", err)
	}
	return nil
}

// governed sends one request with a body. Its line is in the ledger before the
// request goes. An error that stopped returns is about the ledger: the command
// must end, and the reply, if there is one, is still valid.
func governed[T any](c *command, kind string, send func(context.Context) (T, error)) (T, error) {
	call := &egress.Call{Command: c.name, Kind: kind}
	reply, err := send(egress.With(c.ctx, call))
	c.trip = call.Last()
	if call.Ledger == nil {
		return reply, err
	}
	trip := call.Last()
	switch {
	case trip == nil:
		return reply, ticketFailure(2, "%v. The %s request was not sent.", call.Ledger, kind)
	case trip.Delivery == egress.Replied:
		return reply, ticketFailure(2, "kai sent the %s request, the API answered with HTTP %d, and then kai could not write that down: %v. kai stopped there.", kind, trip.Status, call.Ledger)
	}
	return reply, ticketFailure(2, "kai sent the %s request, got no answer, and then could not write that down: %v. The API may or may not have the request. kai stopped there.", kind, call.Ledger)
}

// stopped returns the ledger failure of a governed request, or nil. No error of
// the SDK is a *ticketError.
func stopped(err error) *ticketError {
	var e *ticketError
	errors.As(err, &e)
	return e
}

// who is how the command names itself.
func (c *command) who() string { return fmt.Sprintf("kai %s", c.name) }
