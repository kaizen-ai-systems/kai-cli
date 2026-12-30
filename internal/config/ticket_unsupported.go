//go:build !unix || solaris || aix

package config

import (
	"context"
	"os"
)

// A dry run needs no saved setup and works everywhere. Every other run fails in
// Load, with errUnsupported.
func LoadTicket(string) (*TicketFile, error) { return nil, os.ErrNotExist }

func SaveTicket(context.Context, string, TicketSetup) (*TicketFile, error) {
	return nil, errUnsupported
}

func RemoveTicket(context.Context, string) error { return errUnsupported }

func (*TicketFile) Trusted() (bool, error) { return false, errUnsupported }

func (*TicketFile) Trust(context.Context) error { return errUnsupported }

func TicketInGit(string) bool { return false }
