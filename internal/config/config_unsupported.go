//go:build !unix || solaris || aix

package config

import (
	"context"
	"errors"
	"runtime"
)

var errUnsupported = errors.New("kai configuration is unsupported on " + runtime.GOOS + ". Use macOS or Linux")

func Load() (*Config, error) { return nil, errUnsupported }

func (*Config) update(context.Context, string, *Profile, func(fresh *Config, next *Profile) error) error {
	return errUnsupported
}
