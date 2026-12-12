//go:build !linux && !freebsd && !windows

package certs

import "context"

func listeners(_ context.Context) []listener { return nil }
