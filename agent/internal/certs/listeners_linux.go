//go:build linux

package certs

import (
	"context"
	"os"
)

func listeners(_ context.Context) []listener {
	var result []listener
	if data, err := os.ReadFile("/proc/net/tcp"); err == nil {
		result = append(result, parseProcNetTCP(data, false)...)
	}
	// Absent entirely when IPv6 is disabled -- not an error.
	if data, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		result = append(result, parseProcNetTCP(data, true)...)
	}
	return result
}
