//go:build windows

package certs

import (
	"context"
	"os/exec"
	"time"
)

func listeners(parent context.Context) []listener {
	var result []listener
	for _, proto := range []string{"TCP", "TCPv6"} {
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		output, err := exec.CommandContext(ctx, "netstat", "-an", "-p", proto).Output()
		cancel()
		if err == nil {
			result = append(result, parseWindowsNetstat(output)...)
		}
	}
	return result
}
