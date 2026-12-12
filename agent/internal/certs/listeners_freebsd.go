//go:build freebsd

package certs

import (
	"context"
	"os/exec"
	"time"
)

func listeners(parent context.Context) []listener {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "netstat", "-an", "-p", "tcp").Output()
	if err != nil {
		return nil
	}
	return parseBSDNetstat(output)
}
