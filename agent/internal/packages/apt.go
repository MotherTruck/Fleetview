package packages

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"fleetview-agent/internal/model"
)

type APT struct{}

var aptUpgradePattern = regexp.MustCompile(`^([^/]+)/\S+\s+(\S+)\s+(\S+)\s+\[upgradable from:\s*([^\]]+)\]`)

// aptSandboxArgs disables apt's own internal drop to the _apt user for its
// network methods. That drop can fail with "seteuid 42 failed" (and the
// https method dying as a result) depending on the host's own privilege
// restrictions -- this agent already runs the whole apt-get invocation as
// root by design (see fleetview-agent.service), so apt re-sandboxing itself
// down to _apt adds no real containment and isn't worth the failure mode.
var aptSandboxArgs = []string{"-o", "APT::Sandbox::User=root"}

func (APT) Name() string { return "apt" }

func (APT) Installed(ctx context.Context) ([]model.Package, error) {
	output, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n").Output()
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %w", err)
	}
	result := []model.Package{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) >= 3 {
			result = append(result, model.Package{Name: fields[0], Version: fields[1], Architecture: fields[2], Source: "apt"})
		}
	}
	return result, nil
}

func (APT) Updates(ctx context.Context) ([]model.Update, error) {
	updateCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	updateOutput, err := aptGetUpdate(updateCtx)
	if err != nil {
		if updateCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("apt-get update timed out after 5 minutes")
		}
		return nil, aptFailure("apt-get update", updateOutput, err)
	}
	command := exec.CommandContext(ctx, "apt", "list", "--upgradable")
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("apt list --upgradable: %w: %s", err, strings.TrimSpace(string(output)))
	}
	rebootRequired := false
	if _, statErr := os.Stat("/var/run/reboot-required"); statErr == nil {
		rebootRequired = true
	}
	result := []model.Update{}
	for _, line := range strings.Split(string(output), "\n") {
		match := aptUpgradePattern.FindStringSubmatch(strings.TrimSpace(line))
		if len(match) != 5 {
			continue
		}
		security := strings.Contains(strings.ToLower(line), "security")
		securityValue := security
		rebootValue := rebootRequired
		result = append(result, model.Update{
			Package: match[1], InstalledVersion: match[4], AvailableVersion: match[2],
			SecurityUpdate: &securityValue, RebootRequired: &rebootValue,
		})
	}
	return result, nil
}

func (APT) InstallUpdates() (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	updateOutput, updateErr := aptGetUpdate(ctx)
	if updateErr != nil {
		return truncate(string(updateOutput), 1_048_576), exitCode(updateErr), aptFailure("apt-get update", updateOutput, updateErr)
	}
	command := exec.CommandContext(ctx, "apt-get", append(append([]string{"-y"}, append(aptSandboxArgs, aptInstallArgs...)...), "upgrade")...)
	command.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	upgradeOutput, err := command.CombinedOutput()
	output := append(updateOutput, upgradeOutput...)
	err = aptFailure("apt-get upgrade", upgradeOutput, err)
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("update timed out after two hours")
	}
	return truncate(string(output), 1_048_576), exitCode(err), err
}

func (APT) Install(parent context.Context, packageName string) (string, int, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	updateOutput, updateErr := aptGetUpdate(ctx)
	if updateErr != nil {
		return truncate(string(updateOutput), 1_048_576), exitCode(updateErr), aptFailure("apt-get update", updateOutput, updateErr)
	}
	// Options must come before "--": everything after it is read as a
	// package name (apt would try to install packages called "-o").
	command := exec.CommandContext(ctx, "apt-get", aptInstallCommand("install", packageName)...)
	command.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	installOutput, err := command.CombinedOutput()
	output := append(updateOutput, installOutput...)
	err = aptFailure("apt-get install", installOutput, err)
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("install timed out after 30 minutes")
	}
	return truncate(string(output), 1_048_576), exitCode(err), err
}

// aptLockRetryInterval/aptLockRetryLimit: how often and for how long
// aptGetUpdate retries while another apt process (apt-daily,
// unattended-upgrades) holds the package-lists lock. Unlike the dpkg lock,
// that lock has no DPkg::Lock::Timeout-style wait of its own, so without
// this a patch job that happens to start during apt-daily's refresh fails
// straight away with exit 100.
var (
	aptLockRetryInterval = 10 * time.Second
	aptLockRetryLimit    = 10 * time.Minute
)

func aptGetUpdate(ctx context.Context) ([]byte, error) {
	deadline := time.Now().Add(aptLockRetryLimit)
	for {
		output, err := exec.CommandContext(ctx, "apt-get", append([]string{"update"}, aptSandboxArgs...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(output), "Could not get lock") || time.Now().After(deadline) {
			return output, err
		}
		select {
		case <-ctx.Done():
			return output, err
		case <-time.After(aptLockRetryInterval):
		}
	}
}

// aptInstallCommand builds "apt-get -y <options> <verb> -- <packages>",
// keeping every -o option ahead of the "--" separator.
func aptInstallCommand(verb string, packages ...string) []string {
	args := append([]string{"-y"}, aptSandboxArgs...)
	args = append(args, aptInstallArgs...)
	args = append(args, verb, "--")
	return append(args, packages...)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}
