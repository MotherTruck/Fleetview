package packages

import (
	"fmt"
	"strings"
)

// aptInstallArgs go on every apt-get call that actually changes packages.
//   - DPkg::Lock::Timeout waits (up to 10 minutes) for another package
//     manager -- usually unattended-upgrades or apt-daily -- to finish,
//     instead of failing straight away with "Could not get lock" (exit 100).
//   - --force-confdef/--force-confold answer dpkg's "configuration file
//     modified" question non-interactively (keep the local file, take the
//     package default only when nothing was changed). Without a terminal,
//     that question otherwise aborts the upgrade with exit 100.
var aptInstallArgs = []string{
	"-o", "DPkg::Lock::Timeout=600",
	"-o", "Dpkg::Options::=--force-confdef",
	"-o", "Dpkg::Options::=--force-confold",
}

// aptHints maps a fragment of apt/dpkg output to a plain-language fix.
// Checked in order; the first match wins.
var aptHints = []struct{ match, hint string }{
	{"could not get lock", "another package manager (often unattended-upgrades) kept the apt lock for over 10 minutes; try again later"},
	{"unable to acquire the dpkg frontend lock", "another package manager (often unattended-upgrades) kept the apt lock for over 10 minutes; try again later"},
	{"dpkg was interrupted", "an earlier package operation was interrupted; run 'sudo dpkg --configure -a' on the device, then scan again"},
	{"remove is disabled", "this upgrade would remove other packages, which approved patching never does; run it manually on the device (e.g. 'sudo apt full-upgrade')"},
	{"held broken packages", "these updates depend on other pending updates; approve the related packages too (or Approve all) and retry"},
	{"unmet dependencies", "these updates depend on other pending updates; approve the related packages too (or Approve all) and retry"},
	{"was not found", "the approved version is no longer offered by the device's repositories; scan again and re-approve"},
	{"no space left on device", "the device is out of disk space; free some space (e.g. 'sudo apt clean') and retry"},
	{"no_pubkey", "a repository's signing key is missing or expired; update that repository's key on the device (the repository is named in the error above)"},
	{"is not signed", "a repository's signing key is missing or expired; update that repository's key on the device (the repository is named in the error above)"},
	{"expkeysig", "a repository's signing key has expired; update that repository's key on the device"},
	{"does not have a release file", "a repository configured on the device no longer exists (or the release is end-of-life); fix or remove it under /etc/apt/sources.list.d"},
	{"is not valid yet", "the device's clock is wrong; fix its time (e.g. enable NTP) and retry"},
	{"temporary failure resolving", "the device couldn't reach its package mirrors (DNS); check its network and retry"},
	{"failed to fetch", "the device couldn't download some packages from its mirrors; check its network/repositories and retry"},
	{"unable to fetch some archives", "the device couldn't download some packages from its mirrors; check its network/repositories and retry"},
	{"conffile prompt", "dpkg stopped to ask about a modified configuration file; run the upgrade manually on the device"},
	{"is not configured yet", "a package was left half-configured; run 'sudo dpkg --configure -a' on the device, then retry"},
	{"sub-process /usr/bin/dpkg returned an error", "dpkg failed while installing a package; see the job output for the package that failed"},
}

// aptFailure turns a failed apt-get run into an error that says why, not
// just "exit status 100": the E:/dpkg error lines from its output plus a
// suggested fix. The original *exec.ExitError stays wrapped, so exitCode()
// still reports the real exit status.
func aptFailure(stage string, output []byte, err error) error {
	if err == nil {
		return nil
	}
	text := string(output)
	var reasons []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		// "E:" errors, dpkg's own errors, and the indented
		// " pkg : Depends: other (= ver) but ..." lines apt prints under
		// "The following packages have unmet dependencies".
		dependency := strings.HasPrefix(raw, " ") && strings.Contains(lower, ": depends:")
		if !(strings.HasPrefix(line, "E: ") || strings.HasPrefix(lower, "dpkg: error") || dependency) {
			continue
		}
		line = strings.TrimSuffix(strings.TrimPrefix(line, "E: "), ".")
		if seen[line] {
			continue
		}
		seen[line] = true
		reasons = append(reasons, line)
		if len(reasons) == 4 {
			break
		}
	}
	lowerText := strings.ToLower(text)
	hint := ""
	for _, candidate := range aptHints {
		if strings.Contains(lowerText, candidate.match) {
			hint = candidate.hint
			break
		}
	}
	message := stage + " failed"
	if len(reasons) > 0 {
		message += ": " + strings.Join(reasons, "; ")
	}
	if hint != "" {
		message += ". Fix: " + hint
	}
	return fmt.Errorf("%s (%w)", message, err)
}
