package packages

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func exit100(t *testing.T) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit 100").Run()
	if err == nil {
		t.Fatal("expected exit error")
	}
	return err
}

func TestAptFailureExplainsCommonErrors(t *testing.T) {
	cases := []struct{ output, wantReason, wantHint string }{
		{
			"E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n",
			"Could not get lock /var/lib/dpkg/lock-frontend", "unattended-upgrades",
		},
		{
			"E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.\n",
			"dpkg was interrupted", "sudo dpkg --configure -a",
		},
		{
			"The following packages have unmet dependencies:\n libssl3t64 : Depends: openssl (= 3.0.13-0ubuntu3.5) but 3.0.13-0ubuntu3.4 is to be installed\nE: Unable to correct problems, you have held broken packages.\n",
			"libssl3t64 : Depends: openssl", "approve the related packages too",
		},
		{
			"E: Packages need to be removed but remove is disabled.\n",
			"Packages need to be removed but remove is disabled", "never does",
		},
		{
			"E: Version '1.2.3' for 'hello' was not found\n",
			"Version '1.2.3' for 'hello' was not found", "scan again and re-approve",
		},
		{
			"Setting up nginx-common ...\nConfiguration file '/etc/nginx/nginx.conf'\ndpkg: error processing package nginx-common (--configure):\n end of file on stdin at conffile prompt\nErrors were encountered while processing:\n nginx-common\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n",
			"dpkg: error processing package nginx-common", "modified configuration file",
		},
	}
	for _, tc := range cases {
		err := aptFailure("apt-get install", []byte(tc.output), exit100(t))
		message := err.Error()
		if !strings.Contains(message, tc.wantReason) || !strings.Contains(message, tc.wantHint) {
			t.Errorf("message %q missing %q or %q", message, tc.wantReason, tc.wantHint)
		}
		if exitCode(err) != 100 {
			t.Errorf("exit code lost through wrapping: %d", exitCode(err))
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Error("ExitError not wrapped")
		}
	}
	if aptFailure("x", []byte("E: boom"), nil) != nil {
		t.Error("nil error must stay nil")
	}
}

func TestAptInstallCommandKeepsOptionsBeforeSeparator(t *testing.T) {
	args := aptInstallCommand("install", "hello")
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
		}
		if arg == "-o" && separator >= 0 {
			t.Fatalf("-o option after --: %v", args)
		}
	}
	if separator < 0 || args[separator-1] != "install" || args[len(args)-1] != "hello" {
		t.Fatalf("unexpected argument order: %v", args)
	}
}
