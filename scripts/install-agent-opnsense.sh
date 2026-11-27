#!/bin/sh
# Installs the FleetView agent on OPNsense (or bare FreeBSD). Unlike the
# Linux installer, this downloads the prebuilt freebsd-amd64 binary the
# management server already cross-compiles and publishes at build time
# (see server/Dockerfile's agent-build stage and server-rs/src/deployment.rs's
# published_agent_manifest) rather than compiling from source -- OPNsense
# is a locked-down firewall appliance, not somewhere you want a Go
# toolchain installed, and the same approach install-agent.ps1 already
# uses for Windows for the same reason.
#
# Run as root on the OPNsense box itself (its web GUI has no SSH-less
# "run a command" feature, so this is meant to be pasted into the console
# or an SSH session -- the one-line command the dashboard's "Add a new
# device" page generates for FreeBSD devices does exactly that).
set -e

server_url="${1:-}"
enrollment_token="${2:-}"
# One positional slot serves three purposes, exactly like remote-install-
# linux.sh: a pinned CA_SHA256_FINGERPRINT for an https:// server,
# --insecure-tofu to skip pinning on https://, or --allow-plaintext for a
# non-local http:// server. Which one applies is decided below by the
# server_url scheme, same as the Linux installer.
third_arg="${3:-}"
if [ -z "$server_url" ] || [ -z "$enrollment_token" ]; then
	echo "Usage: $0 SERVER_URL ENROLLMENT_TOKEN CA_SHA256_FINGERPRINT" >&2
	echo "       $0 SERVER_URL ENROLLMENT_TOKEN --insecure-tofu      (https://, skip pinning -- not recommended)" >&2
	echo "       $0 SERVER_URL ENROLLMENT_TOKEN --allow-plaintext    (http:// to a non-local address -- not recommended)" >&2
	exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
	echo "Run this installer as root." >&2
	exit 1
fi
server_url="${server_url%/}"
expected_ca_fingerprint=""
allow_plaintext_arg=""
case "$server_url" in
	https://*)
		# A pinned fingerprint is required -- trust-on-first-use alone
		# (fetching /install/ca.crt and trusting whatever comes back) is
		# exactly what an active first-connection attacker defeats: they
		# substitute their own CA and this install trusts it. docs/TLS.md
		# explains how to get the real fingerprint out-of-band.
		# --insecure-tofu is the explicit, deliberate opt-out for when
		# that genuinely isn't practical. Mirrors remote-install-linux.sh.
		if [ -z "$third_arg" ]; then
			echo "SERVER_URL is https:// but no CA_SHA256_FINGERPRINT was given -- refusing to install with only trust-on-first-use. See docs/TLS.md to get the fingerprint, or pass --insecure-tofu to proceed without pinning." >&2
			exit 2
		fi
		if [ "$third_arg" != "--insecure-tofu" ]; then
			# Normalize to bare uppercase hex (strip colons/spaces) so it
			# matches regardless of how the admin copied it -- openssl
			# prints it colon-separated, browsers often show it without.
			expected_ca_fingerprint="$(printf '%s' "$third_arg" | tr -d ':[:space:]' | tr '[:lower:]' '[:upper:]')"
		fi
		;;
	http://*)
		# Mirrors config.Load's own refusal (agent/internal/config/config.go)
		# and remote-install-linux.sh/install-agent.ps1's matching
		# installer-side check -- this script was the one place that
		# never got this check at all, so it installed successfully
		# against plain HTTP and then crash-looped the moment the agent
		# itself started and refused to run. http://<loopback> is
		# exempt, same as the agent's own check.
		plaintext_host="${server_url#http://}"
		plaintext_host="${plaintext_host%%/*}"
		plaintext_host="${plaintext_host%%:*}"
		case "$plaintext_host" in
			127.0.0.1|localhost|::1|\[::1\]) : ;; # loopback, no opt-in needed
			*)
				if [ "$third_arg" != "--allow-plaintext" ]; then
					echo "SERVER_URL ($server_url) is plain HTTP to a non-local address -- this would send the agent's credentials and every job result in clear text. Use an https:// URL instead (see docs/TLS.md), or pass --allow-plaintext to proceed anyway if you understand the risk." >&2
					exit 2
				fi
				allow_plaintext_arg="--allow-plaintext"
				;;
		esac
		;;
esac

install -d -m 700 /usr/local/etc/fleetview-agent /var/db/fleetview-agent

temporary_directory="$(mktemp -d)"
trap 'rm -rf "$temporary_directory"' EXIT

# If this server is reached over HTTPS with a private CA (the project's
# optional Caddy tls profile -- see docs/TLS.md), fetch that CA once over
# an unverified connection (SSL_NO_VERIFY_PEER/SSL_NO_VERIFY_HOSTNAME --
# libfetch's equivalent of curl -k) and use it for everything after,
# rather than leaving TLS unverified for the whole install. A server on
# plain HTTP, or behind a real publicly-trusted certificate, needs none
# of this and ca_file simply stays empty, so every fetch below just uses
# the system's own trust store. Passing CA_SHA256_FINGERPRINT closes the
# TOFU gap exactly like remote-install-linux.sh: the fetched CA is
# verified against a fingerprint the admin already obtained out-of-band
# before anything is trusted.
ca_file=""
is_https=false
case "$server_url" in
	https://*) is_https=true ;;
esac
if [ "$is_https" = true ]; then
	ca_tmp="$temporary_directory/ca.crt.tmp"
	if env SSL_NO_VERIFY_PEER=1 SSL_NO_VERIFY_HOSTNAME=1 fetch -o "$ca_tmp" "${server_url}/install/ca.crt" 2>/dev/null \
			&& [ -s "$ca_tmp" ] && openssl x509 -in "$ca_tmp" -noout 2>/dev/null; then
		if [ -n "$expected_ca_fingerprint" ]; then
			actual_ca_fingerprint="$(openssl x509 -in "$ca_tmp" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//' | tr -d ':[:space:]' | tr '[:lower:]' '[:upper:]')"
			if [ "$actual_ca_fingerprint" != "$expected_ca_fingerprint" ]; then
				echo "CA fingerprint mismatch (expected $expected_ca_fingerprint, got ${actual_ca_fingerprint:-<none>}); refusing to trust it. This means either the pinned fingerprint is wrong, or something on the network path substituted a different CA." >&2
				exit 1
			fi
		fi
		install -m 644 "$ca_tmp" /usr/local/etc/fleetview-agent/ca.crt
		ca_file="/usr/local/etc/fleetview-agent/ca.crt"
	elif [ -n "$expected_ca_fingerprint" ]; then
		echo "Could not fetch a valid CA from ${server_url}/install/ca.crt to verify against the pinned fingerprint; refusing to install without it." >&2
		exit 1
	fi
fi
# From here on, every fetch trusts the pinned CA when there is one
# (SSL_CA_CERT_FILE) and the system's own trust store otherwise -- never
# SSL_NO_VERIFY_PEER again, so a non-TOFU HTTPS server (a real public CA,
# or one already pinned above) is genuinely verified end to end.
fetch_verified() {
	if [ -n "$ca_file" ]; then
		env SSL_CA_CERT_FILE="$ca_file" fetch "$@"
	else
		fetch "$@"
	fi
}

fetch_verified -o "$temporary_directory/manifest.json" "${server_url}/install/agent-version"
# Pulled in two passes rather than one combined pattern: the server
# re-serializes this JSON (deployment.rs's published_agent_manifest parses
# the on-disk manifest and serves it back out as a serde_json::Value),
# which sorts object keys alphabetically -- "path" before "sha256" -- so a
# pattern assuming "sha256" comes immediately after "freebsd_amd64":{ (as
# the file on disk itself happens to have it) stopped matching the moment
# that round trip reordered them, and always reported no FreeBSD build at
# all. Isolating the freebsd_amd64 object's own text first, then searching
# within just that for sha256, works regardless of which field comes first.
freebsd_block="$(sed -n 's/.*"freebsd_amd64":{\([^}]*\)}.*/\1/p' "$temporary_directory/manifest.json")"
expected_sha="$(printf '%s' "$freebsd_block" | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')"
if [ -z "$expected_sha" ]; then
	echo "Server did not publish a FreeBSD agent build (it may be an older FleetView version); refusing to install." >&2
	exit 1
fi

fetch_verified -o "$temporary_directory/fleetview-agent" "${server_url}/install/agent-freebsd-amd64"
actual_sha="$(sha256 -q "$temporary_directory/fleetview-agent")"
if [ "$actual_sha" != "$expected_sha" ]; then
	echo "Agent binary checksum mismatch (expected $expected_sha, got $actual_sha); refusing to install." >&2
	exit 1
fi

install -m 755 "$temporary_directory/fleetview-agent" /usr/local/bin/fleetview-agent
fetch_verified -o /usr/local/etc/rc.d/fleetview-agent "${server_url}/install/agent-freebsd.rc"
chmod 555 /usr/local/etc/rc.d/fleetview-agent
fetch_verified -o /usr/local/sbin/fleetview-agent-uninstall "${server_url}/install/uninstall-agent-opnsense.sh"
chmod 755 /usr/local/sbin/fleetview-agent-uninstall

config_file="$(mktemp)"
trap 'rm -rf "$temporary_directory"; rm -f "$config_file"' EXIT
{
	printf 'FLEETVIEW_SERVER_URL=%s\n' "$server_url"
	printf 'FLEETVIEW_ENROLLMENT_TOKEN=%s\n' "$enrollment_token"
	printf 'FLEETVIEW_STATE_PATH=/var/db/fleetview-agent/state.json\n'
	printf 'FLEETVIEW_SCAN_INTERVAL_SECONDS=900\n'
	printf 'FLEETVIEW_METRICS_INTERVAL_SECONDS=60\n'
	printf 'FLEETVIEW_JOB_POLL_SECONDS=10\n'
	printf 'FLEETVIEW_REQUEST_TIMEOUT_SECONDS=60\n'
	printf 'FLEETVIEW_ALLOW_INSECURE_TLS=false\n'
	if [ -n "$ca_file" ]; then
		printf 'FLEETVIEW_CA_FILE=%s\n' "$ca_file"
	fi
	if [ "$allow_plaintext_arg" = "--allow-plaintext" ]; then
		printf 'FLEETVIEW_ALLOW_PLAINTEXT=true\n'
	fi
} > "$config_file"
install -m 600 "$config_file" /usr/local/etc/fleetview-agent/agent.env

sysrc fleetview_agent_enable=YES >/dev/null
service fleetview-agent start

echo "FleetView agent installed. Check it with: service fleetview-agent status"
