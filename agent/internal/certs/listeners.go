package certs

import (
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// tcpListen is the kernel's TCP_LISTEN state as printed in /proc/net/tcp.
const tcpListen = "0A"

// parseProcNetTCP parses Linux's /proc/net/tcp or /proc/net/tcp6, read
// directly rather than via `ss`/`netstat`, which minimal installs and
// containers often don't ship.
func parseProcNetTCP(data []byte, v6 bool) []listener {
	var result []listener
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue // column header
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != tcpListen {
			continue
		}
		idx := strings.LastIndex(fields[1], ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.ParseUint(fields[1][idx+1:], 16, 16)
		if err != nil {
			continue
		}
		ip := decodeProcAddr(fields[1][:idx])
		if ip == nil {
			continue
		}
		host := ip.String()
		if ip.IsUnspecified() {
			host = ""
		}
		result = append(result, listener{dialHost: dialTarget(host, v6 && ip.To4() == nil), port: int(port)})
	}
	return result
}

// decodeProcAddr decodes the hex address column of /proc/net/tcp{,6}: the
// address's bytes as one (IPv4) or four (IPv6) 32-bit words, each printed
// in host byte order -- little-endian on every platform this agent ships
// for -- so each 4-byte group is reversed.
func decodeProcAddr(encoded string) net.IP {
	raw, err := hex.DecodeString(encoded)
	if err != nil || (len(raw) != net.IPv4len && len(raw) != net.IPv6len) {
		return nil
	}
	ip := make(net.IP, len(raw))
	for group := 0; group < len(raw); group += 4 {
		for b := 0; b < 4; b++ {
			ip[group+b] = raw[group+3-b]
		}
	}
	return ip
}

// parseBSDNetstat parses FreeBSD's `netstat -an -p tcp`, where the port is
// separated from the address by a final "." (e.g. "*.443", "::1.953").
func parseBSDNetstat(output []byte) []listener {
	var result []listener
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.HasPrefix(fields[0], "tcp") || fields[len(fields)-1] != "LISTEN" {
			continue
		}
		local := fields[3]
		idx := strings.LastIndex(local, ".")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(local[idx+1:])
		if err != nil {
			continue
		}
		host := local[:idx]
		v6 := fields[0] == "tcp6"
		result = append(result, listener{dialHost: dialTarget(host, v6), port: port})
	}
	return result
}

// parseWindowsNetstat parses `netstat -an -p TCP` / `-p TCPv6`. A socket is
// treated as listening when its foreign port is 0, rather than by matching
// the State column, which Windows localizes ("LISTENING", "ABHÖREN", ...).
func parseWindowsNetstat(output []byte) []listener {
	var result []listener
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.EqualFold(fields[0], "TCP") || !strings.HasSuffix(fields[2], ":0") {
			continue
		}
		local := fields[1]
		idx := strings.LastIndex(local, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(local[idx+1:])
		if err != nil {
			continue
		}
		host := local[:idx]
		v6 := strings.HasPrefix(host, "[")
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if zone := strings.Index(host, "%"); zone >= 0 {
			host = host[:zone]
		}
		result = append(result, listener{dialHost: dialTarget(host, v6), port: port})
	}
	return result
}
