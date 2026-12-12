// Package certs finds the TLS certificates a device is actually using, so
// the dashboard can flag ones that are expired or about to expire.
//
// Three sources, merged and de-duplicated by fingerprint:
//   - every TCP port the device is listening on, probed with a TLS
//     handshake over loopback (catches whatever is really being served:
//     web UIs, reverse proxies, Docker-published apps, appliance GUIs);
//   - well-known certificate files on disk (Let's Encrypt), which covers
//     certs that are renewed but not yet reloaded by the service using them;
//   - on Windows, the LocalMachine\My certificate store.
//
// Everything here is best-effort inventory: any failure yields fewer
// results, never an error that could fail the surrounding scan.
package certs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Certificate is one distinct certificate found on the device.
type Certificate struct {
	Subject     string   `json:"subject"`
	DNSNames    []string `json:"dns_names,omitempty"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	SelfSigned  bool     `json:"self_signed"`
	Fingerprint string   `json:"fingerprint"`
	Sources     []string `json:"sources"`
}

// refreshInterval bounds how often listening ports are re-probed. Expiry
// dates only matter at day granularity, and every probe of a non-TLS port
// (an HTTP server, say) leaves a "bad request" line in that service's own
// log -- once an hour keeps the data fresh without spamming those logs on
// every 15-minute inventory scan.
const refreshInterval = time.Hour

const (
	maxProbes        = 64
	probeConcurrency = 8
	probeTimeout     = 3 * time.Second
	maxDNSNames      = 10
)

// skipPorts are well-known plaintext (or STARTTLS-first) protocols: a raw
// TLS handshake can never succeed against them, and probing them anyway
// would only add noise to their logs (sshd in particular logs every
// failed banner exchange).
var skipPorts = map[int]bool{
	21: true, 22: true, 23: true, 25: true, 53: true, 80: true, 110: true,
	111: true, 119: true, 135: true, 139: true, 143: true, 445: true,
	587: true, 1883: true, 2049: true, 3306: true, 3389: true, 5353: true,
	5432: true, 5900: true, 6379: true, 9100: true, 11211: true, 27017: true,
}

// certFilePatterns are globs for certificate files commonly kept on disk.
// A pattern that matches nothing (including every one of these on
// Windows) simply contributes no results.
var certFilePatterns = []string{
	"/etc/letsencrypt/live/*/cert.pem",
	"/usr/local/etc/letsencrypt/live/*/cert.pem",
}

var (
	cacheMu   sync.Mutex
	cachedAt  time.Time
	cachedSet []Certificate
)

// Collect returns every distinct certificate found on this device, reusing
// the previous result if it is less than refreshInterval old.
func Collect(ctx context.Context) []Certificate {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if cachedSet != nil && time.Since(cachedAt) < refreshInterval {
		return cachedSet
	}
	found := newCollector()
	probeListeners(ctx, dedupeListeners(listeners(ctx)), found)
	for _, pattern := range certFilePatterns {
		matches, _ := filepath.Glob(pattern)
		for _, path := range matches {
			if cert := readCertFile(path); cert != nil {
				found.add(cert, path)
			}
		}
	}
	for _, entry := range storeCertificates() {
		found.add(entry.cert, entry.source)
	}
	cachedSet = found.result()
	cachedAt = time.Now()
	return cachedSet
}

// listener is one TCP listening socket, already resolved to an address
// this process can dial to reach it.
type listener struct {
	dialHost string
	port     int
}

func probeListeners(ctx context.Context, targets []listener, found *collector) {
	if len(targets) > maxProbes {
		targets = targets[:maxProbes]
	}
	work := make(chan listener)
	var wg sync.WaitGroup
	for i := 0; i < probeConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range work {
				if cert := probe(ctx, target); cert != nil {
					found.add(cert, "tcp/"+strconv.Itoa(target.port))
				}
			}
		}()
	}
	for _, target := range targets {
		select {
		case work <- target:
		case <-ctx.Done():
		}
	}
	close(work)
	wg.Wait()
}

func probe(ctx context.Context, target listener) *x509.Certificate {
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(target.dialHost, strconv.Itoa(target.port)))
	if err != nil {
		return nil
	}
	defer conn.Close()
	// Verification is deliberately off: the point is to read whatever
	// certificate is being served -- including expired, self-signed, or
	// otherwise untrusted ones, which are exactly the ones worth flagging --
	// not to trust it. Nothing is sent over this connection after the
	// handshake. TLS 1.0 is allowed only so certificates on older
	// appliances can still be read.
	client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) // #nosec G402 -- read-only cert inventory, see above
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = client.SetDeadline(deadline)
	}
	if err := client.HandshakeContext(probeCtx); err != nil {
		return nil
	}
	peers := client.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return nil
	}
	return peers[0]
}

func readCertFile(path string) *x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// storeEntry is a certificate found in an OS certificate store.
type storeEntry struct {
	cert   *x509.Certificate
	source string
}

type collector struct {
	mu    sync.Mutex
	byFP  map[string]*Certificate
	order []string
}

func newCollector() *collector {
	return &collector{byFP: map[string]*Certificate{}}
}

func (c *collector) add(cert *x509.Certificate, source string) {
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.byFP[fp]; ok {
		for _, s := range existing.Sources {
			if s == source {
				return
			}
		}
		existing.Sources = append(existing.Sources, source)
		return
	}
	c.byFP[fp] = describe(cert, fp, source)
	c.order = append(c.order, fp)
}

func (c *collector) result() []Certificate {
	result := make([]Certificate, 0, len(c.order))
	for _, fp := range c.order {
		cert := *c.byFP[fp]
		sort.Strings(cert.Sources)
		result = append(result, cert)
	}
	// Soonest expiry first: that's the order anyone looking at this list
	// actually cares about. RFC 3339 UTC strings sort chronologically.
	sort.SliceStable(result, func(i, j int) bool { return result[i].NotAfter < result[j].NotAfter })
	return result
}

func describe(cert *x509.Certificate, fingerprint, source string) *Certificate {
	subject := cert.Subject.CommonName
	if subject == "" && len(cert.DNSNames) > 0 {
		subject = cert.DNSNames[0]
	}
	if subject == "" {
		subject = cert.Subject.String()
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}
	if issuer == "" {
		issuer = cert.Issuer.String()
	}
	names := cert.DNSNames
	if len(names) > maxDNSNames {
		names = names[:maxDNSNames]
	}
	return &Certificate{
		Subject:     subject,
		DNSNames:    names,
		Issuer:      issuer,
		NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339),
		SelfSigned:  isSelfSigned(cert),
		Fingerprint: fingerprint,
		Sources:     []string{source},
	}
}

// isSelfSigned checks the signature against the certificate's own key
// directly. x509's CheckSignatureFrom would refuse here: it requires the
// signer to be marked as a CA, which most self-signed *server*
// certificates (appliance defaults, homemade ones) are not.
func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// dedupeListeners keeps one dial target per port (the same service bound
// on both IPv4 and IPv6 serves the same certificate), preferring IPv4, and
// drops ports in skipPorts.
func dedupeListeners(all []listener) []listener {
	byPort := map[int]listener{}
	for _, l := range all {
		if skipPorts[l.port] || l.port <= 0 {
			continue
		}
		existing, ok := byPort[l.port]
		if !ok || (isIPv6(existing.dialHost) && !isIPv6(l.dialHost)) {
			byPort[l.port] = l
		}
	}
	result := make([]listener, 0, len(byPort))
	for _, l := range byPort {
		result = append(result, l)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].port < result[j].port })
	return result
}

func isIPv6(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

// dialTarget turns a listening socket's bound address into one this
// process can connect to: a wildcard bind is reached over loopback.
func dialTarget(host string, v6 bool) string {
	switch host {
	case "", "*", "0.0.0.0":
		if v6 {
			return "::1"
		}
		return "127.0.0.1"
	case "::":
		return "::1"
	}
	return host
}
