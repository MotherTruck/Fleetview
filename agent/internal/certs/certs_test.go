package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestParseProcNetTCP(t *testing.T) {
	// Real /proc/net/tcp lines: 127.0.0.1:46645, 0.0.0.0:2024 (LISTEN), and
	// an ESTABLISHED socket that must be ignored.
	data := []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:B635 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 46 2 0000000011759918 100 0 0 10 0
   2: 00000000:07E8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3282 1 000000009b66b2d2 100 0 0 10 0
   3: 0100007F:07E8 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 3283 1 000000009b66b2d2 100 0 0 10 0
`)
	got := parseProcNetTCP(data, false)
	want := []listener{{dialHost: "127.0.0.1", port: 46645}, {dialHost: "127.0.0.1", port: 2024}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseProcNetTCP6(t *testing.T) {
	// [::]:443 (wildcard, reached over ::1) and [::1]:8443.
	data := []byte(`  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
`)
	got := parseProcNetTCP(data, true)
	want := []listener{{dialHost: "::1", port: 443}, {dialHost: "::1", port: 8443}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseBSDNetstat(t *testing.T) {
	output := []byte(`Active Internet connections (including servers)
Proto Recv-Q Send-Q Local Address          Foreign Address        (state)
tcp4       0      0 *.443                  *.*                    LISTEN
tcp6       0      0 *.443                  *.*                    LISTEN
tcp4       0      0 192.168.1.1.8443       *.*                    LISTEN
tcp6       0      0 ::1.953                *.*                    LISTEN
tcp4       0      0 192.168.1.1.443        192.168.1.50.51000     ESTABLISHED
`)
	got := parseBSDNetstat(output)
	want := []listener{
		{dialHost: "127.0.0.1", port: 443},
		{dialHost: "::1", port: 443},
		{dialHost: "192.168.1.1", port: 8443},
		{dialHost: "::1", port: 953},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseWindowsNetstatIgnoresLocalizedState(t *testing.T) {
	// German-localized State column: listening must be detected from the
	// foreign port, not the word "LISTENING".
	output := []byte(`
Aktive Verbindungen

  Proto  Lokale Adresse         Remoteadresse          Status
  TCP    0.0.0.0:443            0.0.0.0:0              ABHÖREN
  TCP    [::]:5986              [::]:0                 ABHÖREN
  TCP    192.168.1.5:3389       0.0.0.0:0              ABHÖREN
  TCP    192.168.1.5:50000      20.1.2.3:443           HERGESTELLT
`)
	got := parseWindowsNetstat(output)
	want := []listener{
		{dialHost: "127.0.0.1", port: 443},
		{dialHost: "::1", port: 5986},
		{dialHost: "192.168.1.5", port: 3389},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestDedupeListenersPrefersIPv4AndSkipsPlaintextPorts(t *testing.T) {
	got := dedupeListeners([]listener{
		{dialHost: "::1", port: 443},
		{dialHost: "127.0.0.1", port: 443},
		{dialHost: "127.0.0.1", port: 22},
		{dialHost: "127.0.0.1", port: 80},
		{dialHost: "192.168.1.1", port: 8006},
	})
	want := []listener{{dialHost: "127.0.0.1", port: 443}, {dialHost: "192.168.1.1", port: 8006}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestProbeReadsServedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	host, portText, _ := net.SplitHostPort(parsed.Host)
	port, _ := strconv.Atoi(portText)

	found := newCollector()
	probeListeners(context.Background(), []listener{{dialHost: host, port: port}}, found)
	result := found.result()
	if len(result) != 1 {
		t.Fatalf("expected 1 certificate, got %+v", result)
	}
	if result[0].Sources[0] != "tcp/"+portText {
		t.Errorf("unexpected source %v", result[0].Sources)
	}
	if result[0].Fingerprint == "" || result[0].NotAfter == "" {
		t.Errorf("incomplete certificate %+v", result[0])
	}
}

func TestProbeIgnoresNonTLSListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if cert := probe(context.Background(), listener{dialHost: "127.0.0.1", port: port}); cert != nil {
		t.Fatal("expected no certificate from a plaintext listener")
	}
}

func TestCollectorMergesSourcesAndSortsBySoonestExpiry(t *testing.T) {
	later := selfSignedCert(t, "later.example", time.Now().Add(90*24*time.Hour))
	sooner := selfSignedCert(t, "sooner.example", time.Now().Add(5*24*time.Hour))
	found := newCollector()
	found.add(later, "tcp/443")
	found.add(sooner, "tcp/8443")
	found.add(later, "/etc/letsencrypt/live/later.example/cert.pem")
	found.add(later, "tcp/443") // exact duplicate source: ignored
	result := found.result()
	if len(result) != 2 {
		t.Fatalf("expected 2 distinct certificates, got %d", len(result))
	}
	if result[0].Subject != "sooner.example" {
		t.Errorf("expected soonest expiry first, got %s", result[0].Subject)
	}
	if len(result[1].Sources) != 2 {
		t.Errorf("expected merged sources, got %v", result[1].Sources)
	}
	if !result[0].SelfSigned {
		t.Error("expected self-signed certificate to be flagged")
	}
}

func TestCASignedLeafIsNotSelfSigned(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(leafDER)
	if isSelfSigned(leaf) {
		t.Error("CA-issued leaf wrongly flagged as self-signed")
	}
	if !isSelfSigned(ca) {
		t.Error("self-signed CA root not flagged as self-signed")
	}
}

func TestReadCertFile(t *testing.T) {
	cert := selfSignedCert(t, "file.example", time.Now().Add(30*24*time.Hour))
	path := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readCertFile(path)
	if got == nil || got.Subject.CommonName != "file.example" {
		t.Fatalf("unexpected result %+v", got)
	}
	if readCertFile(filepath.Join(t.TempDir(), "missing.pem")) != nil {
		t.Error("expected nil for a missing file")
	}
}

func selfSignedCert(t *testing.T, commonName string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
