//go:build windows

package certs

import (
	"crypto/x509"
	"unsafe"

	"golang.org/x/sys/windows"
)

// storeCertificates reads the LocalMachine\My store -- where IIS, RDP,
// WinRM, and domain-enrolled machine certificates live -- read-only.
func storeCertificates() []storeEntry {
	name, err := windows.UTF16PtrFromString("MY")
	if err != nil {
		return nil
	}
	store, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(name)),
	)
	if err != nil {
		return nil
	}
	defer windows.CertCloseStore(store, 0)
	var result []storeEntry
	var context *windows.CertContext
	for {
		// Passing the previous context back in frees it; the final call
		// returns nil once the store is exhausted.
		context, err = windows.CertEnumCertificatesInStore(store, context)
		if err != nil || context == nil {
			break
		}
		der := append([]byte(nil), unsafe.Slice(context.EncodedCert, context.Length)...)
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			continue
		}
		result = append(result, storeEntry{cert: cert, source: `Windows store LocalMachine\My`})
	}
	return result
}
