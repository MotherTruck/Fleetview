//go:build !windows

package certs

// storeCertificates has nothing to read outside Windows: other platforms
// keep certificates as files (see certFilePatterns), not in an OS store.
func storeCertificates() []storeEntry { return nil }
