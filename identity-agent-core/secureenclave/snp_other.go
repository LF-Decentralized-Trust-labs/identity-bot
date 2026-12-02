//go:build !linux

package secureenclave

import "fmt"

// Everywhere that is not Linux: there is no SEV-SNP guest, and saying so
// plainly is better than returning something empty that a caller might read as
// a report.

func snpAvailable() bool { return false }

func getSNPReport([]byte) ([]byte, error) {
	return nil, fmt.Errorf("SEV-SNP attestation is only available inside a Linux SNP guest")
}

// askFirmwareForKeyHere refuses rather than returning something derived in
// software. A caller is about to encrypt storage with the key, and a key this
// process could compute is a key the machine's operator could compute too —
// which is the one thing the key exists to prevent.
func askFirmwareForKeyHere(*snpKeyRequest) ([]byte, error) {
	return nil, fmt.Errorf("no SEV-SNP processor on this platform, so no key can be derived that its operator cannot also derive")
}
