package iacrypto

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"github.com/zeebo/blake3"
)

// RestoreBinding is the value a machine's attestation covers for a restore
// exchange (ADR-029 Amendment 6, contracts/recovery/recovery-exchange.md):
// Blake3-256 over the label IA-BOX-RESTORE-V1 and then each field, preceded by
// its length in four bytes, big-endian, as unpadded base64url. The report's data
// binds it with the owner's device's nonce (RestoreReportValue).
func RestoreBinding(exchangeID, purpose, origin, restorePublicKeyB64, backupSigningKey, headerDigest, expiresAt string) (string, error) {
	fields := []string{exchangeID, purpose, origin, restorePublicKeyB64, backupSigningKey, headerDigest, expiresAt}
	for i, f := range fields {
		if f == "" {
			return "", fmt.Errorf("a restore offer must carry every field it binds; field %d is empty", i)
		}
	}
	h := blake3.New()
	_, _ = h.Write([]byte("IA-BOX-RESTORE-V1"))
	for _, f := range fields {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(f))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// RestoreReportValue is what a restore offer's report is bound to: the binding,
// a line feed and the owner's device's nonce. The report data is
// secureenclave.BindReportData of it.
func RestoreReportValue(binding, nonce string) string { return binding + "\n" + nonce }

// RestoreMatchNumber is the six digits both screens show: the binding's first
// four bytes as an unsigned big-endian integer, modulo 1,000,000. It shows two
// screens look at one exchange; it does not authenticate a machine.
func RestoreMatchNumber(binding string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(binding)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("a restore binding is 32 bytes of unpadded base64url")
	}
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(raw[:4])%1000000), nil
}
