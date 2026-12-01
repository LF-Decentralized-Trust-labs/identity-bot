package backup

import (
	"encoding/json"
	"fmt"
)

// SealRecipientsSection is the archive section that carries the public keys an
// Identity Agent with owners seals its backups to, one per owner.
//
// They are kept with where this machine backs up to, which is the machine's and
// is not carried (NotRestored), so without this section a machine restored onto
// a fresh store had owners and nothing to seal to. The keys are public. A
// section of its own needs no new format version: an archive names and digests
// every section it carries, and a restore that does not know a section's name
// passes over it.
const SealRecipientsSection = "backup_seal_keys"

// collectSealRecipients adds the keys this Identity Agent seals its backups to,
// where it has any.
func (c *Collector) collectSealRecipients(bundle *PayloadBundle) error {
	if c.DataDir == "" {
		return nil
	}
	cfg, err := NewConfigStore(c.DataDir).LoadConfig()
	if err != nil {
		return fmt.Errorf("who this machine seals its backups to: %w", err)
	}
	if len(cfg.SealToPublicKeysB64) == 0 {
		return nil
	}
	return c.addJSONSection(bundle, SealRecipientsSection, cfg.SealToPublicKeysB64)
}

// SealRecipientsIn reads the keys an archive's payload says its Identity Agent
// sealed its backups to. found is false where the archive carries none, as one
// made before the section existed does not. Every key must be a well-formed
// X25519 public key, or the section is refused whole.
func SealRecipientsIn(sections map[string][]byte) (keys []string, found bool, err error) {
	raw, ok := sections[SealRecipientsSection]
	if !ok || len(raw) == 0 {
		return nil, false, nil
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, true, fmt.Errorf("the keys this archive's backups are sealed to could not be read: %w", err)
	}
	if len(keys) == 0 {
		return nil, true, fmt.Errorf("this archive names an empty list of keys its backups are sealed to")
	}
	for i, k := range keys {
		pub, derr := DecodeB64(k)
		if derr != nil || len(pub) != X25519KeyLen {
			return nil, true, fmt.Errorf("key %d this archive's backups are sealed to is not a public key", i)
		}
	}
	return keys, true, nil
}

// ASealedSlotOpensWith reports whether the seal key the given seed derives
// unwraps one of the archive's sealed_x25519_v1 slots: whether that seed's
// holder is one of the recipients this archive was sealed to, and not merely
// somebody whose words opened another kind of slot.
func ASealedSlotOpensWith(m Manifest, bip39Seed []byte) bool {
	priv, _, err := DeriveSealKeypair(bip39Seed)
	if err != nil {
		return false
	}
	for _, slot := range m.KeySlots {
		if slot.Type != SlotSealedX25519 {
			continue
		}
		eph, e1 := DecodeB64(slot.EphemeralPubB64)
		wrapped, e2 := DecodeB64(slot.WrappedBEKB64)
		nonce, e3 := DecodeB64(slot.NonceB64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		if _, err := UnsealBEK(priv, eph, wrapped, nonce); err == nil {
			return true
		}
	}
	return false
}
