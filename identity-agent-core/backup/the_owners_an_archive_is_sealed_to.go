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
func (c *Collector) collectSealRecipients(sink sectionSink) error {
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
	if err := c.addJSONSection(sink, SealRecipientsSection, cfg.SealToPublicKeysB64); err != nil {
		return err
	}
	if !cfg.SealsWithOwnerBytes() {
		return nil
	}
	return c.addJSONSection(sink, SealOwnerBytesSection, cfg.SealToOwnerBytesB64)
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

// SealOwnerBytesSection is the archive section that carries, beside
// SealRecipientsSection and in its order, the bytes of the owner identity each
// key belongs to ("" for a key that is not an owner identity's), so a machine restored
// onto a fresh store writes them in its archives' headers again. Written only
// where some key has bytes.
const SealOwnerBytesSection = "backup_seal_owner_bytes"

// SealOwnerBytesIn reads the owner bytes an archive's payload carries beside
// keys. found is false where it carries none. The list must be as long as
// keys, and each entry empty or an owner identity's bytes, no two the same,
// or the section is refused whole.
func SealOwnerBytesIn(sections map[string][]byte, keys []string) (ownerBytes []string, found bool, err error) {
	raw, ok := sections[SealOwnerBytesSection]
	if !ok || len(raw) == 0 {
		return nil, false, nil
	}
	if err := json.Unmarshal(raw, &ownerBytes); err != nil {
		return nil, true, fmt.Errorf("the owner bytes this archive's backups are sealed with could not be read: %w", err)
	}
	if err := CheckSealOwnerBytes(keys, ownerBytes); err != nil {
		return nil, true, err
	}
	return ownerBytes, true, nil
}

// CheckSealOwnerBytes refuses owner bytes that do not go with keys: a list of
// another length, an entry that is not an owner identity's bytes, or two
// entries the same. An empty list goes with any keys, and "" with a key that
// is not an owner identity's (the words' own key, which opens without bytes).
func CheckSealOwnerBytes(keys, ownerBytes []string) error {
	if len(ownerBytes) == 0 {
		return nil
	}
	if len(ownerBytes) != len(keys) {
		return fmt.Errorf("%d owner bytes given for %d keys; they are given one for each key, in its order",
			len(ownerBytes), len(keys))
	}
	seen := map[string]bool{}
	for i, b := range ownerBytes {
		if b == "" {
			continue
		}
		if _, err := ReadOwnerBytes(b); err != nil {
			return fmt.Errorf("owner bytes %d: %w", i, err)
		}
		if seen[b] {
			return fmt.Errorf("owner bytes %d repeat another key's: each owner identity is made from bytes of its own", i)
		}
		seen[b] = true
	}
	return nil
}

// OwnersKeysFile, in the data directory, says which owner gave each key the
// backups are sealed to. Every archive carries it.
const OwnersKeysFile = "owners_backup_keys.json"

// CanBeSealedTo refuses a key nothing can be sealed to: one that is not 32
// bytes in standard base64, or one of the few X25519 values that give no secret with any key.
// Every archive is sealed to every owner, so one such key among them would
// leave the Identity Agent writing no backup for any of them. Found out by
// sealing to it.
func CanBeSealedTo(keyB64 string) error {
	pub, err := DecodeB64(keyB64)
	if err != nil {
		return fmt.Errorf("the key is not valid base64: %w", err)
	}
	// One spelling for each key: the volume's recovery slot reads no other,
	// and two spellings of one key would pass for two owners' keys.
	if EncodeB64(pub) != keyB64 {
		return fmt.Errorf("the key is not written the one way standard base64 writes it")
	}
	if len(pub) != X25519KeyLen {
		return fmt.Errorf("the key must be %d bytes, got %d", X25519KeyLen, len(pub))
	}
	if _, _, _, err := SealBEK(pub, make([]byte, BEKLen)); err != nil {
		return fmt.Errorf("nothing can be sealed to the key: %w", err)
	}
	return nil
}

// CheckOwnersSealKeys refuses owners' seal keys nothing can be sealed to
// (CanBeSealedTo), or that do not each come with the bytes of the owner
// identity they belong to, as an owner hands them to a machine it founds,
// joins or replaces: without the bytes in each archive's header, the owner's
// words alone could not open the machine's backups.
func CheckOwnersSealKeys(keys, ownerBytes []string) error {
	if len(ownerBytes) != len(keys) {
		return fmt.Errorf("%d owner bytes given for %d keys; each owner's key comes with the bytes of its owner identity",
			len(ownerBytes), len(keys))
	}
	for i, b := range ownerBytes {
		if b == "" {
			return fmt.Errorf("key %d comes with no owner bytes; each owner's key comes with the bytes of its owner identity", i)
		}
		if err := CanBeSealedTo(keys[i]); err != nil {
			return fmt.Errorf("key %d: %w", i, err)
		}
	}
	return CheckSealOwnerBytes(keys, ownerBytes)
}
