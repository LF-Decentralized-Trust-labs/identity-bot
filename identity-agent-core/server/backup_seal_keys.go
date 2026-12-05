package server

// Publishing the key a device seals its backups to.
//
// A device that has just been adopted holds a delegated identity and no way to
// protect what it is about to accumulate. It could ask for a seed phrase — and
// that is exactly the thing worth not doing, because a machine given a phrase
// can act as its owner forever and cannot be un-given it.
//
// So the owner hands over a public key instead. The adopted device seals a
// random backup key to it, keeps nothing, and can write archives it has no way
// to read. Recovery still needs only the owner's phrase, because the private
// half comes from the same seed those words produce and never leaves the
// owner's device.
//
// Two directions live here. Deriving what to send is the owner's side;
// recording what arrived is the adopted device's side. They are together
// because they are two halves of one exchange, and separating them is how the
// two ends drift apart.

import (
	"fmt"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// ownerSealKeyOf is the X25519 key an owned Identity Agent seals its backups
// to for one owner identity this device minted, by the identity's scheme: from
// its 32 bytes (keyderivation.MachineOwnerSealKey) for one made from a draw,
// whose bytes are returned too; from its index (backup.DeriveOwnerSealKeypair)
// for one of the earlier scheme, with no bytes.
func ownerSealKeyOf(root []byte, id store.MachineOwnerIdentity) (private, public, ownerBytes []byte, err error) {
	switch id.KeyScheme {
	case 1:
		private, public, err = keyderivation.MachineOwnerSealKey(root, id.KeyBytes)
		return private, public, id.KeyBytes, err
	case 0:
		private, public, err = backup.DeriveOwnerSealKeypair(root, id.KeyIndex)
		return private, public, nil, err
	}
	return nil, nil, nil, fmt.Errorf("owner identity %s is of key scheme %d, which this build does not know", id.AID, id.KeyScheme)
}

// ownerBackupSealPublicKeys returns the public keys an Identity Agent this
// device owns should seal its backups to, and beside each the bytes of its
// owner identity ("" for one of the earlier scheme): the key for ownerAID, the
// owner identity this device minted for that one Identity Agent (the identity
// in its owner seal).
//
// One key per owner identity, so the key one machine is given opens that
// machine's backups and nothing else this owner has. The machine writes the
// bytes in each archive's header, so the recovery phrase alone finds the key
// again.
//
// It returns a list because an organisation has one owner per signer, and any
// of them must be able to restore the company's data alone. Today that list
// has one entry; the shape is here so adding signers does not change the wire.
func (s *CoreServer) ownerBackupSealPublicKeys(ownerAID string) (keys, ownerBytes []string, err error) {
	if s.DataStore == nil {
		return nil, nil, fmt.Errorf("this device keeps no record of the owner identities it minted")
	}
	id, minted, err := s.DataStore.MachineOwnerIdentity(ownerAID)
	if err != nil || !minted {
		return nil, nil, fmt.Errorf("this device did not mint %s, so it has no key to open that Identity Agent's backups with", ownerAID)
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("no root seed on this device, so there is nothing to derive a recovery key from: %w", err)
	}
	defer clear(seed)
	priv, pub, b, err := ownerSealKeyOf(seed, id)
	clear(priv)
	if err != nil {
		return nil, nil, err
	}
	keys = []string{backup.EncodeB64(pub)}
	if b != nil {
		ownerBytes = []string{backup.EncodeB64(b)}
	}
	return keys, ownerBytes, nil
}

// recordBackupSealKeys stores the keys this device will seal its backups to.
//
// Every key is validated before any is stored. A key that is malformed here
// becomes an archive nobody can open, and that is only discovered on the day
// somebody needs it — so a bad key is refused now, loudly, rather than written
// down and trusted later.
func (s *CoreServer) recordBackupSealKeys(keysB64, ownerBytesB64 []string) error {
	if len(keysB64) == 0 {
		return fmt.Errorf("no recovery keys given")
	}
	// A restore searches no more sealed slots than this, so more keys would
	// write archives no owner could restore.
	if len(keysB64) > backup.MaxSealedSlots {
		return fmt.Errorf("%d recovery keys given, and a restore searches at most %d", len(keysB64), backup.MaxSealedSlots)
	}
	for i, encoded := range keysB64 {
		raw, err := backup.DecodeB64(encoded)
		if err != nil {
			return fmt.Errorf("recovery key %d is not valid base64: %w", i, err)
		}
		if len(raw) != backup.X25519KeyLen {
			return fmt.Errorf("recovery key %d must be %d bytes, got %d", i, backup.X25519KeyLen, len(raw))
		}
	}

	if err := backup.CheckSealOwnerBytes(keysB64, ownerBytesB64); err != nil {
		return err
	}

	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return fmt.Errorf("load backup config: %w", err)
	}
	cfg.SetSealRecipients(keysB64, ownerBytesB64)
	return s.backupService().SaveConfig(cfg)
}
