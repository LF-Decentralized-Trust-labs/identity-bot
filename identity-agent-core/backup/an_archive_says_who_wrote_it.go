package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/hkdf"
)

// Saying who wrote an archive, so a substituted one can be told from a real one.
//
// Sealing an archive to somebody proves only that it was encrypted TO them. It
// says nothing about who encrypted it — and sealing needs a public key, which
// is public. So anybody at all can write an archive addressed to an owner, and
// that owner opens it successfully, because opening was never a check on
// origin.
//
// What a restore then does with it is the problem: it writes every file the
// archive carries back to its path, and restores contacts, credentials,
// settings and pending requests. A substituted archive is therefore
// attacker-chosen content written into somebody's agent, not merely a failed
// recovery.
//
// The realistic route is a destination rather than somebody being tricked into
// picking a file. Archives are pushed to destinations and fetched back from
// them, so whoever controls one — a rented machine, a cloud account, a holder
// of other people's archives — can swap an archive for another sealed to the
// same owner, and nothing downstream could tell.
//
// TWO KINDS OF WRITER, and they can prove themselves in different ways.
//
// A machine that HAS the recovery words needs no key of its own: the words are
// a secret only the owner has, so a tag keyed from them cannot be produced by
// anybody else. That covers every archive an owner's own agent writes for
// itself.
//
// A machine that does NOT — a paired computer, which holds only the owner's
// public key — cannot use that, and this is where authenticity genuinely needs
// a private key somebody can attribute. It signs with its own, and the owner
// checks that against the key recorded when the machine was paired. Nothing
// has to be co-present: pairing already established which key to expect.

const (
	// WrittenBySeed marks an archive authenticated with a key the recovery
	// words derive.
	WrittenBySeed = "seed"
	// WrittenByMachine marks one signed by the machine that wrote it.
	WrittenByMachine = "machine"
)

// ErrArchiveUnattributed says an archive carries nothing about who wrote it.
//
// Its own error type because it is what every archive written before this
// looks like, and a caller has to be able to tell "made before we recorded
// this" from "the tag is wrong", which is somebody having substituted one.
var ErrArchiveUnattributed = fmt.Errorf("this archive does not say who wrote it")

// ErrWordsDoNotMatchThisBackup is a seed-marked archive whose mark the words
// given do not reproduce, and none of whose ways in those words open.
//
// Nothing here tells a phrase that is wrong from an archive that is not this
// person's, and a mistyped phrase is by far the common case, so this is a
// words refusal rather than a claim that the archive was replaced. Words that
// do open a way in get ErrMarkNotMadeWithTheseWords instead.
var ErrWordsDoNotMatchThisBackup error = theseWordsDoNotMatchThisBackup{}

type theseWordsDoNotMatchThisBackup struct{}

func (theseWordsDoNotMatchThisBackup) Error() string {
	return "these words do not match this backup — either the words are wrong " +
		"or the backup is not this person's"
}

func (theseWordsDoNotMatchThisBackup) Unwrap() error { return ErrWordsDoNotOpen }

// ErrMarkNotMadeWithTheseWords is a seed-marked archive that the words given
// open, and whose mark those same words do not reproduce: the words are right
// and the archive is not as its writer left it. It was marked with other
// words, or changed after it was marked.
var ErrMarkNotMadeWithTheseWords = errors.New(
	"these words open this backup, but its mark of who wrote it was not made " +
		"with them — it may have been replaced or altered")

// theseWordsOpenAWayIn says whether the seed opens the envelope or a key slot
// of the archive. It proves the words and nothing about the archive's origin:
// anybody can seal a slot to an owner's public key.
//
// It tells whoever asks nothing they could not already work out: somebody
// holding the archive can try words against its slots without asking.
func theseWordsOpenAWayIn(arch *ArchiveFile, seed []byte) bool {
	m := &arch.Manifest
	if m.BootstrapB64 != "" {
		_, err := openBootstrapWith(seed, m)
		return err == nil
	}
	if kek, err := DeriveBackupKEK(seed); err == nil {
		defer wipe(kek)
		for _, slot := range m.KeySlots {
			if slot.Type != SlotSeedHD {
				continue
			}
			if secret, err := tryUnwrapSlot(kek, slot); err == nil {
				wipe(secret)
				return true
			}
		}
	}
	if secret, err := openSealedWithSeed(seed, m.KeySlots); err == nil {
		wipe(secret)
		return true
	}
	return false
}

// ErrArchiveAltered is a machine-signed archive whose contents no longer match
// its signature, which is what a substituted or edited one looks like.
var ErrArchiveAltered = errors.New(
	"this archive's signature does not match its contents — it may have been " +
		"replaced or altered")

// ErrWriterKeyMismatch is an archive signed by a machine other than the one
// whose key the restoring Identity Agent was given or had recorded.
var ErrWriterKeyMismatch = errors.New(
	"this archive was signed by a different machine from the one expected")

// ErrNoRecordOfItsMachines refuses a machine-signed archive on a machine that
// has no record of which machines the identity has.
//
// A named error rather than a sentence, because a front end must tell it from
// the other answers an archive can be refused with (see RefusalCode), and
// matching on the English wording breaks when it changes.
var ErrNoRecordOfItsMachines = errors.New(
	"this archive was written by one of this identity's machines, and this " +
		"agent has no record of which machines those are. Restore this " +
		"identity's own backup first — that is what lists them — or supply " +
		"the machine's signing key")

// SignWithSeed authenticates an archive with a key the recovery words derive.
func SignWithSeed(arch *ArchiveFile, seed []byte) error {
	if len(seed) < 32 {
		return fmt.Errorf("bip39 seed must be at least 32 bytes")
	}
	arch.Manifest.WrittenBy = WrittenBySeed
	arch.Manifest.WriterKeyB64 = ""
	tag, err := archiveTag(arch, authKeyFromSeed(seed))
	if err != nil {
		return err
	}
	arch.Manifest.AuthTagB64 = EncodeB64(tag)
	return nil
}

// SignWithMachineKey authenticates an archive with the writing machine's own
// signing key.
func SignWithMachineKey(arch *ArchiveFile, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("a machine signing key must be %d bytes", ed25519.PrivateKeySize)
	}
	arch.Manifest.WrittenBy = WrittenByMachine
	arch.Manifest.WriterKeyB64 = EncodeB64(priv.Public().(ed25519.PublicKey))
	arch.Manifest.AuthTagB64 = ""
	signed, err := whatIsSigned(arch)
	if err != nil {
		return err
	}
	arch.Manifest.AuthTagB64 = EncodeB64(ed25519.Sign(priv, signed))
	return nil
}

// CheckWhoWroteIt verifies an archive against what the reader expects.
//
// seed authenticates one written from the recovery words. expectedWriterKey is
// the signing key recorded when a machine was paired, and is what makes a
// machine-signed archive mean anything — WITHOUT it, the key in the manifest is
// simply whichever key the writer chose, and an attacker chooses their own. So
// an archive that says a machine wrote it, checked with nothing to check it
// against, is refused rather than passed.
func CheckWhoWroteIt(arch *ArchiveFile, seed []byte, expectedWriterKey []byte) error {
	// The manifest in the file must BE the manifest, not merely decode to it.
	//
	// The mark is computed over the decoded manifest re-marshalled, so a file
	// carrying an unknown field the decoder drops, or a duplicate key whose
	// first copy is a lie, produced different bytes on disk and the same mark.
	// Both verified. A parser that takes the first duplicate then reads
	// something the mark never covered, and any digest or comparison of the
	// file itself is defeated while the check says yes.
	if err := manifestIsCanonical(arch); err != nil {
		return err
	}

	switch arch.Manifest.WrittenBy {
	case "":
		return ErrArchiveUnattributed

	case WrittenBySeed:
		if len(seed) < 32 {
			return fmt.Errorf("this archive was written from the recovery words and none were given")
		}
		claimed, err := DecodeB64(arch.Manifest.AuthTagB64)
		if err != nil {
			return fmt.Errorf("this archive's mark of who wrote it is unreadable")
		}
		want, err := archiveTag(arch, authKeyFromSeed(seed))
		if err != nil {
			return err
		}
		if !hmac.Equal(claimed, want) {
			// The mark alone cannot tell wrong words from an archive that is
			// not this person's. A way in can: a key slot and the envelope are
			// each encrypted, with authentication, under a key the words give,
			// so words that open one are the right words for this archive and
			// it is the mark that is wrong.
			if theseWordsOpenAWayIn(arch, seed) {
				return ErrMarkNotMadeWithTheseWords
			}
			return ErrWordsDoNotMatchThisBackup
		}
		return nil

	case WrittenByMachine:
		if len(expectedWriterKey) != ed25519.PublicKeySize {
			// The whole point. A signature checked against the key that came
			// with it proves only that the writer can sign their own work.
			// Says what to do, because this is the ordinary state of a
			// machine that has just been rebuilt rather than a fault.
			//
			// Which machines an identity has is recorded in that identity's
			// OWN backup, so restoring it first is what teaches a fresh
			// machine to check its computer's. That is the order the design
			// already has: the words plus shares bring the identity back, and
			// the recovered identity opens everything else.
			return ErrNoRecordOfItsMachines
		}
		if arch.Manifest.WriterKeyB64 != EncodeB64(expectedWriterKey) {
			return ErrWriterKeyMismatch
		}
		sig, err := DecodeB64(arch.Manifest.AuthTagB64)
		if err != nil {
			return fmt.Errorf("this archive's signature is unreadable")
		}
		signed, err := whatIsSigned(arch)
		if err != nil {
			return err
		}
		if !ed25519.Verify(expectedWriterKey, signed, sig) {
			return ErrArchiveAltered
		}
		return nil

	default:
		return fmt.Errorf("this archive says it was written in a way this build does not know about")
	}
}

// manifestIsCanonical refuses a file whose manifest bytes are not what
// encoding this manifest produces.
//
// Skipped when there are no raw bytes, which is an archive assembled in memory
// rather than read from a file — there is nothing to disagree with there.
func manifestIsCanonical(arch *ArchiveFile) error {
	if len(arch.RawManifest) == 0 {
		return nil
	}
	canonical, err := json.Marshal(arch.Manifest)
	if err != nil {
		return err
	}
	// A header signed by its identity has one spelling of an empty array,
	// [], and Go reads null back as null, so the comparison below would let
	// the second spelling through.
	if CarriesTheIdentitysSignature(arch.Manifest) &&
		(arch.Manifest.Tiers == nil || arch.Manifest.Sections == nil || arch.Manifest.KeySlots == nil) {
		return fmt.Errorf("this archive's header writes an empty list as null, and a header " +
			"signed by its identity writes it as []")
	}
	if !bytes.Equal(canonical, arch.RawManifest) {
		return fmt.Errorf(
			"this archive's header is not in the form this software writes, so part of it " +
				"is not covered by the mark saying who wrote it")
	}
	return nil
}

// whatIsSigned is the manifest with the mark removed, plus the ciphertext.
//
// The mark cannot cover itself, so it is blanked before the bytes are taken —
// and everything else is covered, INCLUDING the parts of the manifest that are
// cleartext. Signing only the ciphertext would leave the section digests, the
// key slots and the bootstrap envelope free to be edited by anybody.
func whatIsSigned(arch *ArchiveFile) ([]byte, error) {
	bare := arch.Manifest
	bare.AuthTagB64 = ""
	raw, err := json.Marshal(bare)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(raw)+len(arch.Ciphertext))
	out = append(out, raw...)
	return append(out, arch.Ciphertext...), nil
}

func archiveTag(arch *ArchiveFile, key []byte) ([]byte, error) {
	signed, err := whatIsSigned(arch)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(signed)
	return mac.Sum(nil), nil
}

// authKeyFromSeed derives the key that marks an archive as this owner's.
//
// Its own domain, so that a key used to say "I wrote this" is not a key used
// for anything else.
func authKeyFromSeed(seed []byte) []byte {
	r := hkdf.New(sha256.New, seed,
		[]byte("identity-agent-archive-authenticity-salt-v1"),
		[]byte("identity-agent/archive-authenticity/v1"))
	out := make([]byte, 32)
	r.Read(out)
	return out
}
