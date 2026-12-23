package backup

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"fmt"
	"log"
)

// ErrNoKeyToVerifyWith means this device holds nothing that opens the archive
// it just made, so it cannot check its own work.
//
// That happens for an archive sealed only to the owner's recovery keys, and it
// is the design working: the private key deliberately is not here. Such an
// archive was checked at creation with its content key instead (see
// checkAtCreation) and is recorded as verified that way. One that somehow was
// not is kept and recorded as UNVERIFIED rather than failed.
var ErrNoKeyToVerifyWith = errors.New("this device holds no key that opens the archive it made")

// An archive counts as a backup only once it has been opened.
//
// Until now the first read of any archive was the day somebody needed it,
// which is the one day a bad answer is useless. Everything before that point
// checks the process rather than the product: the collector ran, the file
// wrote, the destination accepted it. An archive can pass all of that and be
// unopenable, and nothing would say so for months.
//
// So the archive is opened here, at the moment it is made, while the data it
// came from is still on the disk beside it and the person could still act.
//
// This is deliberately not a restore. It does not write anything anywhere. It
// re-derives the key, decrypts the payload, and checks that what comes out is
// what the manifest promised — which is the part that fails when a backup is
// going to fail.
func verifyArchiveOpens(result *ExportResult, req ExportRequest, collected *PayloadBundle) error {
	if result == nil || (len(result.Bytes) == 0 && result.onDisk == "" && result.apart == nil) {
		return fmt.Errorf("the archive is empty")
	}

	if req.Mnemonic == "" && len(req.BIP39Seed) == 0 && req.Passphrase == "" {
		return ErrNoKeyToVerifyWith
	}

	// An archive protected by shares is verified as far as it CAN be verified
	// here, which is the envelope and everything needed to reassemble the key.
	//
	// The body deliberately does not open without k shares, and the machine
	// that just wrote the backup has none — that is the entire point of it. So
	// asking for the body back would fail every split archive, and the caller
	// treats a failed verification as "not kept", meaning the moment shares
	// were wired into the export path every backup would be discarded.
	//
	// What can be checked is checked: that the words open the envelope, that
	// it names holders and carries a share for each, and that there is
	// something for k of them to reassemble. What cannot be is stated rather
	// than skipped — see the returned error when the envelope is unusable.
	if verr := verifySplitArchiveOpens(result, req); verr != errNotASplitArchive {
		return verr
	}

	// Opened the way a person in trouble would open it — from the key material
	// alone. Verifying with anything the maker happens to be holding would
	// prove the archive opens for somebody who does not need it to.
	open := OpenRequest{
		Mnemonic:   req.Mnemonic,
		BIP39Seed:  req.BIP39Seed,
		Passphrase: req.Passphrase,
	}
	if result.onDisk != "" || result.apart != nil {
		// Written a section at a time, so opened a piece at a time: the key
		// from the header as a restore reaches it, and the body opened under
		// it to the payload that was written.
		finished := theFinishedArchive(result)
		arch, err := finished.header()
		if err != nil {
			return fmt.Errorf("the archive could not be reopened: %w", err)
		}
		bek, _, err := theContentKey(arch, open)
		if err != nil {
			return fmt.Errorf("the archive could not be reopened: %w", err)
		}
		defer wipe(bek)
		if err := finished.opensTo(bek, atCreation{plain: result.plain}); err != nil {
			return fmt.Errorf("the archive could not be reopened: %w", err)
		}
		return nil
	}
	opened, manifest, err := OpenArchive(result.Bytes, open)
	if err != nil {
		return fmt.Errorf("the archive could not be reopened: %w", err)
	}
	return whatCameBackIsWhatWasCollected(opened, manifest, collected)
}

// whatCameBackIsWhatWasCollected is the comparison every check of a finished
// archive makes, whichever key opened it.
func whatCameBackIsWhatWasCollected(opened *PayloadBundle, manifest *Manifest, collected *PayloadBundle) error {
	if manifest == nil || opened == nil {
		return fmt.Errorf("the archive opened to nothing")
	}

	// Every section the manifest promises is present, and holds something.
	// A section that opens to nothing is the failure this exists to catch:
	// the file is valid, the digest matches, and the data is gone.
	for _, want := range manifest.Sections {
		got, ok := opened.Sections[want.Name]
		if !ok {
			return fmt.Errorf("the manifest promises section %q and the archive does not contain it", want.Name)
		}
		if want.SizePlaintext > 0 && len(got) == 0 {
			return fmt.Errorf("section %q opened to nothing, and the manifest says it holds %d bytes",
				want.Name, want.SizePlaintext)
		}
	}

	// What was collected is what came back. The manifest is written from the
	// bundle, so checking the archive against the manifest alone would compare
	// it to its own account of itself.
	if collected != nil {
		for name, data := range collected.Sections {
			got, ok := opened.Sections[name]
			if !ok {
				return fmt.Errorf("section %q was collected and is not in the archive", name)
			}
			if !bytes.Equal(got, data) {
				return fmt.Errorf("section %q came back different from what was collected: %d bytes, was %d",
					name, len(got), len(data))
			}
		}
	}

	return nil
}

// errNotASplitArchive says this archive is of the older shape and should be
// verified the ordinary way.
var errNotASplitArchive = fmt.Errorf("not a split archive")

// verifySplitArchiveOpens checks everything about a share-protected archive
// that can be checked without the shares.
func verifySplitArchiveOpens(result *ExportResult, req ExportRequest) error {
	if result.Manifest.BootstrapB64 == "" {
		return errNotASplitArchive
	}

	raw := result.Bytes
	if result.onDisk != "" || result.apart != nil {
		// The envelope is in the header; the body is not read.
		arch, err := theFinishedArchive(result).header()
		if err != nil {
			return fmt.Errorf("the archive could not be reopened: %w", err)
		}
		if raw, err = encodeArchiveHead(arch.Manifest); err != nil {
			return err
		}
	}
	env, _, err := OpenBootstrap(raw, OpenRequest{
		Mnemonic:  req.Mnemonic,
		BIP39Seed: req.BIP39Seed,
	})
	if err != nil {
		return fmt.Errorf("the archive could not be reopened: %w", err)
	}
	if env == nil {
		return fmt.Errorf("the archive says it is protected by shares and carries no envelope")
	}
	// The same checks the envelope refuses to be built without, run again on
	// what actually reached the file — because the thing being verified is the
	// bytes, not the intention.
	if err := env.Validate(); err != nil {
		return fmt.Errorf("the archive's envelope would not let it be opened: %w", err)
	}
	if want := countCombinations(len(env.Split.Holders), env.Split.Needed); len(env.SubsetWraps) != want {
		return fmt.Errorf(
			"this archive carries %d ways to reassemble its key and needs %d, so some "+
				"combinations of holders could never open it", len(env.SubsetWraps), want)
	}
	return nil
}

// Verified at creation, for an archive nothing on this device can reopen.
//
// An archive sealed only to its owners' keys has no slot this machine opens,
// so it cannot be checked the way verifyArchiveOpens checks one. But the
// machine made the content key itself and still holds it in memory. So the
// finished archive, the very bytes that will be written and sent, header
// included, is decoded and its body decrypted with that key, and what comes
// out is compared with what was collected. Then the key is wiped.
//
// This proves the archive decrypts and holds what was collected. It does not
// prove that an owner's key opens the sealed slot, nor that a copy at a
// destination stays intact; those need an owner's device and a read-back.

// Ways an archive was verified, as status reports them.
const (
	// VerifiedByThisDeviceKey: reopened with a key this device holds.
	VerifiedByThisDeviceKey = "this-device-key"
	// VerifiedByContentKeyAtCreation: decrypted with the content key before
	// it was wiped, on a machine that holds no key that opens the archive.
	VerifiedByContentKeyAtCreation = "content-key-at-creation"
)

// beforeTheCheckAtCreation lets a test see or change what the check is given,
// between encoding and the check. Nil outside tests.
var beforeTheCheckAtCreation func(raw []byte, held *atCreation)

// atCreation is what the maker of an archive still holds when it checks it:
// the content key, what it collected, its signer, and, for an archive split
// across holders, the first factor and each share.
type atCreation struct {
	bek       []byte
	collected *PayloadBundle
	// plain is the digest of the payload that was sealed, for an archive
	// whose sections were never held whole.
	plain       string
	firstFactor []byte
	shares      map[string][]byte
	signer      ArchiveSigner
}

// checkAtCreation checks the finished archive with what its maker still
// holds, on the bytes that will be kept or sent:
//
//   - where it was signed, its identity's signature checks the way a restore
//     checks it (checkTheIdentitySigned): the header in its one form, the
//     ciphertext's digest, the content key's commitment, and the signature
//     against the key state at the header's place, read from the key log
//     this Identity Agent holds. Whether the log the archive carries verifies
//     from its founding (TheLogCarried) is a restore's check, not this one;
//   - and, for an archive whose every slot is sealed to an owner, which
//     nothing here can reopen: for a split archive, the envelope opens under
//     the first factor, validates, and every subset wrap gives back the
//     content key; and the body decrypts with the content key and holds what
//     was collected.
//
// Any failure fails the run. An archive made with no signer is kept but not
// counted as verified: no restore takes it.
func checkAtCreation(result *ExportResult, held atCreation) error {
	if beforeTheCheckAtCreation != nil && result.onDisk == "" {
		raw := result.Bytes
		if result.apart != nil {
			// The header is what is held of it; its body is in its file.
			raw = result.apart.head
		}
		beforeTheCheckAtCreation(raw, &held)
	}
	if whileACopyToCarryWaits != nil && result.apart != nil {
		whileACopyToCarryWaits("written", result.apart.body)
	}
	finished := theFinishedArchive(result)
	arch, err := finished.header()
	if err != nil {
		return fmt.Errorf("the archive could not be read back: %w", err)
	}
	signed := held.signer != nil || CarriesTheIdentitysSignature(arch.Manifest)
	if signed {
		if _, err := checkTheIdentitySignedIn(finished, held.bek, held.signer); err != nil {
			return fmt.Errorf("the archive's signature by its identity does not check: %w", err)
		}
	}
	if !OnlyOwnersCanOpen(arch.Manifest) {
		return nil
	}
	if !signed {
		log.Printf("[backup] archive not counted as verified: it does not carry its identity's signature, " +
			"so no restore would take it")
	}
	if arch.Manifest.BootstrapB64 != "" {
		if err := theSharesGiveBackTheKey(arch, held); err != nil {
			return err
		}
	}
	if err := finished.opensTo(held.bek, held); err != nil {
		return err
	}
	result.VerifiedAtCreation = signed
	return nil
}

// theSharesGiveBackTheKey checks the only way anybody reaches a split
// archive's content key: the envelope opens under the first factor and is
// valid, and each subset wrap, opened with the key its holders' shares and the
// first factor make, gives back the content key.
func theSharesGiveBackTheKey(arch *ArchiveFile, held atCreation) error {
	if len(held.firstFactor) == 0 || len(held.shares) == 0 {
		return fmt.Errorf("the archive is split across holders and its maker holds nothing to check that with")
	}
	env, err := openBootstrapWithFactor(held.firstFactor, &arch.Manifest)
	if err != nil {
		return fmt.Errorf("the archive's envelope does not open: %w", err)
	}
	if err := env.Validate(); err != nil {
		return fmt.Errorf("the archive's envelope would not let it be opened: %w", err)
	}
	if want := countCombinations(len(env.Split.Holders), env.Split.Needed); len(env.SubsetWraps) != want {
		return fmt.Errorf("the archive carries %d ways to reassemble its key and needs %d",
			len(env.SubsetWraps), want)
	}
	for _, w := range env.SubsetWraps {
		key, err := keyForSubset(held.firstFactor, w.HolderIDs, held.shares)
		if err != nil {
			return err
		}
		wrapped, werr := DecodeB64(w.WrappedB64)
		nonce, nerr := DecodeB64(w.NonceB64)
		if werr != nil || nerr != nil {
			wipe(key)
			return fmt.Errorf("a way to reassemble the key is unreadable")
		}
		got, err := UnwrapBEK(key, wrapped, nonce)
		wipe(key)
		if err != nil || !hmac.Equal(got, held.bek) {
			wipe(got)
			return fmt.Errorf("holders %v together would not reach the content key", w.HolderIDs)
		}
		wipe(got)
	}
	return nil
}

// wipe overwrites a key held in memory. Go may have copied it (the cipher's
// key schedule, for one), and those copies are beyond reach; this clears the
// one this package holds.
func wipe(key []byte) {
	for i := range key {
		key[i] = 0
	}
}
