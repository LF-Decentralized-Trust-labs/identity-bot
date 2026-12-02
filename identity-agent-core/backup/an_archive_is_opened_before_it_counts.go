package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"errors"
	"fmt"
	"log"

	"identity-agent-core/secureenclave"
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
	if result == nil || len(result.Bytes) == 0 {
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
	opened, manifest, err := OpenArchive(result.Bytes, OpenRequest{
		Mnemonic:   req.Mnemonic,
		BIP39Seed:  req.BIP39Seed,
		Passphrase: req.Passphrase,
	})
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

	env, _, err := OpenBootstrap(result.Bytes, OpenRequest{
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
// the content key, what it collected, the key its mark should be under, and,
// for an archive split across holders, the first factor and each share.
type atCreation struct {
	bek         []byte
	collected   *PayloadBundle
	writer      ed25519.PublicKey
	seed        []byte // from the recovery words, when the mark was made with them
	firstFactor []byte
	shares      map[string][]byte
	signer      ArchiveSigner
}

// wordsSeedOf is the seed a restore would check a mark made from the recovery
// words with, as markWhoWroteIt chooses it, in a copy the caller wipes.
func wordsSeedOf(req ExportRequest) []byte {
	if req.Mnemonic != "" {
		if seed, err := MnemonicToBIP39Seed(req.Mnemonic, ""); err == nil {
			return seed
		}
		return nil
	}
	return append([]byte(nil), req.BIP39Seed...)
}

// writerKeyOf is the key an archive's machine mark is made with, as
// markWhoWroteIt chooses it, or nil when there is none.
func writerKeyOf(req ExportRequest, dataDir string) ed25519.PublicKey {
	if len(req.MachineSigningKey) == ed25519.PrivateKeySize {
		return req.MachineSigningKey.Public().(ed25519.PublicKey)
	}
	if dataDir != "" {
		if key, err := secureenclave.BackupSigningKey(dataDir); err == nil {
			return key.Public().(ed25519.PublicKey)
		}
	}
	return nil
}

// checkAtCreation checks the finished archive with what its maker still
// holds, for an archive whose every slot is sealed to an owner. It counts as
// verified only when all of these hold, on the bytes that will be sent:
//
//   - the writer's mark checks the way a restore checks it (CheckWhoWroteIt),
//     which also requires the header to be canonical, since the mark is all
//     that authenticates the header;
//   - for a split archive, the envelope opens under the first factor,
//     validates, and every subset wrap gives back the content key;
//   - the body decrypts with the content key and holds what was collected.
//
// A wrong mark, or any failure after it, fails the run. An archive with no
// mark is kept but not counted as verified: a restore refuses it unless told
// to accept one nobody can attribute.
func checkAtCreation(result *ExportResult, held atCreation) error {
	if beforeTheCheckAtCreation != nil {
		beforeTheCheckAtCreation(result.Bytes, &held)
	}
	arch, err := DecodeArchive(result.Bytes)
	if err != nil {
		return fmt.Errorf("the archive could not be read back: %w", err)
	}
	if CarriesTheIdentitysSignature(arch.Manifest) {
		if err := checkTheIdentitySigned(arch, held.bek, held.signer); err != nil {
			return fmt.Errorf("the archive's signature by its identity does not check: %w", err)
		}
	}
	if !OnlyOwnersCanOpen(arch.Manifest) {
		return nil
	}
	attributed := true
	if err := CheckWhoWroteIt(arch, held.seed, held.writer); errors.Is(err, ErrArchiveUnattributed) {
		attributed = false
		log.Printf("[backup] archive not counted as verified: it carries no writer's mark, " +
			"so a restore would refuse it unless told to accept one nobody can attribute")
	} else if errors.Is(err, ErrWordsDoNotMatchThisBackup) || errors.Is(err, ErrMarkNotMadeWithTheseWords) {
		// Either way the mark is not the one the words this machine holds
		// make, and at creation there is nobody to ask for other words.
		return fmt.Errorf("the archive's mark of who wrote it does not check against the words " +
			"this machine made it with")
	} else if err != nil {
		return fmt.Errorf("the archive's mark of who wrote it does not check: %w", err)
	}
	if arch.Manifest.BootstrapB64 != "" {
		if err := theSharesGiveBackTheKey(arch, held); err != nil {
			return err
		}
	}
	opened, err := decryptBody(held.bek, arch)
	if err != nil {
		return fmt.Errorf("the archive could not be decrypted with its own content key: %w", err)
	}
	if err := whatCameBackIsWhatWasCollected(opened, &arch.Manifest, held.collected); err != nil {
		return err
	}
	result.VerifiedAtCreation = attributed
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
