package backup

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ExportRequest parameters for creating an archive.
type ExportRequest struct {
	Mnemonic             string
	Passphrase           string // optional — adds passphrase slot
	Tiers                []string
	SnapshotType         string // full | delta
	BIP39Seed            []byte // alternative to Mnemonic (API may pass derived seed)
	GuardianSlots        []KeySlot
	SlotPolicy           SlotPolicy
	Bundle               *PayloadBundle
	ExternalPointers     []ExternalDataPointer
	DeltaStateDigestQB64 string
	// SealToPublicKeys adds one sealed slot per recipient, letting an agent
	// export without ever being told the seed phrase. Any one of them opens
	// the archive.
	SealToPublicKeys [][]byte
	// SealToOwnerBytes are, beside SealToPublicKeys and in its order, the bytes
	// of the owner identity each key belongs to, written in its slot's header
	// (KeySlot.OwnerBytesB64); nil where a key has none. Shorter than the keys,
	// or nil, is the same as nil for those past its end.
	SealToOwnerBytes [][]byte
	// onceSealed is asked, once the body is written and before the header is
	// made, for the state of the chain the header names, and is given each
	// section as it was written. Where it is nil the header names
	// DeltaStateDigestQB64.
	onceSealed func(written []SectionMeta) (string, error)

	// Split, when it names holders, is what makes this archive need the words
	// PLUS shares. Leaving it empty writes an archive of the older shape,
	// openable from a key slot, which is what every existing archive is.
	Split HowTheWayInIsSplit
	// DuressPolicy and AuthenticatorPublicKeys ride in the bootstrap envelope,
	// where a machine with nothing of its own can read them before deciding
	// whether to ask for shares.
	DuressPolicy            []byte
	AuthenticatorPublicKeys []string

	// ArchiveSigner signs the archive as the Identity Agent's own identity
	// (an_archive_is_signed_by_its_identity.go). Where it cannot sign, no
	// archive is made. With none the archive is made without its identity's
	// signature, which no restore takes: Service, the one writer outside this
	// package's tests, always gives one.
	ArchiveSigner ArchiveSigner
}

// ExportResult describes a completed export.
type ExportResult struct {
	Bytes        []byte
	Manifest     Manifest
	Size         int
	Tiers        []string
	SnapshotType string

	// messagingKeysLeftOut is the Collector's MessagingKeysLeftOut.
	messagingKeysLeftOut []string

	// VerifiedAtCreation says the finished bytes carry their identity's
	// signature, and were decrypted with the content key, before it was
	// wiped, and held what was collected. The signature is checked as a
	// restore checks it (the header, the ciphertext's digest, the content
	// key's commitment, and the signature at the header's place) against the
	// key log this Identity Agent holds, not the one the archive carries: the
	// check that the carried log verifies from its founding as the identity's
	// (TheLogCarried) is made by a restore and not here. Set only for an
	// archive whose every slot is sealed to an owner.
	VerifiedAtCreation bool

	// VerifiedBy says how VerifiedAt was earned (VerifiedByThisDeviceKey or
	// VerifiedByContentKeyAtCreation), or is empty with it.
	VerifiedBy string

	// VerifiedAt is set only once the archive has been reopened and its
	// contents checked. An archive that was never verified leaves this empty,
	// so "we made a backup" and "we made a backup that opens" stay separable.
	VerifiedAt string

	// RecoveryByApproval is, for an archive written for an Identity Agent with
	// an owner, RecoveryByApprovalEligible or why the archive is not eligible
	// for a restore by an owner's approval. Empty otherwise.
	RecoveryByApproval string

	// onDisk is, for an archive written to a file and not put in place yet,
	// the file it was written to (placeTheArchive). Bytes is then empty.
	onDisk string
	// apart is, for an archive whose body was written to a file of its own
	// and whose header is held (a_copy_to_carry_leaves_through_a_file.go),
	// those two. Bytes is then empty.
	apart *archiveInTwoParts
	// plain is the digest of the payload sealed in it, which it must open to.
	plain string
}

// hasAWayIn refuses a request for an archive nobody could open.
func (req ExportRequest) hasAWayIn() error {
	if req.Mnemonic == "" && len(req.BIP39Seed) == 0 && len(req.SealToPublicKeys) == 0 {
		return fmt.Errorf("no way to unlock this archive: provide a mnemonic, a bip39 seed, or at least one public key to seal to")
	}
	return nil
}

// CreateArchive builds an encrypted .iab from collected data.
func (c *Collector) CreateArchive(opts CollectOptions, req ExportRequest) (*ExportResult, error) {
	// An archive nobody can open is worse than no archive, so there must be at
	// least one way in. Sealing counts: it needs no secret here, which is the
	// whole point of it.
	if err := req.hasAWayIn(); err != nil {
		return nil, err
	}

	var bundle *PayloadBundle
	var pointers []ExternalDataPointer
	var err error
	if req.Bundle != nil {
		bundle = req.Bundle
		pointers = req.ExternalPointers
	} else {
		bundle, pointers, err = c.Collect(opts)
		if err != nil {
			return nil, err
		}
	}
	return c.createArchive(opts, req, &bodyInMemory{}, func(sink sectionSink) ([]ExternalDataPointer, error) {
		for _, sec := range bundle.Ordered {
			if err := sink.addSection(sec.Name, sec.Data); err != nil {
				return nil, err
			}
		}
		return pointers, nil
	}, bundle)
}

// createArchiveOnDisk makes an archive the way CreateArchive does, written
// to a file as its sections are collected and never held whole
// (a_copy_is_written_a_section_at_a_time.go). The archive is checked, and
// left beside dest under a name no archive has: the caller puts it in place
// (placeTheArchive) or removes it, once it has made its own checks.
func (c *Collector) createArchiveOnDisk(dest string, opts CollectOptions, req ExportRequest) (*ExportResult, error) {
	if err := req.hasAWayIn(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, err
	}
	body, err := newBodyOnDisk(dest)
	if err != nil {
		return nil, err
	}
	result, err := c.createArchive(opts, req, body, func(sink sectionSink) ([]ExternalDataPointer, error) {
		return c.collectInto(opts, sink)
	}, nil)
	if err != nil {
		body.discard()
		return nil, err
	}
	return result, nil
}

// createArchive makes an archive whose payload is the sections fill gives,
// sealed into body as each comes. collected is what was collected, where it
// is held in memory, for the check at creation to compare with; nil where it
// was never held whole (a_copy_is_written_a_section_at_a_time.go).
func (c *Collector) createArchive(opts CollectOptions, req ExportRequest,
	body archiveBody, fill func(sectionSink) ([]ExternalDataPointer, error), collected *PayloadBundle) (*ExportResult, error) {
	if err := req.hasAWayIn(); err != nil {
		return nil, err
	}
	var err error

	// The AID is a label on the manifest, not something the archive depends on,
	// so its absence must not stop a backup. Reaching through a nil store to
	// find that out would panic mid-export and lose the run.
	aid := ""
	if c.Store != nil {
		if identity, _ := c.Store.GetIdentity(); identity != nil {
			aid = identity.AID
		}
	}

	snapshotType := req.SnapshotType
	if snapshotType == "" {
		snapshotType = "full"
	}

	tiers := opts.Tiers
	if len(tiers) == 0 {
		tiers = []string{TierCritical}
	}

	manifest := NewManifest(aid, tiers, snapshotType)
	manifest.DeltaStateDigestQB64 = req.DeltaStateDigestQB64
	// Only a full snapshot holds everything. See Manifest.SelfSufficient.
	manifest.SelfSufficient = snapshotType == SnapshotFull
	if req.SlotPolicy != "" {
		manifest.SlotPolicy = req.SlotPolicy
	}
	// A passphrase makes an archive HARDER to open, never easier.
	//
	// Under the OR policy a passphrase slot wraps the payload key itself, so
	// the passphrase alone opens the archive — a second key, and a far weaker
	// one than a recovery phrase, offline-guessable by anybody holding the
	// file. No caller outside this package's tests ever set a policy, and the
	// default is OR, so every archive any route could produce was in the mode
	// this file's own comments describe as making things easier.
	//
	// Supplying a passphrase now means BOTH factors are required. That is what
	// somebody adding one believes they are getting, and it is the only reading
	// under which adding a secret is not a downgrade.
	if req.Passphrase != "" && req.SlotPolicy == "" {
		manifest.SlotPolicy = PolicyAND
	}

	bek, err := NewBEK()
	if err != nil {
		return nil, err
	}
	// The content key lives only here: wrapped into the slots, used for the
	// check at creation, and wiped on every way out.
	defer wipe(bek)

	payloadNonce, err := randomBytes(GCMNonceLen)
	if err != nil {
		return nil, err
	}
	sealed, err := sealThePayload(bek, payloadNonce, body, fill)
	if err != nil {
		return nil, err
	}
	manifest.ExternalPointers = sealed.pointers
	manifest.Sections = sealed.sections
	if req.onceSealed != nil {
		if manifest.DeltaStateDigestQB64, err = req.onceSealed(sealed.sections); err != nil {
			return nil, err
		}
	}
	manifest.PayloadNonceB64 = EncodeB64(payloadNonce)
	// Where the archive is signed is read from the key log collected for it.
	if collected == nil {
		collected = sealed.keyLog
	}

	// An archive whose way in is split across holders.
	//
	// The body key goes into the shares and NOWHERE ELSE — no seed slot, no
	// passphrase slot, no sealed slot. That is the whole change: leave a slot
	// wrapping it and the recovery words open the body directly, and every
	// share becomes decoration. So this returns here rather than falling
	// through to the slot-writing below.
	//
	// What the words do open is the bootstrap envelope: who holds a share and
	// where to reach them, the duress policy a blank machine must be able to
	// consult before asking anyone, and the wraps that k shares reassemble.
	if len(req.Split.Holders) > 0 {
		// A passphrase or a guardian slot alongside shares is refused rather
		// than dropped. Both would be a second independent way in, which is
		// the one thing this design does not allow anywhere; making either of
		// them a share instead is real work and is not done.
		//
		// Sealing is different, and is the case this whole path exists for —
		// see below.
		if len(req.GuardianSlots) > 0 || req.Passphrase != "" {
			return nil, fmt.Errorf(
				"this backup is protected by shares, which cannot yet be combined with " +
					"a passphrase or a guardian slot")
		}
		if req.Split.OnlyShareIsAPassphrase() {
			// An attacker holds the file and can try every short secret
			// offline, without asking anybody and without anything noticing.
			// As the only share that is a way in rather than a share.
			return nil, fmt.Errorf(
				"a passphrase cannot be the only thing protecting this backup besides the " +
					"recovery words: add a device or a person")
		}

		// THE FIRST FACTOR — the thing the shares are combined with.
		//
		// It used to be the key the recovery words derive, full stop, which
		// meant only a machine that had been told the words could write a
		// share-protected archive. A paired computer never is: it holds the
		// owner's PUBLIC key so it can write backups it cannot read, and that
		// is the point of it. So its archives could not be share-protected at
		// all — and since the owner's sealing key comes from their seed, the
		// words alone still opened them. The hole this design closes for a
		// phone was left open for the computer beside it.
		//
		// So the first factor is now either of two things, and everything
		// after this point is identical for both:
		//
		//   the words          — this machine knows them, and the key they
		//                        derive is the factor
		//   a sealed secret    — this machine does not, so it invents one and
		//                        seals it to the owner. The owner reaches it
		//                        from their own seed, and nobody else can.
		//
		// Either way the BODY key is in the shares and nowhere else, so a slot
		// yields something useless on its own. That is the same arrangement
		// the passphrase slot already documents for AND.
		firstFactor, slots, err := theFirstFactor(req)
		if err != nil {
			return nil, err
		}
		// Held for the check at creation, and wiped on every way out.
		defer wipe(firstFactor)

		sealedShares, wraps, secrets, err := splitTheWayIn(bek, firstFactor, req.Split)
		defer func() {
			for _, sec := range secrets {
				wipe(sec)
			}
		}()
		if err != nil {
			return nil, err
		}
		env := WhatTheWordsOpen{
			IdentityAID:             manifest.IdentityAID,
			Split:                   req.Split,
			SealedShares:            sealedShares,
			SubsetWraps:             wraps,
			DuressPolicy:            req.DuressPolicy,
			AuthenticatorPublicKeys: req.AuthenticatorPublicKeys,
		}
		if err := env.Validate(); err != nil {
			return nil, err
		}
		envPlain, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		bootKEK := DeriveBootstrapKEKFrom(firstFactor)
		envCipher, envNonce, err := EncryptPayload(bootKEK, PadEnvelope(envPlain))
		wipe(bootKEK)
		if err != nil {
			return nil, err
		}
		manifest.BootstrapB64 = EncodeB64(envCipher)
		manifest.BootstrapNonceB64 = EncodeB64(envNonce)
		// The slots carry the FIRST FACTOR, never the body key. Stated rather
		// than relied upon: returning here is what keeps the ordinary
		// slot-writing below from running.
		manifest.KeySlots = slots
		manifest.SlotPolicy = PolicyAND
		manifest.FormatVersion = formatVersionFor(manifest.KeySlots)
		if err := signedWhereThereIsASigner(&manifest, sealed.ciphertextDigest, bek, req.ArchiveSigner, collected); err != nil {
			return nil, err
		}

		result, err := body.finish(manifest, tiers, snapshotType)
		if result != nil {
			result.plain = sealed.plain
		}
		return checkedAtCreation(result, err, atCreation{
			bek: bek, collected: collected, plain: sealed.plain, firstFactor: firstFactor, shares: secrets, signer: req.ArchiveSigner})
	}

	// Under AND, the slots stop holding the payload key and hold this instead.
	// Opening a slot then yields a secret that is useless on its own, and the
	// payload key is reached only by combining it with the passphrase.
	//
	// Everything below writes `slotSecret` into slots without knowing which
	// mode it is in, so there is exactly one place where OR and AND differ —
	// here — rather than a branch in every slot type.
	requireAll := manifest.SlotPolicy == PolicyAND
	slotSecret := bek
	if requireAll {
		if req.Passphrase == "" {
			return nil, fmt.Errorf("an AND archive needs a passphrase as its second factor, and none was given")
		}
		if slotSecret, err = NewBEK(); err != nil {
			return nil, err
		}
	}

	// Seed slot — only when the caller actually holds the seed. An agent
	// exporting on a machine it does not own has no seed to offer, and asking
	// it for one is the thing sealing exists to avoid.
	var bip39Seed []byte
	if len(req.BIP39Seed) > 0 {
		bip39Seed = req.BIP39Seed
	} else if req.Mnemonic != "" {
		bip39Seed, err = MnemonicToBIP39Seed(req.Mnemonic, "")
		if err != nil {
			return nil, err
		}
	}
	if len(bip39Seed) > 0 {
		seedKEK, err := DeriveBackupKEK(bip39Seed)
		if err != nil {
			return nil, err
		}
		wrapped, nonce, err := WrapBEK(seedKEK, slotSecret)
		if err != nil {
			return nil, err
		}
		manifest.KeySlots = append(manifest.KeySlots, KeySlot{
			Type:          SlotSeedHD,
			Policy:        manifest.SlotPolicy,
			WrappedBEKB64: EncodeB64(wrapped),
			NonceB64:      EncodeB64(nonce),
		})
	}

	// Sealed slots — one per recipient, any of which opens the archive.
	for i, recipientPub := range req.SealToPublicKeys {
		slot, err := sealedSlotFor(i, recipientPub, req.ownerBytesOf(i), slotSecret, manifest.SlotPolicy)
		if err != nil {
			return nil, err
		}
		manifest.KeySlots = append(manifest.KeySlots, slot)
	}

	// The passphrase. Under OR it is another door; under AND it is the second
	// lock on every door there is.
	//
	// Writing a passphrase SLOT under AND would undo the whole thing — the slot
	// holds the payload key, so anyone with the passphrase alone would walk in
	// past the very requirement the archive claims to enforce. So under AND the
	// passphrase gets no slot at all. It only ever appears combined.
	if req.Passphrase != "" {
		params := DefaultArgon2Params()
		manifest.Argon2Params = &params
		salt, err := randomBytes(Argon2SaltLen)
		if err != nil {
			return nil, err
		}
		passKEK, err := DerivePassphraseKEK(req.Passphrase, salt, params)
		if err != nil {
			return nil, err
		}

		if requireAll {
			combined, err := CombineFactors(slotSecret, passKEK)
			if err != nil {
				return nil, err
			}
			wrappedAnd, nonceAnd, err := WrapBEK(combined, bek)
			if err != nil {
				return nil, err
			}
			manifest.AndWrappedBEKB64 = EncodeB64(wrappedAnd)
			manifest.AndNonceB64 = EncodeB64(nonceAnd)
			// The salt still has to travel, or the passphrase cannot be turned
			// back into the same key. It rides on a slot that unlocks nothing.
			manifest.KeySlots = append(manifest.KeySlots, KeySlot{
				Type:          SlotPassphrase,
				Policy:        PolicyAND,
				Argon2SaltB64: EncodeB64(salt),
			})
		} else {
			wrappedP, nonceP, err := WrapBEK(passKEK, bek)
			if err != nil {
				return nil, err
			}
			manifest.KeySlots = append(manifest.KeySlots, KeySlot{
				Type:          SlotPassphrase,
				Policy:        PolicyOR,
				WrappedBEKB64: EncodeB64(wrappedP),
				NonceB64:      EncodeB64(nonceP),
				Argon2SaltB64: EncodeB64(salt),
			})
		}
	}

	manifest.KeySlots = append(manifest.KeySlots, req.GuardianSlots...)
	manifest.FormatVersion = formatVersionFor(manifest.KeySlots)

	if err := signedWhereThereIsASigner(&manifest, sealed.ciphertextDigest, bek, req.ArchiveSigner, collected); err != nil {
		return nil, err
	}

	result, err := body.finish(manifest, tiers, snapshotType)
	if result != nil {
		result.plain = sealed.plain
	}
	result, err = checkedAtCreation(result, err, atCreation{bek: bek, collected: collected, plain: sealed.plain, signer: req.ArchiveSigner})
	if result != nil && req.ArchiveSigner != nil {
		result.RecoveryByApproval = recoveryByApproval(result.Manifest)
	}
	return result, err
}

// signedWhereThereIsASigner signs the finished header as the identity, last,
// since the signature covers the rest of it. A signer that cannot sign fails
// the archive: one written without its identity's signature is refused by
// every restore, so none is written.
func signedWhereThereIsASigner(m *Manifest, ciphertextDigest string, bek []byte, signer ArchiveSigner, collected *PayloadBundle) error {
	if signer == nil {
		return nil
	}
	if err := signAsTheIdentityOver(m, ciphertextDigest, bek, signer, collected); err != nil {
		return fmt.Errorf("the archive could not be signed by its identity, so it is not written: %w", err)
	}
	return nil
}

// checkedAtCreation runs checkAtCreation on what finishArchive produced: the
// encoded bytes that are returned, and so written and sent, unchanged.
func checkedAtCreation(result *ExportResult, err error, held atCreation) (*ExportResult, error) {
	if err != nil {
		return nil, err
	}
	if cerr := checkAtCreation(result, held); cerr != nil {
		return nil, fmt.Errorf("backup failed verification and was not kept: %w", cerr)
	}
	return result, nil
}

func finishArchive(manifest Manifest, ciphertext []byte, tiers []string, snapshotType string) (*ExportResult, error) {
	arch := &ArchiveFile{Manifest: manifest, Ciphertext: ciphertext}
	raw, err := EncodeArchive(arch)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		Bytes:        raw,
		Manifest:     manifest,
		Size:         len(raw),
		Tiers:        tiers,
		SnapshotType: snapshotType,
	}, nil
}

// OpenArchive decrypts an .iab using the first matching key slot.
type OpenRequest struct {
	Mnemonic   string
	Passphrase string
	BIP39Seed  []byte
	// SealPrivateKey opens a sealed slot directly. It is not normally needed:
	// a mnemonic or seed derives the same key, so recovery from the phrase
	// alone works without the caller knowing sealing exists.
	SealPrivateKey []byte
	// Shares are what holders returned, keyed by holder id. Needed only for an
	// archive that was written with a split; ignored otherwise.
	Shares map[string][]byte
}

// ErrNeedsShares says the recovery words were right and are not enough.
//
// It is a distinct error rather than a general refusal because it is the one
// thing somebody in the middle of a recovery has to be told plainly, and
// because it is not a failure — it is the design working. What it carries is
// what a screen needs to say next: who to ask, and how many of them.
type ErrNeedsShares struct {
	Bootstrap *WhatTheWordsOpen
	Gathered  int
}

func (e *ErrNeedsShares) Error() string {
	if e.Bootstrap == nil {
		// Formatting an error must not be the thing that brings an agent down,
		// least of all one being read by somebody mid-recovery.
		return "the recovery words are right; this backup also needs shares"
	}
	return fmt.Sprintf(
		"the recovery words are right; this backup also needs %d of %d shares, and %d have been gathered",
		e.Bootstrap.Split.Needed, len(e.Bootstrap.Split.Holders), e.Gathered)
}

// OpenBootstrap opens the envelope the recovery words alone open.
//
// This is the whole of what a stolen phrase now gets: who holds a share and
// where to reach them, the duress policy, and wraps that are useless without
// k shares. A machine recovering an identity reads this FIRST, because it has
// nothing of its own to tell it who to ask.
//
// An archive written before shares existed has no such envelope, and that
// absence is not an error — it is how an old archive says its body can still
// be opened from a key slot.
func OpenBootstrap(data []byte, req OpenRequest) (*WhatTheWordsOpen, *Manifest, error) {
	arch, err := DecodeArchive(data)
	if err != nil {
		return nil, nil, err
	}
	if arch.Manifest.BootstrapB64 == "" {
		return nil, &arch.Manifest, nil
	}
	seed, err := seedFrom(req)
	if err != nil {
		return nil, &arch.Manifest, err
	}
	env, err := openBootstrapWith(seed, &arch.Manifest)
	if err != nil {
		return nil, &arch.Manifest, err
	}
	return env, &arch.Manifest, nil
}

func seedFrom(req OpenRequest) ([]byte, error) {
	if len(req.BIP39Seed) > 0 {
		return req.BIP39Seed, nil
	}
	if req.Mnemonic == "" {
		return nil, fmt.Errorf("no recovery words were given")
	}
	return MnemonicToBIP39Seed(req.Mnemonic, "")
}

// ErrWordsDoNotOpen refuses the words given for a bootstrap envelope: a phrase
// that opens no envelope and a phrase that opens the wrong identity are both
// this one refusal.
//
// A named error rather than a sentence, because a front end must tell it from
// the other answers a wrong-looking phrase can be given (see RefusalCode), and
// matching on the English sentence breaks when the wording changes.
var ErrWordsDoNotOpen = errors.New("those words do not open this backup")

// ErrPassphraseRequired refuses to open an AND archive with no passphrase.
var ErrPassphraseRequired = errors.New("this archive requires a passphrase as well as a key, and none was given")

// ErrSharesDoNotOpen is enough shares that do not open the archive. The words
// opened its envelope, so they are not what failed.
type ErrSharesDoNotOpen struct{ Gathered int }

func (e *ErrSharesDoNotOpen) Error() string {
	return fmt.Sprintf("%d share(s) came back, which is enough, and they do not open this "+
		"backup — at least one holder returned something that is not its share", e.Gathered)
}

// ErrPassphraseDidNotOpen is a passphrase that did not open the second layer of
// an archive that requires both factors.
var ErrPassphraseDidNotOpen = errors.New("the passphrase did not open the second layer")

// firstFactorFrom recovers the secret the shares were combined with.
//
// The owner reaches it either way. When the words wrote the archive, the key
// they derive IS the factor. When a machine that had never been told them
// wrote it, the factor was sealed to the owner — and the key that opens that
// seal comes from the same seed, so the person is asked for nothing extra.
// What changed is that reaching it stopped being enough.
func firstFactorFrom(seed []byte, manifest *Manifest) ([]byte, error) {
	if len(manifest.KeySlots) == 0 {
		return DeriveBackupKEK(seed)
	}
	// The words' own key, or the owner key of any owner identity they minted
	// (openSealedWithSeed). Which index opened it is not said.
	return openSealedWithSeed(seed, manifest.KeySlots)
}

func openBootstrapWith(seed []byte, manifest *Manifest) (*WhatTheWordsOpen, error) {
	firstFactor, err := firstFactorFrom(seed, manifest)
	if err != nil {
		return nil, err
	}
	return openBootstrapWithFactor(firstFactor, manifest)
}

// openBootstrapWithFactor opens the envelope with the first factor itself.
func openBootstrapWithFactor(firstFactor []byte, manifest *Manifest) (*WhatTheWordsOpen, error) {
	bootKEK := DeriveBootstrapKEKFrom(firstFactor)
	defer wipe(bootKEK)
	cipher, err := DecodeB64(manifest.BootstrapB64)
	if err != nil {
		return nil, fmt.Errorf("read the envelope: %w", err)
	}
	nonce, err := DecodeB64(manifest.BootstrapNonceB64)
	if err != nil {
		return nil, fmt.Errorf("read the envelope: %w", err)
	}
	plain, err := DecryptPayload(bootKEK, cipher, nonce)
	if err != nil {
		// The same message a wrong phrase has always produced. A phrase that
		// opens no envelope and a phrase that opens the wrong identity are
		// both "these words do not open this backup".
		return nil, ErrWordsDoNotOpen
	}
	unpadded, err := UnpadEnvelope(plain)
	if err != nil {
		return nil, fmt.Errorf("this backup's envelope could not be read: %w", err)
	}
	var env WhatTheWordsOpen
	if err := json.Unmarshal(unpadded, &env); err != nil {
		return nil, fmt.Errorf("this backup's envelope could not be read: %w", err)
	}
	return &env, nil
}

// OpenArchive decrypts an archive and checks its sections against its header.
// It is the lock and nothing more: it says nothing of who made the archive,
// and a restore never calls it. A restore opens an archive with OpenSigned,
// which checks its identity's signature.
func OpenArchive(data []byte, req OpenRequest) (*PayloadBundle, *Manifest, error) {
	arch, err := DecodeArchive(data)
	if err != nil {
		return nil, nil, err
	}
	bundle, bek, manifest, err := openArchiveFile(arch, req)
	wipe(bek)
	return bundle, manifest, err
}

// openArchiveFile is OpenArchive on a decoded archive, and answers the
// content key it opened it with for the caller to check against the header's
// commitment, and to wipe.
func openArchiveFile(arch *ArchiveFile, req OpenRequest) (*PayloadBundle, []byte, *Manifest, error) {
	bek, failed, err := theContentKey(arch, req)
	if err != nil {
		return nil, nil, failed, err
	}
	bundle, err := decryptBody(bek, arch)
	if err != nil {
		wipe(bek)
		if arch.Manifest.BootstrapB64 != "" {
			return nil, nil, &arch.Manifest, err
		}
		return nil, nil, nil, err
	}
	return bundle, bek, &arch.Manifest, nil
}

// theContentKey is the content key the request opens the archive's header
// to, before anything of its body is read; with the header where the refusal
// is about it, as openArchiveFile answers it.
func theContentKey(arch *ArchiveFile, req OpenRequest) ([]byte, *Manifest, error) {
	// Before anything else, including the split path below. This used to sit
	// after it, so an archive from a future version reported "you need more
	// shares" rather than "this build cannot read this", and somebody would
	// have gone looking for holders instead of an update.
	if arch.Manifest.FormatVersion > FormatVersion {
		return nil, &arch.Manifest, fmt.Errorf(
			"this backup was made by a newer version of the software (format %d, this "+
				"build understands %d) — update the software and try again",
			arch.Manifest.FormatVersion, FormatVersion)
	}
	// A header that carries owner bytes says version 2, so a reader built
	// before them says to update rather than missing them. One that says less
	// was not written by this software.
	if arch.Manifest.FormatVersion == formatVersionOne && formatVersionFor(arch.Manifest.KeySlots) != formatVersionOne {
		return nil, &arch.Manifest, fmt.Errorf("this backup's header carries owner bytes but says format %d, "+
			"which never carries them, so it is not opened", arch.Manifest.FormatVersion)
	}
	// Before any slot is tried: which one is tried first, and whether it is
	// the passphrase's, does not change what the file is.
	if arch.Manifest.Argon2Params != nil {
		if err := arch.Manifest.Argon2Params.check(); err != nil {
			return nil, &arch.Manifest, err
		}
	}
	if err := onePassphraseSlot(arch.Manifest.KeySlots); err != nil {
		return nil, &arch.Manifest, err
	}

	// An archive whose way in is split across holders. The words open the
	// envelope; the body needs k shares, and there is no key slot holding the
	// body key — that is what makes the shares load-bearing rather than
	// decorative.
	if arch.Manifest.BootstrapB64 != "" {
		seed, err := seedFrom(req)
		if err != nil {
			return nil, &arch.Manifest, err
		}
		env, err := openBootstrapWith(seed, &arch.Manifest)
		if err != nil {
			return nil, &arch.Manifest, err
		}
		firstFactor, err := firstFactorFrom(seed, &arch.Manifest)
		if err != nil {
			return nil, &arch.Manifest, err
		}
		bek, err := ReassembleTheWayIn(firstFactor, req.Shares, env.SubsetWraps)
		if err != nil {
			// Enough shares that did not work is a DIFFERENT thing from too
			// few, and saying "you need 2 of 3 and have 3" is both false and
			// hides the one condition the owner most needs told — that a
			// holder handed back something wrong.
			if len(req.Shares) >= env.Split.Needed {
				return nil, &arch.Manifest, &ErrSharesDoNotOpen{Gathered: len(req.Shares)}
			}
			return nil, &arch.Manifest, &ErrNeedsShares{
				Bootstrap: env, Gathered: len(req.Shares),
			}
		}
		return bek, &arch.Manifest, nil
	}

	_, err := DecodeB64(arch.Manifest.PayloadNonceB64)
	if err != nil {
		return nil, nil, err
	}

	var bip39Seed []byte
	if len(req.BIP39Seed) > 0 {
		bip39Seed = req.BIP39Seed
	} else if req.Mnemonic != "" {
		bip39Seed, err = MnemonicToBIP39Seed(req.Mnemonic, "")
		if err != nil {
			return nil, nil, err
		}
	}

	// The sealing key comes from the same seed the phrase produces, so somebody
	// recovering with nothing but their words opens a sealed archive without
	// having to supply anything extra.
	// Read once, before anything is tried, because it changes what a slot
	// yielding a secret actually means.
	requireAll := arch.Manifest.SlotPolicy == PolicyAND
	if requireAll && req.Passphrase == "" {
		return nil, nil, ErrPassphraseRequired
	}

	// A seed opens a sealed slot with its own key or, where it owns the
	// Identity Agent that wrote the archive, with the key of the owner identity
	// whose bytes a slot carries; both are tried once, over every sealed slot.
	sealPriv := req.SealPrivateKey
	sealedTried := false

	var bek []byte
	var unwrapErr error
	for _, slot := range arch.Manifest.KeySlots {
		switch slot.Type {
		case SlotSealedX25519:
			if len(sealPriv) == 0 {
				if sealedTried || len(bip39Seed) == 0 {
					continue
				}
				sealedTried = true
				bek, unwrapErr = openSealedWithSeed(bip39Seed, arch.Manifest.KeySlots)
				break
			}
			ephPub, err := DecodeB64(slot.EphemeralPubB64)
			if err != nil {
				continue
			}
			wrapped, err := DecodeB64(slot.WrappedBEKB64)
			if err != nil {
				continue
			}
			slotNonce, err := DecodeB64(slot.NonceB64)
			if err != nil {
				continue
			}
			// A slot meant for a different recipient fails its authentication
			// tag rather than yielding anything, so walking past it is safe —
			// that is what lets an archive carry one slot per owner without
			// saying which is whose.
			bek, unwrapErr = UnsealBEK(sealPriv, ephPub, wrapped, slotNonce)
		case SlotSeedHD:
			if len(bip39Seed) == 0 {
				continue
			}
			kek, err := DeriveBackupKEK(bip39Seed)
			if err != nil {
				unwrapErr = err
				continue
			}
			bek, unwrapErr = tryUnwrapSlot(kek, slot)
		case SlotPassphrase:
			// Under AND this slot carries only the salt and unlocks nothing.
			// Treating it as a way in is precisely the bypass AND exists to
			// prevent, so it is skipped rather than tried.
			if requireAll {
				continue
			}
			if req.Passphrase == "" || arch.Manifest.Argon2Params == nil {
				continue
			}
			salt, err := DecodeB64(slot.Argon2SaltB64)
			if err != nil {
				continue
			}
			kek, err := DerivePassphraseKEK(req.Passphrase, salt, *arch.Manifest.Argon2Params)
			if err != nil {
				continue
			}
			bek, unwrapErr = tryUnwrapSlot(kek, slot)
		default:
			continue
		}
		if bek != nil {
			break
		}
	}
	if bek == nil {
		// Words that open no slot are the words refusal, whichever slot it
		// was: a mistyped phrase is the ordinary case, and a screen asks for
		// the words again on this and on nothing else.
		if len(bip39Seed) > 0 && unwrapErr != nil {
			return nil, nil, fmt.Errorf("%w: no key slot unlocked: %w", ErrWordsDoNotOpen, unwrapErr)
		}
		if len(bip39Seed) > 0 {
			return nil, nil, fmt.Errorf("%w: no key slot unlocked", ErrWordsDoNotOpen)
		}
		if unwrapErr != nil {
			return nil, nil, fmt.Errorf("no key slot unlocked: %w", unwrapErr)
		}
		return nil, nil, fmt.Errorf("no key slot unlocked")
	}

	// Under AND, what came out of the slot is not the payload key — it is one
	// half. Without the passphrase the archive stays shut here, which is the
	// entire difference between saying AND and meaning it.
	if requireAll {
		combined, err := combineWithPassphrase(bek, req.Passphrase, &arch.Manifest)
		if err != nil {
			return nil, nil, err
		}
		wrapped, err := DecodeB64(arch.Manifest.AndWrappedBEKB64)
		if err != nil {
			return nil, nil, fmt.Errorf("this archive requires two factors but its second layer is unreadable: %w", err)
		}
		andNonce, err := DecodeB64(arch.Manifest.AndNonceB64)
		if err != nil {
			return nil, nil, fmt.Errorf("this archive requires two factors but its second layer is unreadable: %w", err)
		}
		if len(andNonce) != GCMNonceLen {
			return nil, nil, fmt.Errorf("this archive requires two factors but its second layer is unreadable: "+
				"its nonce is %d bytes, not %d", len(andNonce), GCMNonceLen)
		}
		if bek, err = UnwrapBEK(combined, wrapped, andNonce); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrPassphraseDidNotOpen, err)
		}
	}

	return bek, &arch.Manifest, nil
}

// onePassphraseSlot refuses more than one passphrase slot as a damaged
// archive's. An archive has one passphrase, so the writer makes one slot for
// it, and a passphrase is then stretched once however an archive is opened.
func onePassphraseSlot(slots []KeySlot) error {
	n := 0
	for _, slot := range slots {
		if slot.Type == SlotPassphrase {
			n++
		}
	}
	if n > 1 {
		return fmt.Errorf("%w: it has %d passphrase slots, and an archive has at most one", ErrArchiveDamaged, n)
	}
	return nil
}

func tryUnwrapSlot(kek []byte, slot KeySlot) ([]byte, error) {
	wrapped, err := DecodeB64(slot.WrappedBEKB64)
	if err != nil {
		return nil, err
	}
	nonce, err := DecodeB64(slot.NonceB64)
	if err != nil {
		return nil, err
	}
	return UnwrapBEK(kek, wrapped, nonce)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// combineWithPassphrase joins the secret a slot yielded with the passphrase, to
// produce the key that opens an AND archive's second layer.
//
// The salt travels on the passphrase slot even though that slot unlocks
// nothing, because without it the same passphrase produces a different key and
// the archive is unopenable by anybody, including its owner.
func combineWithPassphrase(slotSecret []byte, passphrase string, manifest *Manifest) ([]byte, error) {
	if manifest.Argon2Params == nil {
		return nil, fmt.Errorf("this archive requires a passphrase but records no parameters for deriving it")
	}
	for _, slot := range manifest.KeySlots {
		if slot.Type != SlotPassphrase || slot.Argon2SaltB64 == "" {
			continue
		}
		salt, err := DecodeB64(slot.Argon2SaltB64)
		if err != nil {
			return nil, fmt.Errorf("this archive's passphrase salt is unreadable: %w", err)
		}
		passKEK, err := DerivePassphraseKEK(passphrase, salt, *manifest.Argon2Params)
		if err != nil {
			return nil, err
		}
		return CombineFactors(slotSecret, passKEK)
	}
	return nil, fmt.Errorf("this archive requires a passphrase but carries no salt to derive it with")
}

// decryptBody opens the main envelope and checks it against the manifest.
//
// The same integrity check the slot path performs, kept in one place so that
// the split path cannot quietly skip it. An archive that decrypts and does not
// match its own manifest is a partial restore waiting to be mistaken for a
// whole one.
func decryptBody(bek []byte, arch *ArchiveFile) (*PayloadBundle, error) {
	nonce, err := DecodeB64(arch.Manifest.PayloadNonceB64)
	if err != nil {
		return nil, err
	}
	plain, err := DecryptPayload(bek, arch.Ciphertext, nonce)
	if err != nil {
		return nil, err
	}
	// The whole decrypted body, wiped once its sections are read out: they
	// are copies, and the caller wipes those.
	defer clear(plain)
	bundle, err := DeserializePayloadBundle(plain)
	if err != nil {
		return nil, err
	}
	if err := arch.Manifest.ValidateSections(bundle); err != nil {
		return nil, fmt.Errorf("integrity check failed: %w", err)
	}
	return bundle, nil
}

// theFirstFactor produces the secret the shares are combined with, and any key
// slots needed to reach it.
//
// Two cases, and which one applies is decided by what the machine writing the
// backup actually holds rather than by a setting:
//
//   - It knows the recovery words. The key they derive IS the factor, and no
//     slot is written, because a slot would be a second way to the same secret
//     and this design has no second ways.
//   - It does not. It invents a secret, seals it to the owner's public keys,
//     and that is the factor. The owner reaches it from their own seed. This
//     is what lets a paired computer — which is never told the words — write a
//     backup that is share-protected and that it still cannot read.
func theFirstFactor(req ExportRequest) (secret []byte, slots []KeySlot, err error) {
	// Sealing decides, and it decides even when the words are also known.
	//
	// Taking the words whenever they are available would drop the recipients
	// silently — the export path always passes them, so every archive it wrote
	// would name recipients who could not open it. And sealing the
	// words-derived key itself is not the answer either: that key has other
	// uses, and handing it to a recipient gives them more than the one archive
	// they were meant to reach.
	//
	// So: recipients present means an invented secret sealed to each of them,
	// which gives every recipient exactly one archive and nothing else.
	if len(req.SealToPublicKeys) == 0 {
		seed := req.BIP39Seed
		if len(seed) == 0 && req.Mnemonic != "" {
			if seed, err = MnemonicToBIP39Seed(req.Mnemonic, ""); err != nil {
				return nil, nil, err
			}
		}
		// No unreachable branch here for "neither words nor recipients".
		// CreateArchive refuses that at its own door, before this is called,
		// and a second message for the same condition is one that can never be
		// read and can quietly rot.
		kek, err := DeriveBackupKEK(seed)
		return kek, nil, err
	}

	secret, err = NewBEK()
	if err != nil {
		return nil, nil, err
	}
	for i, recipientPub := range req.SealToPublicKeys {
		// AND, because opening this slot yields the first factor and not the
		// archive. Anybody who reaches it still needs the shares.
		slot, serr := sealedSlotFor(i, recipientPub, req.ownerBytesOf(i), secret, PolicyAND)
		if serr != nil {
			return nil, nil, serr
		}
		slots = append(slots, slot)
	}
	return secret, slots, nil
}

// ownerBytesOf is the owner identity's bytes for the i-th key sealed to, or nil.
func (req ExportRequest) ownerBytesOf(i int) []byte {
	if i < len(req.SealToOwnerBytes) {
		return req.SealToOwnerBytes[i]
	}
	return nil
}

// sealedSlotFor seals secret to recipientPub, with the owner identity's bytes
// in the slot's header where the key has them.
func sealedSlotFor(i int, recipientPub, ownerBytes, secret []byte, policy SlotPolicy) (KeySlot, error) {
	if ownerBytes != nil && len(ownerBytes) != OwnerBytesLen {
		return KeySlot{}, fmt.Errorf("the owner bytes of recipient %d are %d bytes, not %d", i, len(ownerBytes), OwnerBytesLen)
	}
	ephPub, wrapped, nonce, err := SealBEK(recipientPub, secret)
	if err != nil {
		return KeySlot{}, fmt.Errorf("seal to recipient %d: %w", i, err)
	}
	slot := KeySlot{
		Type:            SlotSealedX25519,
		Policy:          policy,
		WrappedBEKB64:   EncodeB64(wrapped),
		NonceB64:        EncodeB64(nonce),
		EphemeralPubB64: EncodeB64(ephPub),
	}
	if ownerBytes != nil {
		slot.OwnerBytesB64 = EncodeB64(ownerBytes)
	}
	return slot, nil
}
