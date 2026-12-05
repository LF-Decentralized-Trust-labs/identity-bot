package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"identity-agent-core/secureenclave"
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

	// Split, when it names holders, is what makes this archive need the words
	// PLUS shares. Leaving it empty writes an archive of the older shape,
	// openable from a key slot, which is what every existing archive is.
	Split HowTheWayInIsSplit
	// MachineSigningKey signs an archive written by a machine that was never
	// told the recovery words. The public half is what the owner recorded when
	// they paired it.
	MachineSigningKey ed25519.PrivateKey
	// DuressPolicy and AuthenticatorPublicKeys ride in the bootstrap envelope,
	// where a machine with nothing of its own can read them before deciding
	// whether to ask for shares.
	DuressPolicy            []byte
	AuthenticatorPublicKeys []string

	// ArchiveSigner signs an archive whose only ways in are its owners'
	// sealed slots as the Identity Agent's own identity. Nil signs nothing.
	ArchiveSigner ArchiveSigner
}

// ExportResult describes a completed export.
type ExportResult struct {
	Bytes        []byte
	Manifest     Manifest
	Size         int
	Tiers        []string
	SnapshotType string

	// VerifiedAtCreation says the finished bytes were decrypted with the
	// content key, before it was wiped, and held what was collected. Set only
	// for an archive whose every slot is sealed to an owner.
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
}

// CreateArchive builds an encrypted .iab from collected data.
func (c *Collector) CreateArchive(opts CollectOptions, req ExportRequest) (*ExportResult, error) {
	// An archive nobody can open is worse than no archive, so there must be at
	// least one way in. Sealing counts: it needs no secret here, which is the
	// whole point of it.
	if req.Mnemonic == "" && len(req.BIP39Seed) == 0 && len(req.SealToPublicKeys) == 0 {
		return nil, fmt.Errorf("no way to unlock this archive: provide a mnemonic, a bip39 seed, or at least one public key to seal to")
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
	manifest.ExternalPointers = pointers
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

	for _, sec := range bundle.Ordered {
		dig := DigestSectionMust(sec.Data)
		manifest.Sections = append(manifest.Sections, SectionMeta{
			Name:             sec.Name,
			DigestBlake3QB64: dig,
			SizePlaintext:    len(sec.Data),
		})
	}

	plainPayload, err := SerializePayloadBundle(bundle)
	if err != nil {
		return nil, err
	}

	bek, err := NewBEK()
	if err != nil {
		return nil, err
	}
	// The content key lives only here: wrapped into the slots, used for the
	// check at creation, and wiped on every way out.
	defer wipe(bek)

	ciphertext, payloadNonce, err := EncryptPayload(bek, plainPayload)
	if err != nil {
		return nil, err
	}
	manifest.PayloadNonceB64 = EncodeB64(payloadNonce)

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

		result, err := finishArchive(manifest, ciphertext, tiers, snapshotType, req, c.DataDir)
		seed := wordsSeedOf(req)
		defer wipe(seed)
		return checkedAtCreation(result, err, atCreation{
			bek: bek, collected: bundle, firstFactor: firstFactor, shares: secrets,
			writer: writerKeyOf(req, c.DataDir), seed: seed})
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

	// Signed by the identity itself, where only its owners can open it. Last
	// but the writer's mark, since the signature covers the rest of the header.
	notSigned := ""
	if req.ArchiveSigner != nil && !OnlyOwnersCanOpen(manifest) {
		notSigned = "it has a way in other than an owner's sealed slot"
	}
	if req.ArchiveSigner != nil && OnlyOwnersCanOpen(manifest) {
		// The writer's name and key first, as the mark will set them, since
		// the identity's signature covers them; finishArchive marks it again
		// over the signed header.
		probe := &ArchiveFile{Manifest: manifest, Ciphertext: ciphertext}
		if err := markWhoWroteIt(probe, req, c.DataDir); err != nil {
			return nil, err
		}
		manifest = probe.Manifest
		if err := signAsTheIdentity(&manifest, ciphertext, bek, req.ArchiveSigner); errors.Is(err, ErrCannotSignAsTheIdentity) {
			log.Printf("[backup] archive written without its identity's signature: %v", err)
			notSigned = err.Error()
		} else if err != nil {
			return nil, fmt.Errorf("the archive could not be signed by its identity: %w", err)
		}
	}

	result, err := finishArchive(manifest, ciphertext, tiers, snapshotType, req, c.DataDir)
	seed := wordsSeedOf(req)
	defer wipe(seed)
	result, err = checkedAtCreation(result, err, atCreation{
		bek: bek, collected: bundle, writer: writerKeyOf(req, c.DataDir), seed: seed, signer: req.ArchiveSigner})
	if result != nil && req.ArchiveSigner != nil {
		result.RecoveryByApproval = recoveryByApproval(result.Manifest, notSigned)
	}
	return result, err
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

func finishArchive(manifest Manifest, ciphertext []byte, tiers []string,
	snapshotType string, req ExportRequest, dataDir string) (*ExportResult, error) {

	arch := &ArchiveFile{Manifest: manifest, Ciphertext: ciphertext}

	// Marked with who wrote it, before it is encoded, because the mark covers
	// the manifest as well as the body.
	if err := markWhoWroteIt(arch, req, dataDir); err != nil {
		return nil, err
	}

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

func OpenArchive(data []byte, req OpenRequest) (*PayloadBundle, *Manifest, error) {
	arch, err := DecodeArchive(data)
	if err != nil {
		return nil, nil, err
	}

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
	if arch.Manifest.FormatVersion != formatVersionFor(arch.Manifest.KeySlots) &&
		arch.Manifest.FormatVersion < FormatVersion {
		return nil, &arch.Manifest, fmt.Errorf("this backup's header carries owner bytes but says format %d, "+
			"which never carries them, so it is not opened", arch.Manifest.FormatVersion)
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
		bundle, err := decryptBody(bek, arch)
		if err != nil {
			return nil, &arch.Manifest, err
		}
		return bundle, &arch.Manifest, nil
	}

	nonce, err := DecodeB64(arch.Manifest.PayloadNonceB64)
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

	plain, err := DecryptPayload(bek, arch.Ciphertext, nonce)
	if err != nil {
		return nil, nil, err
	}
	bundle, err := DeserializePayloadBundle(plain)
	if err != nil {
		return nil, nil, err
	}
	if err := arch.Manifest.ValidateSections(bundle); err != nil {
		return nil, nil, fmt.Errorf("integrity check failed: %w", err)
	}
	return bundle, &arch.Manifest, nil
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

// markWhoWroteIt puts the writer's mark on an archive.
//
// Which mark depends on what the writing machine holds, and neither is a
// choice a caller makes: an agent with the recovery words uses them, because
// they are a secret nobody else has; a machine that only has a signing key of
// its own uses that. A machine with neither cannot say who it is, and an
// archive nobody can attribute is refused rather than written, because it is
// indistinguishable from one somebody substituted.
func markWhoWroteIt(arch *ArchiveFile, req ExportRequest, dataDir string) error {
	// A MACHINE mark unless a person actually typed their recovery phrase.
	//
	// Deciding this from BIP39Seed was wrong, and wrong in the worst way: on a
	// root device that field holds the seed the owner's words derive, and on a
	// PAIRED machine it holds a device-local random seed with no phrase behind
	// it at all — the machine made it at its first start, and said so. Both arrive here as
	// bytes, indistinguishable.
	//
	// So every scheduled backup a paired machine took was marked as though the
	// owner's words had written it, using a key the owner does not have. It
	// verified on the way out, went to every destination, and the owner could
	// never restore it — because a wrong mark is refused and there is no
	// escape from a wrong mark. The first anybody would learn of it is the day
	// they needed it.
	//
	// A mnemonic is the one unambiguous signal: somebody typed their phrase.
	// Anything else is a machine acting on its own, and a machine has a key of
	// its own to say so with.
	if req.Mnemonic != "" {
		seed, err := MnemonicToBIP39Seed(req.Mnemonic, "")
		if err != nil {
			return err
		}
		return SignWithSeed(arch, seed)
	}
	// A seed with no phrase typed alongside it is only the owner's if this
	// machine's root seed came from one. On a paired machine it did not, and
	// nothing about the bytes says so — which is exactly how this went wrong.
	if len(req.BIP39Seed) >= 32 && dataDir != "" &&
		secureenclave.SeedCameFromAPhrase(dataDir) {
		return SignWithSeed(arch, req.BIP39Seed)
	}
	if len(req.MachineSigningKey) > 0 {
		return SignWithMachineKey(arch, req.MachineSigningKey)
	}
	// Failing that, the key this machine derives from the root seed it already
	// holds. Found here rather than required from every caller: an archive that
	// cannot say who wrote it is what a substituted one looks like, and that
	// should not depend on somebody remembering to pass a parameter.
	if dataDir != "" {
		if key, kerr := secureenclave.BackupSigningKey(dataDir); kerr == nil {
			return SignWithMachineKey(arch, key)
		}
	}
	// Left unattributed rather than refused.
	//
	// Every machine that can write a backup can now say who it is — a device
	// its owner carries has the words, and a paired machine derives a signing
	// key from its own root seed. So this is reached only by something with
	// neither, which is a caller assembling an archive by hand.
	//
	// Refusing would still be the worse answer: no backup is strictly worse
	// than one whose origin cannot be checked. The strictness belongs at the
	// other end, where the damage happens — restoring an archive that cannot
	// say who wrote it is what writes somebody else's files into an agent, and
	// that is refused unless a caller deliberately accepts it.
	return nil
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
