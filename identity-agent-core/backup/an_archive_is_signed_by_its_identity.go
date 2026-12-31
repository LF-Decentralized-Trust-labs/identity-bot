package backup

// Every archive is signed by its identity, and a restore checks nothing else
// about who wrote it (ADR-029 Amendment 14).
//
// Sealing an archive to somebody proves only that it was encrypted TO them.
// Sealing needs a public key, which is public, so anybody at all can write an
// archive addressed to a person or an owner, and it opens. A restore then
// writes what the archive carries into an Identity Agent. So an archive has to
// say who made it, in a way anybody holding it can check.
//
// It says so with one thing: the identity's own signature. The Identity Agent
// that writes an archive signs it with the identity's key it holds, the key at
// index 0 of the key state in force at the last event of the key log the
// archive itself carries. Anybody holding the identity's key log checks it:
// the signed text names the ciphertext's digest, a commitment to the content
// key, and the digest of the rest of the header, so it covers every slot, the
// policy, the sections and the format version. No record of which machines an
// identity has is needed, and no secret: the key log vouches for the key.
//
// The signature is one indexed signature, by the Identity Agent's own key, of
// whatever type that key is. On a person's device it is the identity's only
// key. On a machine with owners it is the key an ownership ceremony puts
// first, so anybody can tell from the key log alone which key is the
// machine's. It does not meet such an identity's whole signing threshold, and
// is not meant to: the owners' keys are in the key state too, and a daily
// backup does not wait for them. What it proves is that the archive was made
// by the Identity Agent that holds the identity's own key at that point in
// its history; a restore checks, after decrypting, that the secret it restores
// makes that very key.
//
// An Identity Agent that cannot sign as its identity writes no archive
// (ErrCannotSignAsTheIdentity): an archive without the signature is refused by
// every restore, so writing one would be a backup in name only.
//
// A restore checks, in this order, and reads nothing else of the archive
// until all of it holds:
//
//	before any key is used, from the file alone (ReadSigned):
//	  1. the framing: the magic and the header's length;
//	  2. the format version is one this software reads;
//	  3. the header is in its one form;
//	  4. the header carries all five of its identity's fields;
//	  5. the ciphertext is the one the header names;
//	once the content key is held (CommitsTo, SignedBy):
//	  6. the content key is the one the header commits to;
//	  7. the key log the archive carries verifies, from its founding, as the
//	     log of the identity the header names (TheLogCarried);
//	  8. the header's place is in that log;
//	  9. the signature checks against the key state in force at that place.
//
// The tenth check is the restorer's own, since only it knows which secret it
// restores: that secret makes the key that signed.
//
// The key state at the archive's place is used, never the newest: a key that
// was rotated away afterwards still signed what it signed, and history in a
// key log does not change. That is also why the signature alone does not stop
// whoever kept a rotated-away key from signing new contents at the place it
// was in force, carrying the log cut off there: on a person's device the
// restorer's own check asks for the root seed the words make, which such a
// holder does not have (recovery.VerifyOwnKeyLog).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/store"
)

// ContentKeyCommitmentLabel is what the content key is committed over.
const ContentKeyCommitmentLabel = "identity-agent-backup-content-key-commitment-v1"

// ArchiveTextRole is the role of the text an identity signs for its archive.
const ArchiveTextRole = "archive_of_identity"

// KeyLogSection is the section an archive carries its identity's key log in.
const KeyLogSection = "kel_events"

// KeyLogPlace is a place in an identity's own key log: its sequence number in
// lowercase hex, the digest of the event there, and the keys and signing
// threshold in force at it.
type KeyLogPlace struct {
	SN        string
	SAID      string
	Keys      []string
	Threshold json.RawMessage
}

// ArchiveSigner lets an Identity Agent sign its archives as its own identity.
type ArchiveSigner interface {
	// CanSign answers nil where this Identity Agent holds its identity's own
	// key, at index 0 of the key state in force, and
	// ErrCannotSignAsTheIdentity with the reason where it does not. It signs
	// nothing.
	CanSign() error
	// Sign signs text with this Identity Agent's own key, at index 0 of the
	// key state at place, as one indexed signature, or answers
	// ErrCannotSignAsTheIdentity where its key is not at index 0 there.
	Sign(text []byte, place KeyLogPlace) ([]string, error)
	// KeysAt is the key state in force at sn in the identity's own key log.
	KeysAt(sn string) (KeyLogPlace, error)
}

// ErrCannotSignAsTheIdentity is that this Identity Agent does not hold its
// identity's own key, at index 0 of the key state in force: it has no
// identity, its key was rotated away by a restore elsewhere, or its keys were
// handed to its owners. It writes no archive.
var ErrCannotSignAsTheIdentity = errors.New("this Identity Agent does not hold its identity's own key in the key state in force")

// CodeCannotSignAsTheIdentity is the code of a backup that is not written
// because this Identity Agent cannot sign it as its identity.
const CodeCannotSignAsTheIdentity = "cannot_sign_as_the_identity"

// WhyCannotSignAsTheIdentity is the sentence that goes with the code.
const WhyCannotSignAsTheIdentity = "this Identity Agent does not hold its identity's own key in the key state " +
	"in force, so it cannot sign a backup as its identity, and a backup that is not signed is refused by " +
	"every restore"

// ContentKeyCommitment is HMAC-SHA256 keyed by the content key over
// ContentKeyCommitmentLabel, as standard base64.
func ContentKeyCommitment(bek []byte) string {
	mac := hmac.New(sha256.New, bek)
	mac.Write([]byte(ContentKeyCommitmentLabel))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// CiphertextDigest is the Blake3-256 digest of an archive's ciphertext, qb64.
func CiphertextDigest(ciphertext []byte) (string, error) {
	return iacrypto.Blake3QB64(ciphertext)
}

// HeaderDigest is the Blake3-256 digest of a header's bytes, qb64.
func HeaderDigest(headerBytes []byte) (string, error) {
	return iacrypto.Blake3QB64(headerBytes)
}

// UnsignedHeaderDigest is the digest of the header in its one form with
// identity_sigs left out, and auth_tag_b64, which a header of an earlier
// version was given after its identity had signed.
func UnsignedHeaderDigest(m Manifest) (string, error) {
	m.AuthTagB64 = ""
	m.IdentitySigs = nil
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return HeaderDigest(raw)
}

// CarriesTheIdentitysSignature reports whether a header carries any of the
// fields an archive signed by its identity adds.
func CarriesTheIdentitysSignature(m Manifest) bool {
	return m.KelSN != "" || m.KelSAID != "" || m.CiphertextDigestQB64 != "" ||
		m.ContentKeyCommitmentB64 != "" || len(m.IdentitySigs) > 0
}

// carriesAllOfTheIdentitysFields reports whether a header carries every field
// an archive signed by its identity adds.
func carriesAllOfTheIdentitysFields(m Manifest) bool {
	return m.KelSN != "" && m.KelSAID != "" && m.CiphertextDigestQB64 != "" &&
		m.ContentKeyCommitmentB64 != "" && len(m.IdentitySigs) > 0
}

// ArchiveText is the text an identity signs for its archive, in the one form.
func ArchiveText(m Manifest) ([]byte, error) {
	unsigned, err := UnsignedHeaderDigest(m)
	if err != nil {
		return nil, err
	}
	complete := "false"
	if m.SnapshotType == SnapshotFull && m.SelfSufficient {
		complete = "true"
	}
	return oneform.Text(map[string]string{
		"ciphertext_digest":          m.CiphertextDigestQB64,
		"complete":                   complete,
		"content_key_commitment_b64": m.ContentKeyCommitmentB64,
		"created_at":                 m.CreatedAt,
		"identifier":                 m.IdentityAID,
		"kel_said":                   m.KelSAID,
		"kel_sn":                     m.KelSN,
		"role":                       ArchiveTextRole,
		"unsigned_header_digest":     unsigned,
	})
}

// VerifyIdentitySigs checks that sigs is exactly one indexed signature over
// text by the key at index 0 of place's key list, the writing Identity
// Agent's own, verified by that key's own type, and answers that key. It does
// not ask for the identity's whole signing threshold: the signature is the
// writing Identity Agent's own key's (see the top of this file), and whoever
// restores checks that the secret restored makes the key answered.
func VerifyIdentitySigs(text []byte, sigs []string, place KeyLogPlace) (string, error) {
	if len(sigs) != 1 {
		return "", fmt.Errorf("an archive carries one signature by its identity's own key, and this one carries %d", len(sigs))
	}
	sig, err := keri.ParseIndexedSignature(sigs[0])
	if err != nil {
		return "", fmt.Errorf("the identity's signature is unreadable: %w", err)
	}
	i := sig.At.Index
	if i < 0 || i >= len(place.Keys) {
		return "", fmt.Errorf("the identity's signature names key %d, and the key state in force has %d", i, len(place.Keys))
	}
	if i != 0 {
		return "", fmt.Errorf("%w: the identity's signature is by key %d, and an archive is signed by the machine's own key, at index 0",
			ErrNotTheMachinesKey, i)
	}
	if err := keri.VerifySignature(place.Keys[i], text, sig.Raw); err != nil {
		return "", fmt.Errorf("the identity's signature by key %d does not check: %w", i, err)
	}
	return place.Keys[i], nil
}

// --- writing ---

// signAsTheIdentity fills in the fields an archive signed by its identity
// carries, signing last. The header must be otherwise complete: slots, policy,
// sections and nonce are all covered.
//
// The place signed is the last event of the key log the archive itself
// carries, read from the very bytes collected for it, so the two cannot
// differ: a key log that moves on while a backup is made is in the next one.
func signAsTheIdentity(m *Manifest, ciphertext, bek []byte, signer ArchiveSigner, collected *PayloadBundle) error {
	digest, err := CiphertextDigest(ciphertext)
	if err != nil {
		return err
	}
	return signAsTheIdentityOver(m, digest, bek, signer, collected)
}

// signAsTheIdentityOver is signAsTheIdentity given the ciphertext's digest,
// for a body that is never held whole.
func signAsTheIdentityOver(m *Manifest, digest string, bek []byte, signer ArchiveSigner, collected *PayloadBundle) error {
	sn, said, err := theTipOfTheLogCollected(collected)
	if err != nil {
		return err
	}
	place, err := signer.KeysAt(sn)
	if err != nil {
		return err
	}
	if place.SAID != said {
		return fmt.Errorf("the key log collected for this archive ends with %s at %s, and the identity's key log holds %s there",
			said, sn, place.SAID)
	}
	signed := *m
	signed.FormatVersion = formatVersionSigned
	// A signed header writes an empty list as [], never null (its one form):
	// an archive only shares open has no key slot at all.
	if signed.Tiers == nil {
		signed.Tiers = []string{}
	}
	if signed.Sections == nil {
		signed.Sections = []SectionMeta{}
	}
	if signed.KeySlots == nil {
		signed.KeySlots = []KeySlot{}
	}
	signed.KelSN, signed.KelSAID = place.SN, place.SAID
	signed.CiphertextDigestQB64 = digest
	signed.ContentKeyCommitmentB64 = ContentKeyCommitment(bek)
	signed.IdentitySigs = nil
	text, err := ArchiveText(signed)
	if err != nil {
		return err
	}
	sigs, err := signer.Sign(text, place)
	if err != nil {
		return err
	}
	signed.IdentitySigs = sigs
	*m = signed
	return nil
}

// ErrNoKeyLogCollected is an archive to be signed whose collected sections
// hold no key log of its identity, so there is no place to sign it at and
// nothing a restore could check its signature against. It is not written.
var ErrNoKeyLogCollected = errors.New("this archive would carry no key log of its identity, so it cannot be signed and is not written")

// theTipOfTheLogCollected is the sequence number, in lowercase hex, and the
// digest of the last event of the key log among the sections collected.
func theTipOfTheLogCollected(collected *PayloadBundle) (sn, said string, err error) {
	if collected == nil {
		return "", "", ErrNoKeyLogCollected
	}
	events, err := eventsOf(collected)
	if err != nil {
		return "", "", err
	}
	if len(events) == 0 {
		return "", "", ErrNoKeyLogCollected
	}
	tip := events[len(events)-1]
	var ev struct {
		D string `json:"d"`
	}
	if raw, derr := base64.StdEncoding.DecodeString(tip.RawBytesB64); derr == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &ev)
	}
	if ev.D == "" {
		_ = json.Unmarshal([]byte(tip.EventJSON), &ev)
	}
	if ev.D == "" {
		return "", "", fmt.Errorf("the last event of the key log collected for this archive cannot be read")
	}
	return strconv.FormatInt(int64(tip.SequenceNumber), 16), ev.D, nil
}

// eventsOf reads the key log section of a bundle, in order.
func eventsOf(bundle *PayloadBundle) ([]store.EventRecord, error) {
	raw := bundle.Sections[KeyLogSection]
	if len(raw) == 0 {
		return nil, nil
	}
	var events []store.EventRecord
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, fmt.Errorf("the archive's key log cannot be read: %w", err)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].SequenceNumber < events[j].SequenceNumber })
	return events, nil
}

// --- reading ---

// What a restore refuses an archive with before it believes anything in it.
// Each wraps the detail, and has its code (RefusalCode).
var (
	// ErrNotAnArchive is bytes that are not an archive at all.
	ErrNotAnArchive = errors.New("this file is not a backup")
	// ErrArchiveDamaged is a file that ends inside its header, or whose
	// header cannot be read or gives passphrase settings outside the limits.
	ErrArchiveDamaged = errors.New("this backup file is incomplete or damaged")
	// ErrNewerThanThisSoftware is an archive in a format newer than this
	// software reads.
	ErrNewerThanThisSoftware = errors.New("this backup was made by a newer version of the software")
	// ErrArchiveNotSigned is an archive that does not carry its identity's
	// signature: one made before archives were signed, or one somebody else
	// made. No restore takes it, whatever the request says.
	ErrArchiveNotSigned = errors.New("this backup does not carry its identity's signature")
	// ErrCiphertextMismatch is a body that is not the one the header names:
	// cut short, or changed.
	ErrCiphertextMismatch = errors.New("the archive's ciphertext is not the one its header names")
	// ErrContentKeyMismatch is a content key the header does not commit to.
	ErrContentKeyMismatch = errors.New("the archive's commitment does not match its content key")
	// ErrNotThisIdentity is an archive whose own key log does not verify as
	// the log of the identity its header names.
	ErrNotThisIdentity = errors.New("the key log this archive carries is not the log of the identity it names")
	// ErrArchiveNotInLog is a header whose place is not in its identity's
	// key log.
	ErrArchiveNotInLog = errors.New("the archive's place in its identity's key log is not that log's")
	// ErrIdentitySignatureInvalid is a signature that does not check against
	// the key state in force at the archive's place.
	ErrIdentitySignatureInvalid = errors.New("the archive's signature by its identity does not check")
)

// ErrNotTheMachinesKey is that an archive's signature is by a key of the
// identity other than the one at index 0, the writing Identity Agent's own.
var ErrNotTheMachinesKey = errors.New("the archive is not signed by the machine's own key")

// ErrNotEligible is that a complete archive signed by its identity is not one
// a restore by an owner's approval can open: a slot not sealed to an owner, a
// policy other than or, a passphrase layer, a split, or more sealed slots than
// a restore searches (MaxSealedSlots).
var ErrNotEligible = errors.New("this archive has a way in other than an owner's sealed slot")

// SignedHeader is a header of a version this software reads, in its one
// form, that carries all of its identity's fields: the checks 2 to 4 at the
// top of this file. Only ReadSignedHeader and ReadSigned make one, so nothing
// asks whether a header's signature holds without those having passed.
type SignedHeader struct {
	m Manifest
}

// SignedArchive is a SignedHeader with the ciphertext it names: the checks 1
// to 5. Only ReadSigned makes one.
type SignedArchive struct {
	SignedHeader
	arch *ArchiveFile
}

// ReadSigned reads an archive and makes the checks that need no key: the
// framing, the format version, the header's one form, its identity's fields,
// and the ciphertext's digest. A body that was cut short or changed stops
// here, before any secret is tried against the archive.
func ReadSigned(data []byte) (*SignedArchive, error) {
	if len(data) < 4 || string(data[:4]) != IABMagic {
		return nil, ErrNotAnArchive
	}
	arch, err := DecodeArchive(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchiveDamaged, err)
	}
	header, err := readSignedHeader(arch)
	if err != nil {
		return nil, err
	}
	digest, err := CiphertextDigest(arch.Ciphertext)
	if err != nil {
		return nil, err
	}
	if digest != arch.Manifest.CiphertextDigestQB64 {
		return nil, ErrCiphertextMismatch
	}
	return &SignedArchive{SignedHeader: *header, arch: arch}, nil
}

// ReadSignedHeader is ReadSigned for somebody who holds an archive's header
// and not its body, as an owner's device does when it is asked to approve a
// restore: the checks 2 to 4. The ciphertext's digest is then checked by
// whoever holds the body.
func ReadSignedHeader(header []byte) (*SignedHeader, error) {
	var m Manifest
	if err := json.Unmarshal(header, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeaderNotCanonical, err)
	}
	return readSignedHeader(&ArchiveFile{Manifest: m, RawManifest: header})
}

func readSignedHeader(arch *ArchiveFile) (*SignedHeader, error) {
	m := arch.Manifest
	if m.FormatVersion > FormatVersion {
		return nil, fmt.Errorf("%w (format %d, this software reads up to %d): update the software and try again",
			ErrNewerThanThisSoftware, m.FormatVersion, FormatVersion)
	}
	if err := manifestIsCanonical(arch); err != nil {
		return nil, err
	}
	if !carriesAllOfTheIdentitysFields(m) {
		if CarriesTheIdentitysSignature(m) {
			return nil, fmt.Errorf("%w: it carries some of its identity's fields and not all of them", ErrArchiveNotSigned)
		}
		return nil, ErrArchiveNotSigned
	}
	return &SignedHeader{m: m}, nil
}

// Manifest is the header read.
func (h *SignedHeader) Manifest() Manifest { return h.m }

// File is the archive read.
func (a *SignedArchive) File() *ArchiveFile { return a.arch }

// CommitsTo checks that bek is the content key the header commits to.
func (h *SignedHeader) CommitsTo(bek []byte) error {
	if len(bek) == 0 || !hmac.Equal([]byte(ContentKeyCommitment(bek)), []byte(h.m.ContentKeyCommitmentB64)) {
		return ErrContentKeyMismatch
	}
	return nil
}

// SignedBy checks the header's place and signature against a key log the
// caller has verified as the identity's, and answers the key that signed. at
// gives the key state in force at a sequence number of that log, and false
// where the log holds no such event.
func (h *SignedHeader) SignedBy(at func(sn string) (KeyLogPlace, bool)) (string, error) {
	m := h.m
	place, ok := at(m.KelSN)
	if !ok {
		return "", fmt.Errorf("%w: the log holds no event at %s", ErrArchiveNotInLog, m.KelSN)
	}
	if place.SAID != m.KelSAID {
		return "", fmt.Errorf("%w: it says the log stood at %s with %s, and the log holds %s there",
			ErrArchiveNotInLog, m.KelSN, m.KelSAID, place.SAID)
	}
	text, err := ArchiveText(m)
	if err != nil {
		return "", err
	}
	signer, err := VerifyIdentitySigs(text, m.IdentitySigs, place)
	if errors.Is(err, ErrNotTheMachinesKey) {
		return "", err
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrIdentitySignatureInvalid, err)
	}
	return signer, nil
}

// TheLogCarried reads the key log an opened archive carries and verifies it,
// from its founding, every event signed, as the log of aid: the identifier
// is the digest of the founding event, so a log somebody else wrote does not
// verify as this identity's. It answers the key state in force at each place
// of that log, and where the log ends.
func TheLogCarried(bundle *PayloadBundle, aid string) (at func(sn string) (KeyLogPlace, bool), tip string, err error) {
	if bundle == nil || aid == "" {
		return nil, "", fmt.Errorf("%w: the archive names no identity", ErrNotThisIdentity)
	}
	events, err := eventsOf(bundle)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotThisIdentity, err)
	}
	if len(events) == 0 {
		return nil, "", fmt.Errorf("%w: the archive carries no key log", ErrNotThisIdentity)
	}
	signed, err := store.SignedLogOf(events)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotThisIdentity, err)
	}
	messages, err := drivers.StoredLogMessages(signed)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotThisIdentity, err)
	}
	if _, err := drivers.VerifiedLogOf(aid, messages); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotThisIdentity, err)
	}
	places := map[string]KeyLogPlace{}
	var keys []string
	for i, e := range signed {
		raw, _ := base64.StdEncoding.Strict().DecodeString(e.RawB64)
		ev, perr := keri.ParseEvent(raw)
		if perr != nil {
			return nil, "", fmt.Errorf("%w: event %d of its key log cannot be read: %v", ErrNotThisIdentity, i, perr)
		}
		if ev.Establishment() {
			keys = append([]string(nil), ev.Keys...)
		}
		tip = strconv.FormatUint(ev.SN, 16)
		places[tip] = KeyLogPlace{SN: tip, SAID: ev.SAID, Keys: keys}
	}
	return func(sn string) (KeyLogPlace, bool) {
		p, ok := places[sn]
		return p, ok && len(p.Keys) > 0
	}, tip, nil
}

// Opened is an archive opened by OpenSigned: what it carries, its header, and
// the key of its identity that signed it.
type Opened struct {
	Bundle   *PayloadBundle
	Manifest *Manifest
	// SignedBy is the key, at index 0 of the key state in force at the
	// archive's place in its identity's key log, whose signature checked.
	// Whoever restores checks that the secret restored makes it.
	SignedBy string
}

// OpenSigned opens an archive for somebody who holds its recovery words (and
// its shares or passphrase, where it needs them), and makes every check at
// the top of this file on the way: the ones that need no key before anything
// is tried against the archive, and the rest before anything of the archive
// but its key log has been read. An archive that fails any of them is not
// answered, whatever else is right about it.
func OpenSigned(data []byte, req OpenRequest) (*Opened, error) {
	signed, err := ReadSigned(data)
	if err != nil {
		return nil, err
	}
	bundle, bek, manifest, err := openArchiveFile(signed.arch, req)
	defer wipe(bek)
	if err != nil {
		return nil, err
	}
	if err := signed.CommitsTo(bek); err != nil {
		return nil, err
	}
	at, tip, err := TheLogCarried(bundle, manifest.IdentityAID)
	if err != nil {
		return nil, err
	}
	// The place signed is the last event of the key log the archive carries:
	// the writer signs there and nowhere else. So the key that signed is the
	// one in force at the end of that log, which is the key whoever restores
	// goes on to prove the words' seed makes.
	if manifest.KelSN != tip {
		return nil, fmt.Errorf("%w: it is signed at %s, and the key log it carries ends at %s",
			ErrArchiveNotInLog, manifest.KelSN, tip)
	}
	signer, err := signed.SignedBy(at)
	if err != nil {
		return nil, err
	}
	return &Opened{Bundle: bundle, Manifest: manifest, SignedBy: signer}, nil
}

// --- at creation, and before an archive leaves ---

// checkTheIdentitySigned checks, on the bytes about to be kept or sent, what
// a restore will check: the header reads as a signed one, the ciphertext is
// the one named, the content key matches the commitment where it is still
// held (bek), and the identity's signature checks against the key state at
// the header's place, in the identity's own key log.
func checkTheIdentitySigned(raw, bek []byte, signer ArchiveSigner) (*SignedArchive, error) {
	if len(raw) < 4 || string(raw[:4]) != IABMagic {
		return nil, ErrNotAnArchive
	}
	return checkTheIdentitySignedIn(&archiveInMemory{raw: raw}, bek, signer)
}

// checkTheIdentitySignedIn is checkTheIdentitySigned on a finished archive
// held in memory or in a file (aFinishedArchive). Where it is in a file, the
// SignedArchive answered holds its header and not its body.
func checkTheIdentitySignedIn(finished aFinishedArchive, bek []byte, signer ArchiveSigner) (*SignedArchive, error) {
	arch, err := finished.header()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchiveDamaged, err)
	}
	header, err := readSignedHeader(arch)
	if err != nil {
		return nil, err
	}
	digest, err := finished.ciphertextDigest()
	if err != nil {
		return nil, err
	}
	if digest != arch.Manifest.CiphertextDigestQB64 {
		return nil, ErrCiphertextMismatch
	}
	signed := &SignedArchive{SignedHeader: *header, arch: arch}
	if len(bek) > 0 {
		if err := signed.CommitsTo(bek); err != nil {
			return nil, err
		}
	}
	if signer == nil {
		return nil, errors.New("there is no key log here to check the identity's signature against")
	}
	if _, err := signed.SignedBy(func(sn string) (KeyLogPlace, bool) {
		place, err := signer.KeysAt(sn)
		return place, err == nil
	}); err != nil {
		return nil, err
	}
	return signed, nil
}

// RecoveryByApprovalEligible is what status says of an archive a restore by an
// owner's approval can open.
const RecoveryByApprovalEligible = "eligible"

// recoveryByApproval says whether an archive written for an Identity Agent
// with an owner is eligible for a restore by an owner's approval, or why not.
func recoveryByApproval(m Manifest) string {
	switch {
	case !OnlyOwnersCanOpen(m):
		return "not eligible for recovery by approval: it has a way in other than an owner's sealed slot"
	case m.SnapshotType != SnapshotFull || !m.SelfSufficient:
		return "not eligible for recovery by approval: it is not a complete archive"
	default:
		return RecoveryByApprovalEligible
	}
}
