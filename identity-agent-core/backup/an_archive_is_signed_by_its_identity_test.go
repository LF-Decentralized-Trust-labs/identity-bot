package backup

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

const (
	archiveOfIdentityVectorsPath = "testdata/archive-of-identity-vectors.json"
	// realArchiveHeaderPath is the header of an archive the real writer made,
	// signed by its identity, kept so the canonical-header vectors include one.
	realArchiveHeaderPath = "testdata/archive-of-identity-real-header.json"
	// versionOneHeaderPath is the header of an archive the release before
	// version 3 wrote (version 1, with its writer's mark), signed by
	// oneKeyLog's identity. It is fixed: nothing here writes it, so it keeps
	// guarding the reading of an archive an earlier release made.
	versionOneHeaderPath = "testdata/archive-of-identity-version-1-header.json"
	// versionOneArchivePath is a whole archive that release wrote, of
	// oneKeyLog's identity, sealed to mustOwnerPub's owner. Fixed too.
	versionOneArchivePath = "testdata/archive-of-identity-version-1.iab"
)

// keyFrom is an Ed25519 key from a published seed: 32 copies of b.
func keyFrom(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32))
}

func verkey(k ed25519.PrivateKey) string { return iacrypto.VerkeyQB64(k.Public().(ed25519.PublicKey)) }

// aKeyLog stands in for an Identity Agent's own key log: the key state at each
// place, which keys this Identity Agent holds, and where the log stands now.
type aKeyLog struct {
	places map[string]KeyLogPlace
	now    string
	held   map[string]ed25519.PrivateKey // by public key
}

func (l *aKeyLog) CanSign() error { return nil }

// bundle is what an archive of this log's identity carries at least: its
// identity and its key log, whose last event is the place the log stands at
// now. The events are named by their digests only, which is all a writer
// reads of them.
func (l *aKeyLog) bundle(more ...PayloadSection) *PayloadBundle {
	sn, _ := strconv.ParseInt(l.now, 16, 64)
	event, _ := json.Marshal(map[string]string{"d": l.places[l.now].SAID})
	log, _ := json.Marshal([]store.EventRecord{{SequenceNumber: int(sn), EventJSON: string(event)}})
	b := &PayloadBundle{Sections: map[string][]byte{}}
	for _, sec := range append([]PayloadSection{{Name: "identity_state", Data: []byte(`{"aid":"EAid"}`)},
		{Name: KeyLogSection, Data: log}}, more...) {
		b.Ordered = append(b.Ordered, sec)
		b.Sections[sec.Name] = sec.Data
	}
	return b
}
func (l *aKeyLog) KeysAt(sn string) (KeyLogPlace, error) {
	p, ok := l.places[sn]
	if !ok {
		return KeyLogPlace{}, errors.New("no event there")
	}
	return p, nil
}
func (l *aKeyLog) Sign(text []byte, place KeyLogPlace) ([]string, error) {
	return signWithHeld(text, place, l.held)
}

func signWithHeld(text []byte, place KeyLogPlace, held map[string]ed25519.PrivateKey) ([]string, error) {
	for i, k := range place.Keys[:min(1, len(place.Keys))] {
		if priv, ok := held[k]; ok {
			sig, err := keri.EncodeIndexedSignature(ed25519.Sign(priv, text), keri.SamePlace(i))
			if err != nil {
				return nil, err
			}
			return []string{sig}, nil
		}
	}
	return nil, ErrCannotSignAsTheIdentity
}

func heldKeys(keys ...ed25519.PrivateKey) map[string]ed25519.PrivateKey {
	out := map[string]ed25519.PrivateKey{}
	for _, k := range keys {
		out[verkey(k)] = k
	}
	return out
}

// oneKeyLog is a log whose key state at "0" is one key with threshold 1, and
// which this Identity Agent holds.
func oneKeyLog() *aKeyLog {
	k := keyFrom(0x31)
	return &aKeyLog{
		places: map[string]KeyLogPlace{"0": {SN: "0", SAID: "EInceptionDigest0000000000000000000000000000", Keys: []string{verkey(k)}, Threshold: json.RawMessage(`"1"`)}},
		now:    "0", held: heldKeys(k),
	}
}

// ownersOnlyArchive is an archive of log's identity sealed to one owner,
// signed by signer, which is log unless a test stands another in its place.
func ownersOnlyArchive(t *testing.T, log *aKeyLog, signer ArchiveSigner, snapshot string) *ExportResult {
	t.Helper()
	result, err := ownersOnlyArchiveOrNot(t, log, signer, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func ownersOnlyArchiveOrNot(t *testing.T, log *aKeyLog, signer ArchiveSigner, snapshot string) (*ExportResult, error) {
	t.Helper()
	return (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle:           log.bundle(),
		SealToPublicKeys: [][]byte{mustOwnerPub(t)},
		SnapshotType:     snapshot,
		ArchiveSigner:    signer,
	})
}

func mustOwnerPub(t *testing.T) []byte {
	t.Helper()
	_, pub, err := keyderivation.MachineOwnerSealKey(bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, OwnerBytesLen))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// An archive only its owners can open is signed by its identity: the header
// says format 3, carries the last event of the key log the archive carries,
// the ciphertext's digest, the commitment and the signature, which checks
// against the key state there; it carries no writer's mark; and the archive
// still opens with the owner's phrase-derived key as before.
func TestAnOwnersOnlyArchiveIsSignedByItsIdentity(t *testing.T) {
	log := oneKeyLog()
	result := ownersOnlyArchive(t, log, log, SnapshotFull)
	arch, err := DecodeArchive(result.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	m := arch.Manifest
	if m.FormatVersion != 3 || m.KelSN != "0" || m.KelSAID != log.places["0"].SAID || len(m.IdentitySigs) != 1 {
		t.Fatalf("the header does not carry the identity's fields: %+v", m)
	}
	if m.WrittenBy != "" || m.WriterKeyB64 != "" || m.AuthTagB64 != "" {
		t.Fatalf("a signed archive carries a writer's mark: %+v", m)
	}
	if d, _ := CiphertextDigest(arch.Ciphertext); d != m.CiphertextDigestQB64 {
		t.Fatal("the ciphertext digest is not the ciphertext's")
	}
	text, err := ArchiveText(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIdentitySigs(text, m.IdentitySigs, log.places["0"]); err != nil {
		t.Fatalf("the identity's signature does not check: %v", err)
	}
	if !result.VerifiedAtCreation {
		t.Fatal("the archive was not counted as verified at creation")
	}
	if err := mayLeaveAnOwnedMachine(true, &archiveInMemory{raw: result.Bytes}, log); err != nil {
		t.Fatalf("a signed archive may not leave: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(result.Bytes, log); err != nil {
		t.Fatalf("a signed archive is not a good owners' copy: %v", err)
	}
	// The owner's key still opens it.
	priv, _, _ := keyderivation.MachineOwnerSealKey(bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, OwnerBytesLen))
	if _, _, err := OpenArchive(result.Bytes, OpenRequest{SealPrivateKey: priv}); err != nil {
		t.Fatalf("the owner's key does not open a signed archive: %v", err)
	}
}

// An archive the recovery words open is signed by its identity as well: a
// person's device signs what it writes, whatever the slot.
func TestAnArchiveTheWordsOpenIsSignedByItsIdentity(t *testing.T) {
	log := oneKeyLog()
	result, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle: log.bundle(), BIP39Seed: bytes.Repeat([]byte{9}, 64), ArchiveSigner: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ReadSigned(result.Bytes)
	if err != nil {
		t.Fatalf("an archive the words open does not read as signed: %v", err)
	}
	m := signed.Manifest()
	if m.FormatVersion != 3 || len(m.KeySlots) != 1 || m.KeySlots[0].Type != SlotSeedHD {
		t.Fatalf("the archive is not a signed one with a slot the words open: %+v", m)
	}
	if _, err := signed.SignedBy(func(sn string) (KeyLogPlace, bool) { p, err := log.KeysAt(sn); return p, err == nil }); err != nil {
		t.Fatalf("its identity's signature does not check: %v", err)
	}
	if result.RecoveryByApproval == RecoveryByApprovalEligible {
		t.Fatal("an archive the words open is called eligible for a restore by an owner's approval")
	}
}

// The signature covers the rest of the header and names the ciphertext: one
// changed character in the signature, a slot or the body, and the archive is
// refused before it leaves.
func TestWhatIsChangedAfterSigningIsRefused(t *testing.T) {
	log := oneKeyLog()
	result := ownersOnlyArchive(t, log, log, SnapshotFull)
	changed := func(change func(*ArchiveFile)) []byte {
		arch, _ := DecodeArchive(result.Bytes)
		arch.Ciphertext = append([]byte(nil), arch.Ciphertext...)
		change(arch)
		raw, _ := EncodeArchive(arch)
		return raw
	}
	for name, c := range map[string]struct {
		raw  []byte
		want error
	}{
		"the signature": {changed(func(a *ArchiveFile) {
			sig := []byte(a.Manifest.IdentitySigs[0])
			sig[10] ^= 1
			a.Manifest.IdentitySigs[0] = string(sig)
		}), ErrIdentitySignatureInvalid},
		"a slot":             {changed(func(a *ArchiveFile) { a.Manifest.KeySlots[0].NonceB64 = "b3RoZXI=" }), ErrIdentitySignatureInvalid},
		"the body":           {changed(func(a *ArchiveFile) { a.Ciphertext[0] ^= 1 }), ErrCiphertextMismatch},
		"the body cut short": {result.Bytes[:len(result.Bytes)-7], ErrCiphertextMismatch},
		"the signature gone": {changed(func(a *ArchiveFile) { a.Manifest.IdentitySigs = nil }), ErrArchiveNotSigned},
		"every field gone": {changed(func(a *ArchiveFile) {
			m := &a.Manifest
			m.IdentitySigs, m.KelSN, m.KelSAID, m.CiphertextDigestQB64, m.ContentKeyCommitmentB64 = nil, "", "", "", ""
		}), ErrArchiveNotSigned},
		"a writer's mark":      {changed(func(a *ArchiveFile) { a.Manifest.WrittenBy = "machine" }), ErrHeaderNotCanonical},
		"said to be version 4": {changed(func(a *ArchiveFile) { a.Manifest.FormatVersion = 4 }), ErrNewerThanThisSoftware},
	} {
		if err := mayLeaveAnOwnedMachine(true, &archiveInMemory{raw: c.raw}, log); !errors.Is(err, c.want) {
			t.Errorf("%s changed: refused with %v, want %v", name, err, c.want)
		}
		if _, err := ReadSigned(c.raw); c.want != ErrIdentitySignatureInvalid && !errors.Is(err, c.want) {
			t.Errorf("%s changed: read with %v, want %v", name, err, c.want)
		}
	}
	if _, err := ReadSigned([]byte("not a backup at all")); !errors.Is(err, ErrNotAnArchive) {
		t.Errorf("bytes that are not an archive: %v", err)
	}
	if _, err := ReadSigned(result.Bytes[:20]); !errors.Is(err, ErrArchiveDamaged) {
		t.Errorf("a file that ends inside its header: %v", err)
	}
}

// A delta is signed too, and says it is not complete; an eligibility check is
// only for a complete archive.
func TestADeltaIsSignedAndSaysItIsNotComplete(t *testing.T) {
	log := oneKeyLog()
	result := ownersOnlyArchive(t, log, log, SnapshotDelta)
	arch, _ := DecodeArchive(result.Bytes)
	text, _ := ArchiveText(arch.Manifest)
	if !strings.Contains(string(text), `"complete":"false"`) || len(arch.Manifest.IdentitySigs) == 0 {
		t.Fatalf("a delta's archive text: %s", text)
	}
}

// After an ownership ceremony the owners' keys are in the key state with every
// key required, and the machine still signs with its own key alone: the archive
// is signed and eligible. Where the machine holds no key in the key state, as
// after a hand-over, it cannot sign, and no archive is written: one that is
// not signed is refused by every restore.
func TestTheMachineSignsWithItsOwnKeyAloneAndWritesNothingWhenItCannot(t *testing.T) {
	own, owner1, owner2 := keyFrom(0x51), keyFrom(0x52), keyFrom(0x53)
	ceremony := &aKeyLog{
		places: map[string]KeyLogPlace{"3": {SN: "3", SAID: "EThird", Keys: []string{verkey(own), verkey(owner1), verkey(owner2)}, Threshold: json.RawMessage(`"3"`)}},
		now:    "3", held: heldKeys(own),
	}
	result := ownersOnlyArchive(t, ceremony, ceremony, SnapshotFull)
	arch, _ := DecodeArchive(result.Bytes)
	text, _ := ArchiveText(arch.Manifest)
	if key, err := VerifyIdentitySigs(text, arch.Manifest.IdentitySigs, ceremony.places["3"]); err != nil || key != verkey(own) {
		t.Fatalf("after a ceremony the archive is not signed by the machine's own key: %q %v", key, err)
	}
	if result.RecoveryByApproval != RecoveryByApprovalEligible {
		t.Fatalf("after a ceremony the archive is %q", result.RecoveryByApproval)
	}

	handedOver := &aKeyLog{
		places: map[string]KeyLogPlace{"4": {SN: "4", SAID: "EFourth", Keys: []string{verkey(owner1), verkey(owner2)}, Threshold: json.RawMessage(`"2"`)}},
		now:    "4", held: heldKeys(own),
	}
	if result, err := ownersOnlyArchiveOrNot(t, handedOver, handedOver, SnapshotFull); !errors.Is(err, ErrCannotSignAsTheIdentity) || result != nil {
		t.Fatalf("a machine that holds no key in the key state wrote an archive: %v %v", result, err)
	}

	// With no signer at all the archive is made without the signature, which
	// only a test of the encryption does, and nothing takes it as a backup.
	result = ownersOnlyArchive(t, oneKeyLog(), nil, SnapshotFull)
	arch, _ = DecodeArchive(result.Bytes)
	if CarriesTheIdentitysSignature(arch.Manifest) || result.RecoveryByApproval != "" || result.VerifiedAtCreation {
		t.Fatalf("an archive with no signer: %+v %q verified %v", arch.Manifest, result.RecoveryByApproval, result.VerifiedAtCreation)
	}
	if _, err := ReadSigned(result.Bytes); !errors.Is(err, ErrArchiveNotSigned) {
		t.Fatalf("an archive made with no signer reads as signed: %v", err)
	}
}

// The place signed is the last event of the key log the archive carries: an
// archive with no key log is not written, and neither is one whose key log
// ends where the identity's own log holds another event.
func TestTheArchiveIsSignedAtTheEndOfTheKeyLogItCarries(t *testing.T) {
	log := oneKeyLog()
	_, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "x", Data: []byte("y")}}, Sections: map[string][]byte{"x": []byte("y")}},
		SealToPublicKeys: [][]byte{mustOwnerPub(t)}, ArchiveSigner: log,
	})
	if !errors.Is(err, ErrNoKeyLogCollected) {
		t.Fatalf("an archive with no key log was signed: %v", err)
	}
	other := oneKeyLog()
	p := other.places["0"]
	p.SAID = "EAnotherEventAtThisPlace000000000000000000"
	other.places["0"] = p
	if _, err := ownersOnlyArchiveOrNot(t, log, other, SnapshotFull); err == nil || !strings.Contains(err.Error(), "holds") {
		t.Fatalf("an archive whose key log is not the identity's was signed: %v", err)
	}
}

// Status says what the newest complete archive said of a restore by approval.
func TestStatusSaysWhetherTheNewestArchiveIsEligible(t *testing.T) {
	hist := []HistoryEntry{
		{Success: true, SelfSufficient: false, RecoveryByApproval: "not eligible for recovery by approval: it is not a complete archive"},
		{Success: true, SelfSufficient: true, RecoveryByApproval: "not eligible for recovery by approval: it has a way in other than an owner's sealed slot"},
		{Success: true, SelfSufficient: true, RecoveryByApproval: RecoveryByApprovalEligible},
	}
	got := (&ConfigStore{dir: t.TempDir()}).BuildStatus(Config{}, hist, 0).RecoveryByApproval
	if got != hist[1].RecoveryByApproval {
		t.Fatalf("status says %q, want the newest complete archive's %q", got, hist[1].RecoveryByApproval)
	}
}

// A signature that is wrong is caught at creation, and the archive is not kept.
func TestABadIdentitySignatureIsCaughtAtCreation(t *testing.T) {
	log := oneKeyLog()
	if _, err := ownersOnlyArchiveOrNot(t, log, &signsTheWrongText{log}, SnapshotFull); !errors.Is(err, ErrIdentitySignatureInvalid) {
		t.Fatalf("a wrong signature was not caught at creation: %v", err)
	}
}

type signsTheWrongText struct{ *aKeyLog }

func (w *signsTheWrongText) Sign(text []byte, p KeyLogPlace) ([]string, error) {
	return w.aKeyLog.Sign(append([]byte("not "), text...), p)
}

// A header that carries the identity's fields writes an empty list as [] and
// is refused if it writes null; a header without them reads either, as before.
func TestASignedHeaderHasOneSpellingOfAnEmptyList(t *testing.T) {
	arch := &ArchiveFile{Manifest: NewManifest("EAid", []string{TierCritical}, SnapshotFull)}
	plain, _ := json.Marshal(arch.Manifest)
	if !bytes.Contains(plain, []byte(`"sections":[]`)) || !bytes.Contains(plain, []byte(`"key_slots":[]`)) {
		t.Fatalf("the writer does not write empty lists as []: %s", plain)
	}
	asNull := func(m Manifest) *ArchiveFile {
		m.Sections, m.KeySlots = nil, nil
		raw, _ := json.Marshal(m)
		return &ArchiveFile{Manifest: m, RawManifest: raw}
	}
	if err := manifestIsCanonical(asNull(arch.Manifest)); err != nil {
		t.Fatalf("a header without the identity's fields that writes null is refused: %v", err)
	}
	signed := arch.Manifest
	signed.KelSN = "0"
	if err := manifestIsCanonical(asNull(signed)); err == nil {
		t.Fatal("a header with the identity's fields that writes null is accepted")
	}
}

// An archive of format version 1 or 2 that carries its identity's signature,
// as an Identity Agent with owners wrote them before version 3, is still
// read: its writer's mark is bytes the header keeps and nothing checks, and
// its identity's signature is checked as any other.
func TestAnEarlierVersionsSignedArchiveIsStillRead(t *testing.T) {
	log := oneKeyLog()
	raw := anArchiveAsAnEarlierVersionSignedIt(t, log)
	signed, err := ReadSigned(raw)
	if err != nil {
		t.Fatalf("a version 1 archive signed by its identity is not read: %v", err)
	}
	if m := signed.Manifest(); m.FormatVersion != 1 || m.WrittenBy != "machine" || m.AuthTagB64 == "" {
		t.Fatalf("the archive is not the earlier version's shape: %+v", m)
	}
	if _, err := signed.SignedBy(func(sn string) (KeyLogPlace, bool) { p, err := log.KeysAt(sn); return p, err == nil }); err != nil {
		t.Fatalf("its identity's signature does not check: %v", err)
	}
	// Its mark is not what makes it readable: with the mark's tag changed it
	// reads the same, and with its identity's signature gone it is refused.
	arch, _ := DecodeArchive(raw)
	arch.Manifest.AuthTagB64 = "AAAA"
	retagged, _ := EncodeArchive(arch)
	if s2, err := ReadSigned(retagged); err != nil {
		t.Fatalf("an earlier version's archive with another tag is not read: %v", err)
	} else if _, err := s2.SignedBy(func(sn string) (KeyLogPlace, bool) { p, err := log.KeysAt(sn); return p, err == nil }); err != nil {
		t.Fatalf("the tag is taken for part of what the identity signed: %v", err)
	}
	arch.Manifest.IdentitySigs = nil
	unsigned, _ := EncodeArchive(arch)
	if _, err := ReadSigned(unsigned); !errors.Is(err, ErrArchiveNotSigned) {
		t.Fatalf("a marked archive without its identity's signature is read: %v", err)
	}
}

// anArchiveAsAnEarlierVersionSignedIt is an owners-only archive in the shape
// format version 1 gave one of an Identity Agent with owners: the writer's
// name and key in the header, then the identity's signature over that header,
// then the writer's tag over the whole.
func anArchiveAsAnEarlierVersionSignedIt(t *testing.T, log *aKeyLog) []byte {
	t.Helper()
	result := ownersOnlyArchive(t, log, nil, SnapshotFull)
	arch, err := DecodeArchive(result.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	writer := keyFrom(0x42)
	m := arch.Manifest
	m.WrittenBy, m.WriterKeyB64 = "machine", EncodeB64(writer.Public().(ed25519.PublicKey))
	place := log.places[log.now]
	m.KelSN, m.KelSAID = place.SN, place.SAID
	m.CiphertextDigestQB64, _ = CiphertextDigest(arch.Ciphertext)
	m.ContentKeyCommitmentB64 = ContentKeyCommitment(bytes.Repeat([]byte{0x6b}, 32))
	text, err := ArchiveText(m)
	if err != nil {
		t.Fatal(err)
	}
	if m.IdentitySigs, err = log.Sign(text, place); err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(m)
	m.AuthTagB64 = EncodeB64(ed25519.Sign(writer, append(header, arch.Ciphertext...)))
	raw, err := EncodeArchive(&ArchiveFile{Manifest: m, Ciphertext: arch.Ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// --- the committed vectors ---

type archiveVectorPlace struct {
	SN        string          `json:"sn"`
	SAID      string          `json:"said"`
	Keys      []string        `json:"keys"`
	Threshold json.RawMessage `json:"threshold"`
}

func (p archiveVectorPlace) place() KeyLogPlace {
	return KeyLogPlace{SN: p.SN, SAID: p.SAID, Keys: p.Keys, Threshold: p.Threshold}
}

func vectorPlace(p KeyLogPlace) archiveVectorPlace {
	return archiveVectorPlace{p.SN, p.SAID, p.Keys, p.Threshold}
}

type archiveVectors struct {
	Note       string `json:"note"`
	Commitment struct {
		Label         string `json:"label"`
		ContentKeyHex string `json:"content_key_hex"`
		CommitmentB64 string `json:"commitment_b64"`
	} `json:"content_key_commitment"`
	CanonicalHeader []canonicalHeaderVector `json:"canonical_header"`
	ArchiveText     []archiveTextVector     `json:"archive_text"`
	SigsByType      []sigsVector            `json:"identity_sigs_by_type"`
	AfterRotation   struct {
		Text       string             `json:"text"`
		Sigs       []string           `json:"identity_sigs"`
		AtKelSN    archiveVectorPlace `json:"place_at_kel_sn"`
		Now        archiveVectorPlace `json:"place_now"`
		VerifiesAt string             `json:"verifies_against"`
	} `json:"identity_sigs_after_rotation"`
	CheckedWhenMade []checkedVector   `json:"checked_when_made"`
	Seeds           map[string]string `json:"seeds_hex"`
}

type canonicalHeaderVector struct {
	Name     string          `json:"name"`
	Manifest json.RawMessage `json:"manifest,omitempty"`
	Bytes    string          `json:"bytes"`
	Refused  bool            `json:"refused"`
}

type archiveTextVector struct {
	Name                 string             `json:"name"`
	Header               string             `json:"header"`
	CiphertextHex        string             `json:"ciphertext_hex"`
	UnsignedHeaderDigest string             `json:"unsigned_header_digest"`
	Text                 string             `json:"text"`
	Place                archiveVectorPlace `json:"place"`
	IdentitySigs         []string           `json:"identity_sigs"`
}

type sigsVector struct {
	Name    string             `json:"name"`
	Text    string             `json:"text"`
	Place   archiveVectorPlace `json:"place"`
	Sigs    []string           `json:"identity_sigs"`
	OK      bool               `json:"ok"`
	Key     string             `json:"signed_by,omitempty"`
	Refusal string             `json:"refusal,omitempty"`
}

type checkedVector struct {
	Name          string             `json:"name"`
	Header        string             `json:"header"`
	CiphertextHex string             `json:"ciphertext_hex"`
	ContentKeyHex string             `json:"content_key_hex"`
	Place         archiveVectorPlace `json:"place"`
	Refusal       string             `json:"refusal"`
}

var refusalNames = []struct {
	err  error
	name string
}{
	{ErrArchiveNotSigned, "archive_not_signed"},
	{ErrHeaderNotCanonical, "header_not_canonical"},
	{ErrCiphertextMismatch, "ciphertext_mismatch"},
	{ErrContentKeyMismatch, "content_key_mismatch"},
	{ErrArchiveNotInLog, "archive_not_in_log"},
	{ErrIdentitySignatureInvalid, "identity_signature_invalid"},
	{ErrNotEligible, "archive_needs_more_than_an_owner"},
}

func refusalOf(err error) string {
	if err == nil {
		return ""
	}
	for _, r := range refusalNames {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "other: " + err.Error()
}

// aVectorHeader is a fixed, complete, owners-only header and its ciphertext,
// to be signed by the one-key log at "0".
func aVectorHeader() (Manifest, []byte, []byte) {
	ct := bytes.Repeat([]byte{0xc7}, 48)
	bek := bytes.Repeat([]byte{0x6b}, 32)
	m := Manifest{
		FormatVersion: formatVersionOne, CreatedAt: "2026-12-01T09:00:00Z", IdentityAID: "EIdentityOfTheVectorArchive0000000000000000",
		Tiers: []string{TierCritical}, SnapshotType: SnapshotFull,
		Sections:   []SectionMeta{{Name: "identity_state", DigestBlake3QB64: "ESectionDigest00000000000000000000000000000", SizePlaintext: 14}},
		KeySlots:   []KeySlot{{Type: SlotSealedX25519, Policy: PolicyOR, WrappedBEKB64: "d3JhcHBlZA==", NonceB64: "bm9uY2U=", EphemeralPubB64: "ZXBo"}},
		SlotPolicy: PolicyOR, SelfSufficient: true, PayloadNonceB64: "cGF5bG9hZA==",
	}
	return m, ct, bek
}

func signedVectorHeader(log *aKeyLog, mutate func(*Manifest)) (Manifest, []byte, []byte, error) {
	m, ct, bek := aVectorHeader()
	if mutate != nil {
		mutate(&m)
	}
	err := signAsTheIdentity(&m, ct, bek, log, log.bundle())
	return m, ct, bek, err
}

func computeArchiveVectors() (archiveVectors, error) {
	var v archiveVectors
	v.Note = "Archives signed by the identity itself (ADR-029 Amendments 6 and 14). Every archive is: format_version 3 carries " +
		"the identity's five fields and never written_by, writer_key_b64 or auth_tag_b64; a header of version 1 or 2 that " +
		"carries the five fields is still read, with those three members kept as bytes nothing checks. " +
		"content_key_commitment: HMAC-SHA256 keyed by the content key over the label, standard base64. " +
		"canonical_header: a header object to its one form (members in the contract's order, empty optional members left out, " +
		"tiers, sections and key_slots always written and [] when empty, strings escaped as Go's encoding/json escapes them: " +
		"\\\", \\\\, \\b, \\f, \\n, \\r, \\t, other characters below U+0020 as \\u00 and two lower-case hex digits, < > & as " +
		"\\u003c \\u003e \\u0026, U+2028 and U+2029 as \\u2028 \\u2029, everything else itself); refused: a reader refuses those bytes. " +
		"archive_text: the unsigned header (the header with identity_sigs left out, and auth_tag_b64, which only a header of " +
		"version 1 or 2 has) is Blake3-256 qb64; the text is " +
		"the one form of ciphertext_digest, complete, content_key_commitment_b64, created_at, identifier, kel_said, kel_sn, role " +
		"(archive_of_identity) and unsigned_header_digest; identity_sigs is one CESR indexed signature over it by the writing machine's own key at its index in " +
		"place, of that key's type; the identity's whole signing threshold is not asked for. It proves the archive was made by " +
		"the machine holding one of the identity's own keys at that point in its history, not that the owners agreed. Keys are " +
		"Ed25519 from seeds_hex. A production build writes and accepts Ed25519 only today: the engine refuses a post-quantum key " +
		"in an establishment event, so no key state lists one. checked_when_made: what the check of a finished archive answers, " +
		"in the order a reader makes it: the header's one form, the five fields (archive_not_signed), the ciphertext's digest, " +
		"the content key's commitment, the place in the log, the signature; and then, for a restore by an owner's approval " +
		"only, whether an owner's sealed slot is the one way in (archive_needs_more_than_an_owner)."
	v.Seeds = map[string]string{"identity_key_1": hex.EncodeToString(bytes.Repeat([]byte{0x31}, 32)),
		"identity_key_2": hex.EncodeToString(bytes.Repeat([]byte{0x32}, 32))}
	_, _, bek := aVectorHeader()
	v.Commitment.Label = ContentKeyCommitmentLabel
	v.Commitment.ContentKeyHex = hex.EncodeToString(bek)
	v.Commitment.CommitmentB64 = ContentKeyCommitment(bek)

	// Canonical headers.
	m, _, _ := aVectorHeader()
	esc := m
	esc.Tiers = []string{"a\"b\\c\b\f\n\r\t\x01\x1f<>&\u2028\u2029\x7fé"}
	empty := m
	empty.Sections, empty.KeySlots = []SectionMeta{}, []KeySlot{}
	signedEmpty := empty
	signedEmpty.KelSN = "0"
	every := m
	every.Argon2Params = &Argon2Params{MemoryKiB: 65536, Iterations: 3, Parallelism: 4, SaltLen: 16}
	every.DeltaStateDigestQB64 = "EDeltaStateDigest000000000000000000000000000"
	every.ExternalPointers = []ExternalDataPointer{{Domain: "media", Locator: "s3://bucket/x", KeyRef: "k1", SizeBytes: 12, ArchivedAt: "2026-11-30T00:00:00Z"}, {Domain: "d", Locator: "l", KeyRef: "r"}}
	every.WrittenBy, every.WriterKeyB64 = "machine", EncodeB64(keyFrom(0x42).Public().(ed25519.PublicKey))
	every.AuthTagB64 = "dGFn"
	every.BootstrapB64, every.BootstrapNonceB64 = "Ym9vdA==", "Ym4="
	every.AndWrappedBEKB64, every.AndNonceB64 = "YW5k", "YW4="
	every.KeySlots = append(every.KeySlots,
		KeySlot{Type: SlotPassphrase, Policy: PolicyAND, WrappedBEKB64: "", NonceB64: "", Argon2SaltB64: "c2FsdA=="},
		KeySlot{Type: SlotGuardianMS, WrappedBEKB64: "Zw==", NonceB64: "bg==", GuardianGroup: "EGuardianGroup", ThresholdM: 2, ThresholdN: 3})
	every.KelSN, every.KelSAID = "1a", "EKelSaid"
	every.CiphertextDigestQB64, every.ContentKeyCommitmentB64 = "ECipher", "Y29tbWl0"
	every.IdentitySigs = []string{"AASig"}
	cases := []struct {
		name string
		m    Manifest
	}{{"complete owners-only header", m}, {"every optional member present, as version 1 wrote them", every}, {"every escaped character", esc}, {"empty lists written []", empty}}
	for _, real := range []struct{ name, path string }{
		{"a real archive's header", realArchiveHeaderPath},
		{"a real archive's header of version 1, as the earlier release wrote it", versionOneHeaderPath},
	} {
		raw, err := os.ReadFile(real.path)
		if err != nil {
			return v, err
		}
		var rm Manifest
		if err := json.Unmarshal(raw, &rm); err != nil {
			return v, err
		}
		cases = append(cases, struct {
			name string
			m    Manifest
		}{real.name, rm})
	}
	for _, c := range cases {
		raw, err := json.Marshal(c.m)
		if err != nil {
			return v, err
		}
		v.CanonicalHeader = append(v.CanonicalHeader, canonicalHeaderVector{Name: c.name, Manifest: raw, Bytes: string(raw)})
	}
	marked := m
	marked.FormatVersion, marked.WrittenBy = formatVersionSigned, "machine"
	markedV3, _ := json.Marshal(marked)
	nullSigned, _ := json.Marshal(signedEmpty)
	nullSigned = bytes.Replace(bytes.Replace(nullSigned, []byte(`"sections":[]`), []byte(`"sections":null`), 1), []byte(`"key_slots":[]`), []byte(`"key_slots":null`), 1)
	good, _ := json.Marshal(m)
	for _, r := range []struct{ name, bytes string }{
		{"an empty list written null in a header with the identity's fields", string(nullSigned)},
		{"a writer's mark in a header of version 3", string(markedV3)},
		{"a duplicate member", strings.Replace(string(good), `"slot_policy":"or"`, `"slot_policy":"and","slot_policy":"or"`, 1)},
		{"an unknown member", strings.Replace(string(good), `"slot_policy":"or"`, `"slot_policy":"or","extra":"x"`, 1)},
		{"members in another order", strings.Replace(string(good), `"format_version":1,"created_at":"2026-12-01T09:00:00Z"`, `"created_at":"2026-12-01T09:00:00Z","format_version":1`, 1)},
		{"an ampersand not escaped", strings.Replace(string(esc2(m)), `\u0026`, `&`, 1)},
		{"a control character escaped in upper-case hex", strings.Replace(string(esc2(m)), `\u001f`, `\u001F`, 1)},
		{"a backspace written as \\u0008", strings.Replace(string(esc2(m)), `\b`, `\u0008`, 1)},
	} {
		v.CanonicalHeader = append(v.CanonicalHeader, canonicalHeaderVector{Name: r.name, Bytes: r.bytes, Refused: true})
	}

	// Archive text, full and delta.
	log := oneKeyLog()
	for _, c := range []struct {
		name   string
		mutate func(*Manifest)
	}{{"a full archive", nil}, {"a delta", func(m *Manifest) { m.SnapshotType, m.SelfSufficient = SnapshotDelta, false }}} {
		sm, ct, _, err := signedVectorHeader(log, c.mutate)
		if err != nil {
			return v, err
		}
		header, _ := json.Marshal(sm)
		unsigned, _ := UnsignedHeaderDigest(sm)
		text, _ := ArchiveText(sm)
		v.ArchiveText = append(v.ArchiveText, archiveTextVector{c.name, string(header), hex.EncodeToString(ct), unsigned, string(text), vectorPlace(log.places["0"]), sm.IdentitySigs})
	}

	// Signatures: one, by the machine's own key at its index, of that key's
	// type; the identity's whole threshold is not asked for.
	k1, k2 := keyFrom(0x31), keyFrom(0x32)
	text := []byte(v.ArchiveText[0].Text)
	ceremony := KeyLogPlace{SN: "2", SAID: "ESecond", Keys: []string{verkey(k1), verkey(k2)}, Threshold: json.RawMessage(`"2"`)}
	own0, _ := keri.EncodeIndexedSignature(ed25519.Sign(k1, text), keri.SamePlace(0))
	own1, _ := keri.EncodeIndexedSignature(ed25519.Sign(k2, text), keri.SamePlace(1))
	atWrongIndex, _ := keri.EncodeIndexedSignature(ed25519.Sign(k1, text), keri.SamePlace(1))
	outsider, _ := keri.EncodeIndexedSignature(ed25519.Sign(keyFrom(0x39), text), keri.SamePlace(0))
	for _, c := range []sigsVector{
		{Name: "one Ed25519 key, threshold 1", Place: vectorPlace(log.places["0"]), Sigs: v.ArchiveText[0].IdentitySigs, OK: true},
		{Name: "the machine's own key at index 0 of two, threshold 2", Place: vectorPlace(ceremony), Sigs: []string{own0}, OK: true},
		{Name: "a key at index 1 of two", Place: vectorPlace(ceremony), Sigs: []string{own1}, OK: false, Refusal: "not_the_machines_key"},
		{Name: "two signatures", Place: vectorPlace(ceremony), Sigs: []string{own0, own1}, OK: false},
		{Name: "a signature at another key's index", Place: vectorPlace(ceremony), Sigs: []string{atWrongIndex}, OK: false, Refusal: "not_the_machines_key"},
		{Name: "a key not in the key state", Place: vectorPlace(ceremony), Sigs: []string{outsider}, OK: false},
		{Name: "no signature", Place: vectorPlace(ceremony), Sigs: []string{}, OK: false},
	} {
		c.Text = string(text)
		key, err := VerifyIdentitySigs(text, c.Sigs, c.Place.place())
		if (err == nil) != c.OK || (c.Refusal != "") != errors.Is(err, ErrNotTheMachinesKey) {
			return v, errors.New("signature vector " + c.Name + " does not hold")
		}
		c.Key = key
		v.SigsByType = append(v.SigsByType, c)
	}

	// After rotation: the keys in force at kel_sn still verify; the keys in
	// force now do not.
	k3 := keyFrom(0x33)
	now := KeyLogPlace{SN: "5", SAID: "EFifthAfterTwoRotations", Keys: []string{verkey(k3)}, Threshold: json.RawMessage(`"1"`)}
	v.AfterRotation.Text = string(text)
	v.AfterRotation.Sigs = v.ArchiveText[0].IdentitySigs
	v.AfterRotation.AtKelSN = vectorPlace(log.places["0"])
	v.AfterRotation.Now = vectorPlace(now)
	v.AfterRotation.VerifiesAt = "place_at_kel_sn"
	if _, err := VerifyIdentitySigs(text, v.AfterRotation.Sigs, log.places["0"]); err != nil {
		return v, err
	}
	if _, err := VerifyIdentitySigs(text, v.AfterRotation.Sigs, now); err == nil {
		return v, errors.New("the after-rotation vector does not hold")
	}

	// Checked when made.
	checked := func(name string, mutate func(*Manifest), ctMut func([]byte) []byte, bekMut func([]byte) []byte, place KeyLogPlace) error {
		var before func(*Manifest)
		if strings.HasPrefix(name, "signed as ") {
			before, mutate = mutate, nil
		}
		sm, ct, bek, err := signedVectorHeader(log, before)
		if err != nil {
			return err
		}
		if mutate != nil {
			mutate(&sm)
		}
		if ctMut != nil {
			ct = ctMut(ct)
		}
		if bekMut != nil {
			bek = bekMut(bek)
		}
		header, _ := json.Marshal(sm)
		l := &aKeyLog{places: map[string]KeyLogPlace{place.SN: place}, now: place.SN}
		raw, err := EncodeArchive(&ArchiveFile{Manifest: sm, Ciphertext: ct})
		if err != nil {
			return err
		}
		_, cerr := checkTheIdentitySigned(raw, bek, l)
		if cerr == nil && sm.SnapshotType == SnapshotFull && sm.SelfSufficient {
			cerr = CheckEligible(sm)
		}
		got := refusalOf(cerr)
		v.CheckedWhenMade = append(v.CheckedWhenMade, checkedVector{name, string(header), hex.EncodeToString(ct), hex.EncodeToString(bek), vectorPlace(place), got})
		return nil
	}
	p0 := log.places["0"]
	otherSAID := p0
	otherSAID.SAID = "EAnotherEventAtThisPlace000000000000000000"
	for _, err := range []error{
		checked("passes", nil, nil, nil, p0),
		checked("the ciphertext changed", nil, func(c []byte) []byte { c = append([]byte(nil), c...); c[0] ^= 1; return c }, nil, p0),
		checked("another content key", nil, nil, func(b []byte) []byte { return bytes.Repeat([]byte{0x6c}, 32) }, p0),
		checked("the log holds another event at kel_sn", nil, nil, nil, otherSAID),
		checked("a slot changed after signing", func(m *Manifest) { m.KeySlots[0].NonceB64 = "b3RoZXI=" }, nil, nil, p0),
		checked("a field missing", func(m *Manifest) { m.ContentKeyCommitmentB64 = "" }, nil, nil, p0),
		checked("signed as a complete archive with a passphrase layer", func(m *Manifest) { m.AndWrappedBEKB64 = "YW5k" }, nil, nil, p0),
		checked("signed as a complete archive with 64 sealed slots", func(m *Manifest) {
			for len(m.KeySlots) < MaxSealedSlots {
				m.KeySlots = append(m.KeySlots, m.KeySlots[0])
			}
		}, nil, nil, p0),
		checked("signed as a complete archive with 65 sealed slots", func(m *Manifest) {
			for len(m.KeySlots) <= MaxSealedSlots {
				m.KeySlots = append(m.KeySlots, m.KeySlots[0])
			}
		}, nil, nil, p0),
	} {
		if err != nil {
			return v, err
		}
	}
	return v, nil
}

// esc2 is m with a tier holding characters the escape table names.
func esc2(m Manifest) []byte {
	m.Tiers = []string{"x\b\x1f&"}
	raw, _ := json.Marshal(m)
	return raw
}

// The committed vectors are what this code computes, each refusal is the one
// named, and an independent implementation written from the note agrees.
func TestArchiveOfIdentityVectorsHold(t *testing.T) {
	if contractcheck.Writing(t) {
		result := ownersOnlyArchive(t, oneKeyLog(), oneKeyLog(), SnapshotFull)
		arch, _ := DecodeArchive(result.Bytes)
		if err := os.WriteFile(realArchiveHeaderPath, append(arch.RawManifest, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := computeArchiveVectors()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.CheckedWhenMade {
		want := map[string]string{"passes": "", "the ciphertext changed": "ciphertext_mismatch", "another content key": "content_key_mismatch",
			"the log holds another event at kel_sn": "archive_not_in_log", "a slot changed after signing": "identity_signature_invalid",
			"a field missing": "archive_not_signed", "signed as a complete archive with a passphrase layer": "archive_needs_more_than_an_owner",
			"signed as a complete archive with 64 sealed slots": "", "signed as a complete archive with 65 sealed slots": "archive_needs_more_than_an_owner"}[c.Name]
		if c.Refusal != want {
			t.Fatalf("%s: refused as %q, want %q", c.Name, c.Refusal, want)
		}
	}
	for _, c := range got.CanonicalHeader {
		arch := &ArchiveFile{RawManifest: []byte(c.Bytes)}
		if err := json.Unmarshal([]byte(c.Bytes), &arch.Manifest); err != nil && !c.Refused {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if refused := manifestIsCanonical(arch) != nil; refused != c.Refused {
			t.Fatalf("%s: refused %v, want %v", c.Name, refused, c.Refused)
		}
	}
	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(archiveOfIdentityVectorsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(archiveOfIdentityVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatalf("%s is not what this core computes:\n%s", archiveOfIdentityVectorsPath, out)
	}
	contractcheck.IndependentlyWith(t, "../contracts/check_archive_of_identity_vectors.py", archiveOfIdentityVectorsPath, "blake3", "cryptography")
}
