package backup

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/keyderivation"
)

const (
	archiveOfIdentityVectorsPath = "testdata/archive-of-identity-vectors.json"
	// realArchiveHeaderPath is the header of an archive the real writer made,
	// signed by its identity, kept so the canonical-header vectors include one.
	realArchiveHeaderPath = "testdata/archive-of-identity-real-header.json"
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

func (l *aKeyLog) Place() (KeyLogPlace, error) { return l.places[l.now], nil }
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

func ownersOnlyArchive(t *testing.T, signer ArchiveSigner, snapshot string) (*ExportResult, []byte) {
	t.Helper()
	ownerPub := mustOwnerPub(t)
	result, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle:            &PayloadBundle{Ordered: []PayloadSection{{Name: "identity_state", Data: []byte(`{"aid":"EAid"}`)}}, Sections: map[string][]byte{"identity_state": []byte(`{"aid":"EAid"}`)}},
		SealToPublicKeys:  [][]byte{ownerPub},
		MachineSigningKey: keyFrom(0x42),
		SnapshotType:      snapshot,
		ArchiveSigner:     signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result, keyFrom(0x42).Public().(ed25519.PublicKey)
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
// carries where the log stood, the ciphertext's digest, the commitment and the
// signatures, which check against the key state there; the writer's mark
// covers them; and the archive still opens with the owner's phrase-derived key
// as before.
func TestAnOwnersOnlyArchiveIsSignedByItsIdentity(t *testing.T) {
	log := oneKeyLog()
	result, writer := ownersOnlyArchive(t, log, SnapshotFull)
	arch, err := DecodeArchive(result.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	m := arch.Manifest
	if m.KelSN != "0" || m.KelSAID != log.places["0"].SAID || len(m.IdentitySigs) != 1 {
		t.Fatalf("the header does not carry the identity's fields: %+v", m)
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
	if err := CheckWhoWroteIt(arch, nil, writer); err != nil {
		t.Fatalf("the writer's mark does not check: %v", err)
	}
	if !result.VerifiedAtCreation {
		t.Fatal("the archive was not counted as verified at creation")
	}
	if err := mayLeaveAnOwnedMachine(true, result.Bytes, log); err != nil {
		t.Fatalf("a signed archive may not leave: %v", err)
	}
	if err := checkTheOwnersCopy(result.Bytes, log); err != nil {
		t.Fatalf("a signed archive is not a good owners' copy: %v", err)
	}
	// The owner's key still opens it.
	priv, _, _ := keyderivation.MachineOwnerSealKey(bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, OwnerBytesLen))
	if _, _, err := OpenArchive(result.Bytes, OpenRequest{SealPrivateKey: priv}); err != nil {
		t.Fatalf("the owner's key does not open a signed archive: %v", err)
	}
}

// The writer's mark covers the identity's signatures: one changed character in
// them and the mark no longer checks, and the signature no longer verifies.
func TestTheMarkCoversTheIdentitysSignatures(t *testing.T) {
	log := oneKeyLog()
	result, writer := ownersOnlyArchive(t, log, SnapshotFull)
	arch, _ := DecodeArchive(result.Bytes)
	sig := []byte(arch.Manifest.IdentitySigs[0])
	sig[10] ^= 1
	arch.Manifest.IdentitySigs[0] = string(sig)
	raw, _ := EncodeArchive(arch)
	changed, _ := DecodeArchive(raw)
	if err := CheckWhoWroteIt(changed, nil, writer); err == nil {
		t.Fatal("the writer's mark still checks with an identity signature changed")
	}
	if err := mayLeaveAnOwnedMachine(true, raw, log); !errors.Is(err, ErrIdentitySignatureInvalid) {
		t.Fatalf("an archive with a changed identity signature may leave: %v", err)
	}
}

// A delta is signed too, and says it is not complete; an eligibility check is
// only for a complete archive.
func TestADeltaIsSignedAndSaysItIsNotComplete(t *testing.T) {
	log := oneKeyLog()
	result, _ := ownersOnlyArchive(t, log, SnapshotDelta)
	arch, _ := DecodeArchive(result.Bytes)
	text, _ := ArchiveText(arch.Manifest)
	if !strings.Contains(string(text), `"complete":"false"`) || len(arch.Manifest.IdentitySigs) == 0 {
		t.Fatalf("a delta's archive text: %s", text)
	}
}

// After an ownership ceremony the owners' keys are in the key state with every
// key required, and the machine still signs with its own key alone: the archive
// is signed and eligible. Where the machine holds no key in the key state, as
// after a hand-over, the archive is written as before and says why it is not
// eligible; with no signer, an archive is unchanged.
func TestTheMachineSignsWithItsOwnKeyAloneAndSaysWhenItCannot(t *testing.T) {
	own, owner1, owner2 := keyFrom(0x51), keyFrom(0x52), keyFrom(0x53)
	ceremony := &aKeyLog{
		places: map[string]KeyLogPlace{"3": {SN: "3", SAID: "EThird", Keys: []string{verkey(own), verkey(owner1), verkey(owner2)}, Threshold: json.RawMessage(`"3"`)}},
		now:    "3", held: heldKeys(own),
	}
	result, _ := ownersOnlyArchive(t, ceremony, SnapshotFull)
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
	result, _ = ownersOnlyArchive(t, handedOver, SnapshotFull)
	arch, _ = DecodeArchive(result.Bytes)
	if CarriesTheIdentitysSignature(arch.Manifest) {
		t.Fatal("a machine that holds no key in the key state signed its archive")
	}
	if !strings.HasPrefix(result.RecoveryByApproval, "not eligible for recovery by approval: ") ||
		!strings.Contains(result.RecoveryByApproval, "holds no key") {
		t.Fatalf("the archive does not say why it is not eligible: %q", result.RecoveryByApproval)
	}
	if err := mayLeaveAnOwnedMachine(true, result.Bytes, handedOver); err != nil {
		t.Fatalf("an unsigned owners-only archive may not leave: %v", err)
	}

	result, _ = ownersOnlyArchive(t, nil, SnapshotFull)
	arch, _ = DecodeArchive(result.Bytes)
	if CarriesTheIdentitysSignature(arch.Manifest) || result.RecoveryByApproval != "" {
		t.Fatalf("an archive with no signer changed: %+v %q", arch.Manifest, result.RecoveryByApproval)
	}
}

// Status says what the newest complete archive said of a restore by approval.
func TestStatusSaysWhetherTheNewestArchiveIsEligible(t *testing.T) {
	hist := []HistoryEntry{
		{Success: true, SelfSufficient: false, RecoveryByApproval: "not eligible for recovery by approval: it is not a complete archive"},
		{Success: true, SelfSufficient: true, RecoveryByApproval: "not eligible for recovery by approval: this Identity Agent holds no key in its identity's key state in force"},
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
	wrong := &signsTheWrongText{log}
	_, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle:            &PayloadBundle{Ordered: []PayloadSection{{Name: "x", Data: []byte("y")}}, Sections: map[string][]byte{"x": []byte("y")}},
		SealToPublicKeys:  [][]byte{mustOwnerPub(t)},
		MachineSigningKey: keyFrom(0x42),
		ArchiveSigner:     wrong,
	})
	if !errors.Is(err, ErrIdentitySignatureInvalid) {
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
	{ErrIdentityFieldsIncomplete, "archive_not_eligible"},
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
// signed by the one-key log at "0".
func aVectorHeader() (Manifest, []byte, []byte) {
	ct := bytes.Repeat([]byte{0xc7}, 48)
	bek := bytes.Repeat([]byte{0x6b}, 32)
	m := Manifest{
		FormatVersion: formatVersionOne, CreatedAt: "2026-12-01T09:00:00Z", IdentityAID: "EIdentityOfTheVectorArchive0000000000000000",
		Tiers: []string{TierCritical}, SnapshotType: SnapshotFull,
		Sections:   []SectionMeta{{Name: "identity_state", DigestBlake3QB64: "ESectionDigest00000000000000000000000000000", SizePlaintext: 14}},
		KeySlots:   []KeySlot{{Type: SlotSealedX25519, Policy: PolicyOR, WrappedBEKB64: "d3JhcHBlZA==", NonceB64: "bm9uY2U=", EphemeralPubB64: "ZXBo"}},
		SlotPolicy: PolicyOR, SelfSufficient: true, PayloadNonceB64: "cGF5bG9hZA==",
		WrittenBy: WrittenByMachine, WriterKeyB64: EncodeB64(keyFrom(0x42).Public().(ed25519.PublicKey)),
	}
	return m, ct, bek
}

func signedVectorHeader(log *aKeyLog, mutate func(*Manifest)) (Manifest, []byte, []byte, error) {
	m, ct, bek := aVectorHeader()
	if mutate != nil {
		mutate(&m)
	}
	err := signAsTheIdentity(&m, ct, bek, log)
	return m, ct, bek, err
}

func computeArchiveVectors() (archiveVectors, error) {
	var v archiveVectors
	v.Note = "Archives of an Identity Agent with owners, signed by the identity itself (ADR-029 Amendment 6). " +
		"content_key_commitment: HMAC-SHA256 keyed by the content key over the label, standard base64. " +
		"canonical_header: a header object to its one form (members in the contract's order, empty optional members left out, " +
		"tiers, sections and key_slots always written and [] when empty, strings escaped as Go's encoding/json escapes them: " +
		"\\\", \\\\, \\b, \\f, \\n, \\r, \\t, other characters below U+0020 as \\u00 and two lower-case hex digits, < > & as " +
		"\\u003c \\u003e \\u0026, U+2028 and U+2029 as \\u2028 \\u2029, everything else itself); refused: a reader refuses those bytes. " +
		"archive_text: the unsigned header (the header with auth_tag_b64 and identity_sigs left out) is Blake3-256 qb64; the text is " +
		"the one form of ciphertext_digest, complete, content_key_commitment_b64, created_at, identifier, kel_said, kel_sn, role " +
		"(archive_of_identity) and unsigned_header_digest; identity_sigs is one CESR indexed signature over it by the writing machine's own key at its index in " +
		"place, of that key's type; the identity's whole signing threshold is not asked for. It proves the archive was made by " +
		"the machine holding one of the identity's own keys at that point in its history, not that the owners agreed. Keys are " +
		"Ed25519 from seeds_hex. A production build writes and accepts Ed25519 only today: the engine refuses a post-quantum key " +
		"in an establishment event, so no key state lists one."
	v.Seeds = map[string]string{"identity_key_1": hex.EncodeToString(bytes.Repeat([]byte{0x31}, 32)),
		"identity_key_2": hex.EncodeToString(bytes.Repeat([]byte{0x32}, 32)), "machine_backup_key": hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))}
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
	}{{"complete owners-only header", m}, {"every optional member present", every}, {"every escaped character", esc}, {"empty lists written []", empty}}
	if real, err := os.ReadFile(realArchiveHeaderPath); err == nil {
		var rm Manifest
		if err := json.Unmarshal(real, &rm); err != nil {
			return v, err
		}
		cases = append(cases, struct {
			name string
			m    Manifest
		}{"a real archive's header", rm})
	} else {
		return v, err
	}
	for _, c := range cases {
		raw, err := json.Marshal(c.m)
		if err != nil {
			return v, err
		}
		v.CanonicalHeader = append(v.CanonicalHeader, canonicalHeaderVector{Name: c.name, Manifest: raw, Bytes: string(raw)})
	}
	nullSigned, _ := json.Marshal(signedEmpty)
	nullSigned = bytes.Replace(bytes.Replace(nullSigned, []byte(`"sections":[]`), []byte(`"sections":null`), 1), []byte(`"key_slots":[]`), []byte(`"key_slots":null`), 1)
	good, _ := json.Marshal(m)
	for _, r := range []struct{ name, bytes string }{
		{"an empty list written null in a header with the identity's fields", string(nullSigned)},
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
		got := refusalOf(checkTheIdentitySigned(&ArchiveFile{Manifest: sm, Ciphertext: ct}, bek, l))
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
		result, _ := ownersOnlyArchive(t, oneKeyLog(), SnapshotFull)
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
			"a field missing": "archive_not_eligible", "signed as a complete archive with a passphrase layer": "archive_needs_more_than_an_owner",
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
