package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

const recoveryExchangeVectorsPath = "recovery-exchange-vectors.json"

type rxSeeds struct {
	Owner         string `json:"owner_ed25519"`
	MachineBackup string `json:"machine_backup_ed25519"`
	Restore       string `json:"restore_ikm"`
	Ephemeral     string `json:"hpke_ikm_e"`
	ContentKey    string `json:"content_key"`
}

type rxVectors struct {
	About          string             `json:"about"`
	Seeds          rxSeeds            `json:"seeds_hex"`
	RestoreBinding []rxBinding        `json:"restore_binding"`
	MinimumTCB     []rxTCB            `json:"minimum_tcb"`
	HPKE           rxHPKE             `json:"hpke"`
	ApprovalText   []rxSigned         `json:"approval_text"`
	DeclineText    rxSigned           `json:"decline_text"`
	RestoreStatus  []rxSigned         `json:"restore_status"`
	HeaderDigest   rxHeaderDigest     `json:"header_digest"`
	MachineRefuse  rxMachineRefusals  `json:"machine_refusals"`
	DeviceRefuse   []rxDeviceRefusal  `json:"device_refusals"`
	TwoPurposes    []rxPurposeRefusal `json:"two_purposes"`
}

type rxBinding struct {
	Fields      map[string]string `json:"fields"`
	Binding     string            `json:"binding"`
	Nonce       string            `json:"nonce"`
	ReportData  string            `json:"report_data_hex"`
	MatchNumber string            `json:"match_number"`
}

type rxTCB struct {
	ReportedTCB string                    `json:"reported_tcb_hex"`
	Minimum     secureenclave.ReportedTCB `json:"minimum"`
	OK          bool                      `json:"ok"`
}

type rxHPKE struct {
	RestorePublicB64 string          `json:"restore_public_key_b64"`
	AAD              string          `json:"aad"`
	SealedB64        string          `json:"sealed_key_b64"`
	SealedDigest     string          `json:"sealed_key_digest"`
	Refused          []rxHPKERefusal `json:"refused"`
	RefusedToSeal    []rxHPKERefusal `json:"refused_to_seal"`
}

type rxHPKERefusal struct {
	Name      string `json:"name"`
	AAD       string `json:"aad"`
	SealedB64 string `json:"sealed_key_b64"`
}

type rxSigned struct {
	Name      string            `json:"name"`
	Fields    map[string]string `json:"fields"`
	Text      string            `json:"text"`
	Signature string            `json:"signature"`
	Key       string            `json:"key"`
}

type rxHeaderDigest struct {
	FileB64      string `json:"file_b64"`
	HeaderDigest string `json:"header_digest"`
}

type rxMachineRefusals struct {
	Own   machineValuesJSON `json:"machine_values"`
	Cases []rxMachineCase   `json:"cases"`
}

type machineValuesJSON struct {
	Kind                string   `json:"kind"`
	ExchangeID          string   `json:"exchange_id"`
	ExpiresAt           string   `json:"expires_at"`
	URL                 string   `json:"machine_url"`
	RestorePublicKeyB64 string   `json:"restore_public_key_b64"`
	BackupSigningKey    string   `json:"backup_signing_key"`
	HeaderDigest        string   `json:"header_digest"`
	CiphertextDigest    string   `json:"ciphertext_digest"`
	Identifier          string   `json:"identifier"`
	KelSN               string   `json:"kel_sn"`
	KelSAID             string   `json:"kel_said"`
	Measurement         string   `json:"measurement"`
	ExpectedOwner       string   `json:"expected_owner"`
	Nonces              []string `json:"nonces"`
}

func (m machineValuesJSON) values() machineValues {
	return machineValues{Kind: m.Kind, ExchangeID: m.ExchangeID, ExpiresAt: m.ExpiresAt, URL: m.URL,
		RestorePublicKeyB64: m.RestorePublicKeyB64, BackupSigningKey: m.BackupSigningKey, HeaderDigest: m.HeaderDigest,
		CiphertextDigest: m.CiphertextDigest, Identifier: m.Identifier, KelSN: m.KelSN, KelSAID: m.KelSAID,
		Measurement: m.Measurement, ExpectedOwner: m.ExpectedOwner, Nonces: m.Nonces}
}

type rxMachineCase struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Code string `json:"code"`
}

type rxDeviceRefusal struct {
	Name  string           `json:"name"`
	Offer restoreOfferJSON `json:"offer"`
	Now   string           `json:"now"`
	Code  string           `json:"code"`
}

type restoreOfferJSON restoreOffer

type rxPurposeRefusal struct {
	Told string `json:"machine_told"`
	Role string `json:"approval_role"`
	Code string `json:"code"`
}

func rxSeed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func computeRecoveryExchangeVectors() (rxVectors, error) {
	var v rxVectors
	v.About = "The restore exchange's texts and bindings (ADR-029 Amendment 6, contracts/recovery/recovery-exchange.md). " +
		"Texts are in the one form of contracts/founding/founding-exchange.md. restore_binding: Blake3-256 over IA-BOX-RESTORE-V1 then " +
		"exchange_id, purpose, machine_url, restore_public_key_b64, backup_signing_key, header_digest, expires_at, each preceded by its " +
		"length in four bytes big-endian, unpadded base64url; report data is Blake3-256 of 'IA-SNP-BIND-V1' LF binding LF nonce, then 32 zero " +
		"bytes; the match number is the binding's first four bytes, big-endian, modulo 1000000, six digits. minimum_tcb: REPORTED_TCB as " +
		"little-endian uint64 hex, boot loader byte 0, TEE byte 1, SNP byte 6, microcode byte 7, each at or above the minimum. hpke: RFC 9180 " +
		"base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, info identity-agent-restore-content-key-v1; the restore key pair " +
		"and the ephemeral key are DeriveKeyPair of their ikm; sealed is enc then ciphertext; refused cases must not open. approval_text and " +
		"decline_text are signed by the owner key at index 0 (CESR indexed Ed25519, code A); restore_status by the machine's backup signing " +
		"key (CESR 0B). machine_refusals: the machine's own values and approval texts, each refused with the code named (empty: accepted). " +
		"device_refusals: offers judged at 'now' before any network step; a header of format 3 carries no writer's mark " +
		"(written_by, writer_key_b64, auth_tag_b64), a header of an earlier format may, and a format above 3 is refused as newer than this software."
	v.Seeds = rxSeeds{hex.EncodeToString(rxSeed(0x0a)), hex.EncodeToString(rxSeed(0x0b)), hex.EncodeToString(rxSeed(0x0c)),
		hex.EncodeToString(rxSeed(0x0d)), hex.EncodeToString(rxSeed(0x6b))}
	owner := ed25519.NewKeyFromSeed(rxSeed(0x0a))
	machine := ed25519.NewKeyFromSeed(rxSeed(0x0b))
	ownerKey := iacrypto.VerkeyQB64(owner.Public().(ed25519.PublicKey))
	machineKey := base64.StdEncoding.EncodeToString(machine.Public().(ed25519.PublicKey))
	restorePriv, restorePub, err := backup.RestorePrivateKeyFromSeed(rxSeed(0x0c))
	if err != nil {
		return v, err
	}
	restoreB64 := base64.StdEncoding.EncodeToString(restorePub)

	// The header and the archive it is of.
	header := backup.NewManifest("EIdentityOfTheVectorExchange00000000000000", []string{backup.TierCritical}, backup.SnapshotFull)
	header.CreatedAt, header.SelfSufficient, header.PayloadNonceB64 = "2026-12-01T09:00:00Z", true, "bm9uY2U="
	header.Sections = []backup.SectionMeta{{Name: "identity_state", DigestBlake3QB64: "ESection00000000000000000000000000000000000", SizePlaintext: 2}}
	header.KeySlots = []backup.KeySlot{{Type: backup.SlotSealedX25519, Policy: backup.PolicyOR, WrappedBEKB64: "dw==", NonceB64: "bg==", EphemeralPubB64: "ZQ=="}}
	// Signed by its identity, in the format that says nothing more of who
	// wrote it: no writer's mark.
	header.FormatVersion = backup.FormatVersion
	header.KelSN, header.KelSAID, header.CiphertextDigestQB64 = "0", "EKelSaid0000000000000000000000000000000000", "ECipher000000000000000000000000000000000000"
	header.ContentKeyCommitmentB64 = backup.ContentKeyCommitment(rxSeed(0x6b))
	header.IdentitySigs = []string{"AA" + string(bytes.Repeat([]byte("A"), 86))}
	headerBytes, _ := json.Marshal(header)
	file, err := backup.EncodeArchive(&backup.ArchiveFile{Manifest: header, Ciphertext: []byte("ciphertext")})
	if err != nil {
		return v, err
	}
	headerDigest, _ := backup.HeaderDigest(headerBytes)
	v.HeaderDigest = rxHeaderDigest{base64.StdEncoding.EncodeToString(file), headerDigest}

	exchangeID := base64.RawURLEncoding.EncodeToString(rxSeed(0x0e))
	nonce := base64.RawURLEncoding.EncodeToString(rxSeed(0x0f))
	machineURL, expires := "https://box.example:8443/a7Qm2xVb", "2026-12-01T09:15:00Z"
	for _, purpose := range []string{restoreRoleCheck, restoreRoleRestore} {
		f := map[string]string{"exchange_id": exchangeID, "purpose": purpose, "machine_url": machineURL,
			"restore_public_key_b64": restoreB64, "backup_signing_key": machineKey, "header_digest": headerDigest, "expires_at": expires}
		b, err := iacrypto.RestoreBinding(exchangeID, purpose, machineURL, restoreB64, machineKey, headerDigest, expires)
		if err != nil {
			return v, err
		}
		match, _ := iacrypto.RestoreMatchNumber(b)
		v.RestoreBinding = append(v.RestoreBinding, rxBinding{f, b, nonce,
			hex.EncodeToString(secureenclave.BindReportData(iacrypto.RestoreReportValue(b, nonce))), match})
	}

	floor := secureenclave.ReportedTCB{Bootloader: 3, TEE: 0, SNP: 8, Microcode: 115}
	for _, c := range []struct {
		v  uint64
		ok bool
	}{{0x7308000000000003, true}, {0x7409000000000104, true}, {0x7308000000000002, false},
		{0x7307000000000003, false}, {0x7208000000000003, false}} {
		if secureenclave.TCBOf(c.v).AtLeast(floor) != c.ok {
			return v, errors.New("a minimum_tcb vector does not hold")
		}
		v.MinimumTCB = append(v.MinimumTCB, rxTCB{hex.EncodeToString(le64(c.v)), floor, c.ok})
	}

	aad, _ := restoreAAD(exchangeID, headerDigest, "EOwnerIdentityOfTheVector000000000000000000", restoreB64)
	sealed, err := backup.SealContentKey(restorePub, rxSeed(0x6b), aad, rxSeed(0x0d))
	if err != nil {
		return v, err
	}
	if got, err := backup.OpenContentKey(restorePriv, sealed, aad); err != nil || !bytes.Equal(got, rxSeed(0x6b)) {
		return v, errors.New("the hpke vector does not open")
	}
	digest, _ := backup.SealedKeyDigest(sealed)
	v.HPKE = rxHPKE{RestorePublicB64: restoreB64, AAD: string(aad), SealedB64: base64.StdEncoding.EncodeToString(sealed), SealedDigest: digest}
	changedEnc := append([]byte(nil), sealed...)
	changedEnc[3] ^= 1
	zeroEnc := append(make([]byte, 32), sealed[32:]...)
	for _, r := range []rxHPKERefusal{
		{"another aad", string(aad) + " ", base64.StdEncoding.EncodeToString(sealed)},
		{"a changed enc", string(aad), base64.StdEncoding.EncodeToString(changedEnc)},
		{"an all-zero enc, whose shared secret RFC 9180 refuses", string(aad), base64.StdEncoding.EncodeToString(zeroEnc)},
	} {
		raw, _ := base64.StdEncoding.DecodeString(r.SealedB64)
		if _, err := backup.OpenContentKey(restorePriv, raw, []byte(r.AAD)); err == nil {
			return v, errors.New("an hpke refusal opened")
		}
		v.HPKE.Refused = append(v.HPKE.Refused, r)
	}
	zeroKey := make([]byte, 32)
	if _, err := backup.SealContentKey(zeroKey, rxSeed(0x6b), aad, rxSeed(0x0d)); err == nil {
		return v, errors.New("a content key was sealed to an all-zero restore key")
	}
	v.HPKE.RefusedToSeal = append(v.HPKE.RefusedToSeal, rxHPKERefusal{Name: "an all-zero restore key, whose shared secret RFC 9180 refuses",
		AAD: string(aad), SealedB64: base64.StdEncoding.EncodeToString(zeroKey)})

	ownerAID := "EOwnerIdentityOfTheVector000000000000000000"
	signAsOwner := func(text []byte) string {
		s, _ := keri.EncodeIndexedSignature(ed25519.Sign(owner, text), keri.SamePlace(0))
		return s
	}
	approvalFor := func(role string) restoreApproval {
		return restoreApproval{AttestationNonce: nonce, BackupSigningKey: machineKey, CiphertextDigest: header.CiphertextDigestQB64,
			ExchangeID: exchangeID, ExpiresAt: expires, HeaderDigest: headerDigest, Identifier: header.IdentityAID,
			KelSAID: header.KelSAID, KelSN: header.KelSN, MachineURL: machineURL, Measurement: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48)),
			OwnerAID: ownerAID, RestorePublicKeyB64: restoreB64, Role: role, SealedKeyDigest: digest,
			WitnessedSAID: header.KelSAID, WitnessedSN: header.KelSN}
	}
	for _, role := range []string{restoreRoleCheck, restoreRoleRestore} {
		a := approvalFor(role)
		text, _ := a.text()
		v.ApprovalText = append(v.ApprovalText, rxSigned{role, a.fields(), string(text), signAsOwner(text), ownerKey})
	}
	// A restore that goes live of an identity whose owners name its keys:
	// the approval names the owner's part of the recovery rotation too.
	ownersPart := func(a *restoreApproval) {
		a.OwnerKey = iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(rxSeed(0x0e)).Public().(ed25519.PublicKey))
		a.OwnerNextDigest, _ = iacrypto.NextKeyDigest(iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(rxSeed(0x1e)).Public().(ed25519.PublicKey)))
		a.OwnerNextPostQuantumDigest = "EPostQuantumDigestOfTheVector00000000000000"
	}
	{
		a := approvalFor(restoreRoleRestore)
		ownersPart(&a)
		text, _ := a.text()
		v.ApprovalText = append(v.ApprovalText, rxSigned{"restore_identity, naming the owner's keys", a.fields(), string(text), signAsOwner(text), ownerKey})
	}
	dt, _ := restoreDeclineText("declined", exchangeID, ownerAID)
	v.DeclineText = rxSigned{"declined", map[string]string{"code": "declined", "exchange_id": exchangeID, "owner_aid": ownerAID, "role": restoreRoleDecline},
		string(dt), signAsOwner(dt), ownerKey}
	for _, st := range []struct{ state, code, identifier string }{
		{restoreStateOffered, "", header.IdentityAID}, {restoreStateOpening, "", header.IdentityAID},
		{restoreStateOpening, "witnesses_unreachable", header.IdentityAID}, {restoreStatePassed, "", header.IdentityAID},
		{restoreStateRestoring, "", header.IdentityAID}, {restoreStateRestoring, "witnesses_unreachable", header.IdentityAID},
		{restoreStateLive, "", header.IdentityAID}, {restoreStateRefused, "still_running", header.IdentityAID},
		{restoreStateRefused, "log_not_as_approved", header.IdentityAID}, {restoreStateExpired, "", header.IdentityAID},
		{restoreStateRefused, "abandoned", header.IdentityAID}, {restoreStateRefused, "interrupted", header.IdentityAID},
		{restoreStateRefused, "machine_holds_an_identity", header.IdentityAID},
		{restoreStateRefused, "no_witnesses", header.IdentityAID}, {restoreStateRefused, "more_than_one_key", header.IdentityAID},
		{restoreStateRefused, "keys_moved_since_this_backup", header.IdentityAID},
		{restoreStateRefused, "cannot_open", header.IdentityAID},
		{restoreStateRestoring, "duplicity", header.IdentityAID},
		{restoreStateAwaitingOwners, "", header.IdentityAID},
		{restoreStateUnknown, "", ""},
	} {
		text, _ := restoreStatusText(st.code, exchangeID, st.identifier, "status-nonce", st.state)
		sig, err := login.SignString(string(text), rxSeed(0x0b))
		if err != nil {
			return v, err
		}
		v.RestoreStatus = append(v.RestoreStatus, rxSigned{st.state + " " + st.code, map[string]string{"code": st.code,
			"exchange_id": exchangeID, "identifier": st.identifier, "nonce": "status-nonce", "role": restoreRoleStatus, "state": st.state},
			string(text), sig, machineKey})
	}

	own := machineValuesJSON{Kind: restoreRoleCheck, ExchangeID: exchangeID, ExpiresAt: expires, URL: machineURL,
		RestorePublicKeyB64: restoreB64, BackupSigningKey: machineKey, HeaderDigest: headerDigest,
		CiphertextDigest: header.CiphertextDigestQB64, Identifier: header.IdentityAID, KelSN: header.KelSN, KelSAID: header.KelSAID,
		Measurement: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48)), ExpectedOwner: ownerAID, Nonces: []string{nonce}}
	v.MachineRefuse.Own = own
	textOf := func(mut func(*restoreApproval)) string {
		a := approvalFor(restoreRoleCheck)
		if mut != nil {
			mut(&a)
		}
		t, _ := a.text()
		return string(t)
	}
	honest := textOf(nil)
	for _, c := range []struct {
		name, text string
	}{
		{"an honest approval", honest},
		{"not in the one form", string(bytes.Replace([]byte(honest), []byte(`","`), []byte(`", "`), 1))},
		{"another exchange", textOf(func(a *restoreApproval) { a.ExchangeID = "another" })},
		{"another restore key", textOf(func(a *restoreApproval) { a.RestorePublicKeyB64 = "AAAA" })},
		{"another header", textOf(func(a *restoreApproval) { a.HeaderDigest = "Eother" })},
		{"another machine URL", textOf(func(a *restoreApproval) { a.MachineURL = "https://box.example:8443/another" })},
		{"another measurement", textOf(func(a *restoreApproval) { a.Measurement = "00" })},
		{"another owner identity", textOf(func(a *restoreApproval) { a.OwnerAID = "Eanother" })},
		{"a nonce the machine did not attest", textOf(func(a *restoreApproval) { a.AttestationNonce = "unattested" })},
		{"the other role", textOf(func(a *restoreApproval) { a.Role = restoreRoleRestore })},
		{"a check that names an owner's keys", textOf(ownersPart)},
		{"an owner's key with no next digests", textOf(func(a *restoreApproval) { a.OwnerKey = "DOwnerKey" })},
	} {
		code := ""
		if _, r := judgeTheApprovalText(own.values(), c.text); r != nil {
			code = r.Code
		}
		v.MachineRefuse.Cases = append(v.MachineRefuse.Cases, rxMachineCase{c.name, c.text, code})
	}

	offerOf := func(mut func(*restoreOffer, *backup.Manifest)) restoreOfferJSON {
		h := header
		o := restoreOffer{ExchangeID: exchangeID, Purpose: restoreRoleCheck, ExpiresAt: expires, MachineURL: machineURL,
			RestorePublicKeyB64: restoreB64, BackupSigningKey: machineKey}
		if mut != nil {
			mut(&o, &h)
		}
		hb, _ := json.Marshal(h)
		o.HeaderB64 = base64.StdEncoding.EncodeToString(hb)
		o.HeaderDigest, _ = backup.HeaderDigest(hb)
		o.AttestationBinding, _ = iacrypto.RestoreBinding(o.ExchangeID, o.Purpose, o.MachineURL, o.RestorePublicKeyB64,
			o.BackupSigningKey, o.HeaderDigest, o.ExpiresAt)
		return restoreOfferJSON(o)
	}
	now := "2026-12-01T09:05:00Z"
	for _, c := range []struct {
		name  string
		offer restoreOfferJSON
		now   string
	}{
		{"an offer the device goes on with", offerOf(nil), now},
		{"a delta", offerOf(func(_ *restoreOffer, h *backup.Manifest) {
			h.SnapshotType, h.SelfSufficient = backup.SnapshotDelta, false
		}), now},
		{"no identity signature", offerOf(func(_ *restoreOffer, h *backup.Manifest) { h.IdentitySigs = nil }), now},
		// An archive written before format 3 carries a writer's mark beside
		// its identity's signature, and is still one the device goes on with.
		{"an earlier format, with the writer's mark it carried", offerOf(func(_ *restoreOffer, h *backup.Manifest) {
			h.FormatVersion, h.WrittenBy, h.WriterKeyB64, h.AuthTagB64 = 1, "machine", machineKey, "dGFn"
		}), now},
		{"a writer's mark in the format that carries none", offerOf(func(_ *restoreOffer, h *backup.Manifest) {
			h.WrittenBy, h.WriterKeyB64, h.AuthTagB64 = "machine", machineKey, "dGFn"
		}), now},
		{"a format newer than this software reads", offerOf(func(_ *restoreOffer, h *backup.Manifest) {
			h.FormatVersion = backup.FormatVersion + 1
		}), now},
		{"a seed slot", offerOf(func(_ *restoreOffer, h *backup.Manifest) {
			h.KeySlots = append(h.KeySlots, backup.KeySlot{Type: backup.SlotSeedHD, WrappedBEKB64: "dw==", NonceB64: "bg=="})
		}), now},
		{"expired", offerOf(nil), "2026-12-01T09:16:00Z"},
		{"further ahead than 15 minutes", offerOf(nil), "2026-12-01T08:59:00Z"},
		{"a binding that is not its fields'", func() restoreOfferJSON {
			o := offerOf(nil)
			o.AttestationBinding = "AAAA"
			return o
		}(), now},
		{"a header not its digest's", func() restoreOfferJSON {
			o := offerOf(nil)
			o.HeaderDigest = "Eother"
			return o
		}(), now},
	} {
		t, _ := time.Parse(time.RFC3339, c.now)
		code := ""
		if _, _, r := judgeTheOffer(restoreOffer(c.offer), t); r != nil {
			code = r.Code
		}
		v.DeviceRefuse = append(v.DeviceRefuse, rxDeviceRefusal{c.name, c.offer, c.now, code})
	}

	for _, c := range []struct{ told, role string }{{restoreRoleCheck, restoreRoleRestore}, {restoreRoleRestore, restoreRoleCheck}, {restoreRoleCheck, restoreRoleCheck}} {
		o := own
		o.Kind = c.told
		code := ""
		if _, r := judgeTheApprovalText(o.values(), textOf(func(a *restoreApproval) { a.Role = c.role })); r != nil {
			code = r.Code
		}
		v.TwoPurposes = append(v.TwoPurposes, rxPurposeRefusal{c.told, c.role, code})
	}
	return v, nil
}

func le64(v uint64) []byte {
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = byte(v >> (8 * i))
	}
	return out
}

// The committed vectors are what this core computes, and an independent check
// written from their note and the contract agrees.
func TestRecoveryExchangeVectorsHold(t *testing.T) {
	got, err := computeRecoveryExchangeVectors()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"an honest approval": "", "not in the one form": "text_mismatch", "another exchange": "text_mismatch",
		"another restore key": "text_mismatch", "another header": "text_mismatch", "another machine URL": "text_mismatch",
		"another measurement": "text_mismatch", "another owner identity": "not_the_expected_owner",
		"a nonce the machine did not attest": "not_the_expected_owner", "the other role": "wrong_purpose",
		"a check that names an owner's keys": "text_mismatch", "an owner's key with no next digests": "text_mismatch"}
	for _, c := range got.MachineRefuse.Cases {
		if c.Code != want[c.Name] {
			t.Fatalf("%s: %q, want %q", c.Name, c.Code, want[c.Name])
		}
	}
	wantDevice := map[string]string{"an offer the device goes on with": "", "a delta": "archive_not_eligible",
		"no identity signature": "archive_not_eligible", "a seed slot": "archive_needs_more_than_an_owner",
		"an earlier format, with the writer's mark it carried": "",
		"a writer's mark in the format that carries none":      "header_not_canonical",
		"a format newer than this software reads":              backup.CodeNewerThanThisSoftware,
		"expired": "offer_expired", "further ahead than 15 minutes": "offer_expired",
		"a binding that is not its fields'": "attestation_binding_mismatch", "a header not its digest's": "header_not_canonical"}
	for _, c := range got.DeviceRefuse {
		if c.Code != wantDevice[c.Name] {
			t.Fatalf("%s: %q, want %q", c.Name, c.Code, wantDevice[c.Name])
		}
	}
	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(recoveryExchangeVectorsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(recoveryExchangeVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatalf("%s is not what this core computes:\n%s", recoveryExchangeVectorsPath, out)
	}
	contractcheck.IndependentlyWith(t, "../contracts/check_recovery_exchange_vectors.py", recoveryExchangeVectorsPath, "blake3", "cryptography")
}
