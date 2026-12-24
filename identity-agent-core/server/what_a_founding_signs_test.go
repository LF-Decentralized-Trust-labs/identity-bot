package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/login"
)

// founding-exchange-vectors.json is every text a founding by an exchange
// signs, worked through for fixed keys: the request to prepare as the claimer
// signs it, alone and with a separately named founding owner, each with an
// address that holds "&"; the cancellation; the machine's answer about an
// exchange; and the offer binding the hardware vouches for. An independent
// implementation reads it to sign and check these texts as this core does.
//
// When a text changes on purpose, regenerate it with
// IA_WRITE_CONTRACTS=1 go test ./server -run TestTheFoundingExchangeVectorsHold
// and review the diff.
const foundingExchangeVectorsPath = "founding-exchange-vectors.json"

type foundingExchangeVectors struct {
	About string `json:"about"`
	// Seeds are the 32-byte Ed25519 seeds, lowercase hex, of every signer.
	Seeds map[string]string `json:"seeds"`
	// Offer is the machine's offer every text here is built from.
	Offer pairingBeginResponse `json:"offer"`
	Cases []foundingTextVector `json:"cases"`
	// Binding is the offer binding: its inputs and the value, unpadded
	// base64url of the Blake3-256 digest.
	Binding offerBindingVector `json:"offer_binding"`
}

type foundingTextVector struct {
	Label string `json:"label"`
	// Request is the request the text is built from, where there is one.
	Request json.RawMessage `json:"request,omitempty"`
	// Signer is the label of the seed that signs, and Text and Signature the
	// exact text and its CESR signature (code 0B).
	Signer    string `json:"signer"`
	Text      string `json:"text"`
	Signature string `json:"signature"`
}

type offerBindingVector struct {
	PublicKey        string `json:"public_key"`
	BackupSigningKey string `json:"backup_signing_key"`
	Binding          string `json:"binding"`
}

func vectorSeed(label string) []byte {
	b := bytes.Repeat([]byte(label), 32)
	return b[:32]
}

func vectorKey(seed []byte) string {
	return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

func computeFoundingExchangeVectors(t *testing.T) foundingExchangeVectors {
	t.Helper()
	seeds := map[string][]byte{
		"claimer": vectorSeed("c"), "founding_owner": vectorSeed("o"), "machine_backup": vectorSeed("b"),
		"machine": vectorSeed("m"), "owner_key": vectorSeed("k"),
	}
	backupKey := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seeds["machine_backup"]).Public().(ed25519.PublicKey))
	offer := pairingBeginResponse{
		ExchangeID: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", Challenge: "Y2hhbGxlbmdlLWZvci10aGUtdmVjdG9y",
		PublicKey: vectorKey(seeds["machine"]), BackupSigningKey: backupKey,
	}
	claimer := "EClaimerIdentifierForTheFoundingExchangeVect"
	founder := "EFoundingOwnerIdentifierForTheExchangeVecto"
	did := &didcomm.DID{AID: claimer, Ed: "ZWQ", Dsa: "ZHNh", X25519: "eDI1NTE5", MlKem: "a2Vt", Suite: didcomm.CipherSuite}
	alone := prepareFoundingRequest{
		ExchangeID: offer.ExchangeID, AdoptionCode: "CODE-1234 <claim>", OwnerAID: claimer,
		OwnerPublicKey: vectorKey(seeds["claimer"]),
		BackupSealPublicKeysB64: []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
			base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))},
		OwnerDID: did, OwnerAgentEndpoint: "https://owner.example/agent?a=1&b=2",
		OwnerOOBI: "https://owner.example/oobi/" + claimer + "?role=controller&x=1",
		// The owner key the founding lists, and the digests of the owner's
		// next pair: digests, never the next keys themselves.
		OwnerKey:                   vectorKey(seeds["owner_key"]),
		OwnerNextDigest:            "EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8w",
		OwnerNextPostQuantumDigest: "EAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAh",
	}
	named := alone
	named.FoundedOwner = &foundedOwner{AID: founder, PublicKey: vectorKey(seeds["founding_owner"])}
	ownerDID := *did
	ownerDID.AID = founder
	named.OwnerDID = &ownerDID

	var out foundingExchangeVectors
	out.About = "The texts a founding by an exchange signs (ADR-038 Amendments 2 and 4, ADR-087 Amendments 1 and 6): one JSON object of " +
		"strings, keys sorted, no whitespace, '<', '>' and '&' written as themselves, U+2028 and U+2029 escaped, text " +
		"that is not valid UTF-8 refused. Each is signed as UTF-8 by Ed25519 and the signature written in CESR (0B). " +
		"backup_seal_public_keys_b64 joins the keys in the order sent with one comma; owner_did is the lowercase hex " +
		"SHA-256 of the DID's signed form (IA-DIDCOMM-KEYS-V1, then each field preceded by its length in four bytes, " +
		"big-endian). The request to prepare is signed three ways: by the claimer, by a separately named founding owner, " +
		"and by the owner key it carries, each text naming its role. offer_binding is Blake3-256 over IA-BOX-OFFER-V4 and " +
		"then the key and the backup signing key, each preceded by its length in four bytes, big-endian, as unpadded base64url."
	out.Offer = offer
	out.Seeds = map[string]string{}
	for k, v := range seeds {
		out.Seeds[k] = hex.EncodeToString(v)
	}
	add := func(label, signer string, req any, text []byte) {
		sig, err := login.SignString(string(text), seeds[signer])
		if err != nil {
			t.Fatal(err)
		}
		c := foundingTextVector{Label: label, Signer: signer, Text: string(text), Signature: sig}
		if req != nil {
			c.Request, _ = json.Marshal(req)
		}
		out.Cases = append(out.Cases, c)
	}
	text, err := prepareFoundingText(alone, offer, prepareFoundingRole)
	if err != nil {
		t.Fatal(err)
	}
	add("prepare, the claimer is the owner", "claimer", alone, text)
	text, _ = prepareFoundingText(named, offer, prepareFoundingRole)
	add("prepare naming a founding owner, as the claimer signs it", "claimer", named, text)
	text, _ = prepareFoundingText(named, offer, foundedOwnerRole)
	add("prepare naming a founding owner, as the founding owner signs it", "founding_owner", named, text)
	text, _ = prepareFoundingText(alone, offer, ownerKeyRole)
	add("prepare, as the owner key signs it", "owner_key", alone, text)
	text, _ = prepareFoundingText(named, offer, ownerKeyRole)
	add("prepare naming a founding owner, as the owner key signs it", "owner_key", named, text)
	replace := replaceAMachineRequest{ExchangeID: offer.ExchangeID, OwnerAID: claimer, OwnerPublicKey: alone.OwnerPublicKey,
		Ceremony: "00112233445566778899aabbccddeeff", From: "EEstablishmentEventTheReplacementFollowsVect",
		ExpiresAt: "2026-12-24T12:00:00Z", Organisation: "EOrganisationWhoseMachineIsReplacedForVector",
		BackupSealPublicKeysB64: alone.BackupSealPublicKeysB64,
		BackupSealOwnerBytesB64: []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)),
			base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))}}
	text, _ = replacementText(replacementSigned{ExchangeID: replace.ExchangeID, Challenge: offer.Challenge,
		Organisation: replace.Organisation, MachineKey: offer.PublicKey, Ceremony: replace.Ceremony, From: replace.From,
		ExpiresAt: replace.ExpiresAt, BackupSealPublicKeysB64: replace.BackupSealPublicKeysB64,
		BackupSealOwnerBytesB64: replace.BackupSealOwnerBytesB64})
	add("a request that a waiting machine replace a lost one", "claimer", replace, text)
	text, _ = cancelFoundingText(offer.Challenge, offer.ExchangeID, claimer)
	add("cancel a prepared founding", "claimer", nil, text)
	// Every answer the status route gives. A cancelled exchange is answered
	// as expired, and one whose commit is being finished as committed.
	for _, st := range []struct{ label, expires, identifier, state string }{
		{"the answer about an offered exchange", "", "", "offered"},
		{"the answer about a prepared exchange", "2026-12-01T12:00:00Z", "", "prepared"},
		{"the answer about a committed exchange, also given while its commit is finished",
			"", "EFoundedIdentifierOfTheMachineForTheVectors", "committed"},
		{"the answer about an expired or cancelled exchange", "", "", "expired"},
		{"the answer about an exchange the machine does not hold", "", "", "unknown"},
	} {
		text, _ = foundingStatusText(offer.ExchangeID, st.expires, st.identifier, "bm9uY2U", st.state)
		add(st.label, "machine_backup", nil, text)
	}

	binding, err := iacrypto.PairingOfferBinding(offer.PublicKey, offer.BackupSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	out.Binding = offerBindingVector{PublicKey: offer.PublicKey, BackupSigningKey: offer.BackupSigningKey, Binding: binding}
	return out
}

func TestTheFoundingExchangeVectorsHold(t *testing.T) {
	got := computeFoundingExchangeVectors(t)
	for _, c := range got.Cases {
		seed, _ := hex.DecodeString(got.Seeds[c.Signer])
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if ok, err := login.VerifyString(c.Text, c.Signature, pub); err != nil || !ok {
			t.Fatalf("%s: the signature does not verify", c.Label)
		}
	}
	// Written without HTML escaping, so each text reads in the file as it is
	// signed.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()
	if contractcheck.Writing(t) {
		if err := os.WriteFile(foundingExchangeVectorsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(foundingExchangeVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatalf("%s is not what this core signs:\n%s", foundingExchangeVectorsPath, out)
	}
	contractcheck.IndependentlyWith(t, "../contracts/check_founding_exchange_vectors.py", foundingExchangeVectorsPath, "blake3")
}

// The texts are written in the one form: "&" and the other HTML characters
// as themselves, U+2028 and U+2029 escaped, and text that is not valid UTF-8 refused.
func TestAFoundingTextIsWrittenInTheOneForm(t *testing.T) {
	text, err := foundingText(map[string]string{"b": "a&b<c>", "a": "line\u2028sep\u2029end"})
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "{\"a\":\"line\\u2028sep\\u2029end\",\"b\":\"a&b<c>\"}" {
		t.Fatalf("the text is %s", text)
	}
	if _, err := foundingText(map[string]string{"a": "\xff"}); err == nil {
		t.Fatal("text that is not valid UTF-8 was written")
	}
	// The claimer's text and the founding owner's never coincide.
	req := prepareFoundingRequest{OwnerAID: "E1", FoundedOwner: &foundedOwner{AID: "E2"}}
	a, _ := prepareFoundingText(req, pairingBeginResponse{}, prepareFoundingRole)
	b, _ := prepareFoundingText(req, pairingBeginResponse{}, foundedOwnerRole)
	if bytes.Equal(a, b) {
		t.Fatal("a claimer's signature would serve as a founding owner's")
	}
}

// The contract shows the two escapes as text a reader can see. A file that
// holds the raw characters instead shows nothing there, and another
// implementation reading it could write different bytes.
func TestTheFoundingContractShowsItsEscapesAsVisibleText(t *testing.T) {
	doc, err := os.ReadFile("../contracts/founding/founding-exchange.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(doc), "\u2028\u2029") {
		t.Fatal("the contract holds a raw U+2028 or U+2029 where it should show the escape")
	}
	for _, escape := range []string{"`\\u2028`", "`\\u2029`"} {
		if !strings.Contains(string(doc), escape) {
			t.Fatalf("the contract does not show %s", escape)
		}
	}
}
