package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/login"
)

// What each party signs in a founding by an exchange (ADR-038 Amendment 2,
// ADR-087 Amendment 1).
//
// Every text is one JSON object of strings, keys in sorted order, no
// whitespace, written in ADR-030 Amendment 1's form: "<", ">" and "&" as
// themselves, U+2028 and U+2029 as \u2028 and \u2029, the quotation mark and
// backslash as \" and \\, control characters below U+0020 as \b, \f, \n, \r
// or \t where those exist and \u00XX otherwise, everything else as UTF-8. A
// value that is not valid UTF-8 is refused, never replaced. Each text carries
// a role, so a signature made for one is never a signature over another.

const (
	// prepareFoundingRole is what the claimer signs to ask a machine to
	// prepare a founding. A separately named founding owner signs the same
	// text with foundedOwnerRole.
	prepareFoundingRole = "prepare_founding"
	// foundedOwnerRole is what a separately named founding owner signs as.
	foundedOwnerRole = "founded_owner"
	// ownerKeyRole is what the founding owner's key signs the same text as:
	// the key the founding lists beside the machine's, proving its holder
	// agreed to be listed (ADR-087 Amendment 6, rule 2).
	ownerKeyRole = "owner_key"
	// cancelFoundingRole is what the claimer signs to end a prepared founding.
	cancelFoundingRole = "cancel_founding"
	// foundingStatusRole is what a machine signs its answer about an exchange
	// as.
	foundingStatusRole = "founding_status"
)

// foundingText writes fields in the one form every founding text takes, and
// refuses a value that is not valid UTF-8.
func foundingText(fields map[string]string) ([]byte, error) {
	for k, v := range fields {
		if !utf8.ValidString(v) {
			return nil, fmt.Errorf("%s is not valid UTF-8, and a founding text is never written with a replacement", k)
		}
	}
	return plainSortedJSON(fields), nil
}

// plainSortedJSON is the one writer of a signed text in ADR-030 Amendment 1's
// form (oneform.Unchecked); a caller that must refuse text that is not valid
// UTF-8 checks first, as foundingText does.
func plainSortedJSON(fields map[string]string) []byte {
	return oneform.Unchecked(fields)
}

// prepareFoundingRequest is the request to prepare a founding, field for
// field as ADR-038 Amendment 2 tables it. A request with any other field is
// refused (refuseFieldsNotInTheTable).
type prepareFoundingRequest struct {
	ExchangeID     string `json:"exchange_id"`
	AdoptionCode   string `json:"adoption_code"`
	OwnerAID       string `json:"owner_aid"`
	OwnerPublicKey string `json:"owner_public_key"`
	// FoundedOwner names a separate owner identity for what the machine
	// founds (ADR-038): where a provider was told the claimer, the owner is
	// never the claimer, so the provider cannot recognise its customer in the
	// published inception. Absent, the claimer is the owner.
	FoundedOwner            *foundedOwner `json:"founded_owner,omitempty"`
	BackupSealPublicKeysB64 []string      `json:"backup_seal_public_keys_b64,omitempty"`
	// BackupSealOwnerBytesB64 are, beside BackupSealPublicKeysB64 and in its
	// order, the bytes of the owner identity each key belongs to: the machine
	// writes them in each archive's header, so the owner's recovery words alone
	// find the key. One for each key.
	BackupSealOwnerBytesB64 []string                 `json:"backup_seal_owner_bytes_b64,omitempty"`
	OwnerDID                *didcomm.DID             `json:"owner_did,omitempty"`
	OwnerAgentEndpoint      string                   `json:"owner_agent_endpoint,omitempty"`
	OwnerOOBI               string                   `json:"owner_oobi,omitempty"`
	OwnerKEL                []map[string]interface{} `json:"owner_kel,omitempty"`
	OwnerSignature          string                   `json:"owner_signature,omitempty"`
	// OwnerKey is the founding owner's key, which the founding lists after the
	// machine's: purpose 7 of the key derivation contract, generation 0, made
	// on the owner's device for the owner identity the founding names (ADR-087
	// Amendment 6, rule 2). OwnerNextDigest and OwnerNextPostQuantumDigest are
	// that owner's next pair, generation 1, and the founding's only next keys.
	// OwnerKeySignature is OwnerKey's own signature over the text with role
	// owner_key.
	OwnerKey                   string `json:"owner_key"`
	OwnerNextDigest            string `json:"owner_next_digest"`
	OwnerNextPostQuantumDigest string `json:"owner_next_post_quantum_digest"`
	OwnerKeySignature          string `json:"owner_key_signature"`
}

// foundedOwner is a separately named owner identity, with everything that
// proves it agreed: its key, its key log and its signature over the text
// the claimer signs, with role founded_owner.
type foundedOwner struct {
	AID       string                   `json:"aid"`
	PublicKey string                   `json:"public_key"`
	KEL       []map[string]interface{} `json:"kel,omitempty"`
	Signature string                   `json:"signature,omitempty"`
}

// ownerIdentity is the identity the founding names as owner: the founding
// owner where one is named, and otherwise the claimer.
func (r prepareFoundingRequest) ownerIdentity() (aid, key string, kel []map[string]interface{}) {
	if r.FoundedOwner != nil {
		return r.FoundedOwner.AID, r.FoundedOwner.PublicKey, r.FoundedOwner.KEL
	}
	return r.OwnerAID, r.OwnerPublicKey, r.OwnerKEL
}

// prepareFoundingText is the text the claimer signs with role
// prepare_founding, and a separately named founding owner with role
// founded_owner: every field of the request the machine records or acts on,
// and what the machine offered.
func prepareFoundingText(req prepareFoundingRequest, offer pairingBeginResponse, role string) ([]byte, error) {
	founder, founderKey := "", ""
	if req.FoundedOwner != nil {
		founder, founderKey = req.FoundedOwner.AID, req.FoundedOwner.PublicKey
	}
	fields := map[string]string{
		"backup_seal_public_keys_b64":    strings.Join(req.BackupSealPublicKeysB64, ","),
		"challenge":                      offer.Challenge,
		"claim_token":                    req.AdoptionCode,
		"exchange_id":                    req.ExchangeID,
		"founded_owner_aid":              founder,
		"founded_owner_public_key":       founderKey,
		"machine_backup_signing_key":     offer.BackupSigningKey,
		"machine_public_key":             offer.PublicKey,
		"owner_agent_endpoint":           req.OwnerAgentEndpoint,
		"owner_aid":                      req.OwnerAID,
		"owner_did":                      ownerDIDDigest(req.OwnerDID),
		"owner_key":                      req.OwnerKey,
		"owner_next_digest":              req.OwnerNextDigest,
		"owner_next_post_quantum_digest": req.OwnerNextPostQuantumDigest,
		"owner_oobi":                     req.OwnerOOBI,
		"owner_public_key":               req.OwnerPublicKey,
		"role":                           role,
	}
	// In the text only where the request carries it, so the text of a request
	// without it is the bytes it always was.
	if len(req.BackupSealOwnerBytesB64) > 0 {
		fields["backup_seal_owner_bytes_b64"] = strings.Join(req.BackupSealOwnerBytesB64, ",")
	}
	return foundingText(fields)
}

// theFoundingOwnersKey checks the owner key a request to prepare carries
// (ADR-087 Amendment 6, rule 2): all four fields are present, the key is an
// Ed25519 key written the one way and is not the machine's, each next digest
// is a Blake3-256 digest and the two differ, and the key signed the text with
// role owner_key.
func theFoundingOwnersKey(req prepareFoundingRequest, offer pairingBeginResponse) error {
	if req.OwnerKey == "" || req.OwnerNextDigest == "" || req.OwnerNextPostQuantumDigest == "" ||
		req.OwnerKeySignature == "" {
		return errors.New("a founding lists its owner's key and commits to its owner's next keys: " +
			"owner_key, owner_next_digest, owner_next_post_quantum_digest and owner_key_signature are required")
	}
	key, err := iacrypto.CanonicalVerkeyQB64(req.OwnerKey)
	if err != nil || key != req.OwnerKey {
		return fmt.Errorf("owner_key is not an Ed25519 key written as the engine writes one")
	}
	if key == offer.PublicKey {
		return errors.New("owner_key is the machine's own key, and a founding lists an owner's key beside it")
	}
	if !isABlake3Digest(req.OwnerNextDigest) || !isABlake3Digest(req.OwnerNextPostQuantumDigest) ||
		req.OwnerNextDigest == req.OwnerNextPostQuantumDigest {
		return errors.New("owner_next_digest and owner_next_post_quantum_digest are two different Blake3-256 digests")
	}
	text, err := prepareFoundingText(req, offer, ownerKeyRole)
	if err != nil {
		return err
	}
	pub, err := login.DecodeVerkey(key)
	if err != nil {
		return fmt.Errorf("owner_key cannot be read: %w", err)
	}
	if ok, err := login.VerifyString(string(text), req.OwnerKeySignature, pub); err != nil || !ok {
		return errors.New("owner_key_signature is not owner_key's signature over this request, " +
			"so nothing shows the owner's key agreed to be listed")
	}
	return nil
}

// ownerDIDDigest is the lowercase hex SHA-256 of the bytes an owner's key
// signs to vouch for its encryption keys (didcomm.DID.SigningInput), or the
// empty string where the request carries none. Hashing that one byte form
// binds every field in it.
func ownerDIDDigest(did *didcomm.DID) string {
	if did == nil {
		return ""
	}
	sum := sha256.Sum256(did.SigningInput())
	return hex.EncodeToString(sum[:])
}

// cancelFoundingText is what the claimer signs to end a prepared founding.
func cancelFoundingText(challenge, exchangeID, claimer string) ([]byte, error) {
	return foundingText(map[string]string{
		"challenge": challenge, "exchange_id": exchangeID, "owner_aid": claimer, "role": cancelFoundingRole,
	})
}

// foundingStatusText is what a machine signs as its answer about an exchange.
// identifier is M once committed and expiresAt the expiry once prepared, each
// the empty string otherwise.
func foundingStatusText(exchangeID, expiresAt, identifier, nonce, state string) ([]byte, error) {
	return foundingText(map[string]string{
		"exchange_id": exchangeID, "expires_at": expiresAt, "identifier": identifier, "nonce": nonce,
		"role": foundingStatusRole, "state": state,
	})
}

// The fields a request to prepare may carry, at each place (ADR-038
// Amendment 2): the table's request fields, the fields of a founding owner,
// and inside the DID object the members of its signed form and kel_sig. A key
// log's events are checked as key events, not against this table.
var (
	prepareFields = map[string]bool{
		"exchange_id": true, "adoption_code": true, "owner_aid": true, "owner_public_key": true,
		"founded_owner": true, "backup_seal_public_keys_b64": true, "backup_seal_owner_bytes_b64": true, "owner_did": true,
		"owner_agent_endpoint": true, "owner_oobi": true, "owner_kel": true, "owner_signature": true,
		"owner_key": true, "owner_next_digest": true, "owner_next_post_quantum_digest": true,
		"owner_key_signature": true,
	}
	foundedOwnerFields = map[string]bool{"aid": true, "public_key": true, "kel": true, "signature": true}
	ownerDIDFields     = map[string]bool{
		"aid": true, "ed25519": true, "mldsa65": true, "x25519": true, "mlkem768": true,
		"cipher_suite": true, "kel_sig": true,
	}
)

// refuseFieldsNotInTheTable refuses a request to prepare that carries a field
// outside the table at any depth the table covers, or repeats a JSON key
// anywhere, or is anything but one JSON object.
func refuseFieldsNotInTheTable(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkJSON(dec, true, func(path []string, key string) error {
		switch {
		case len(path) == 0:
			if !prepareFields[key] {
				return fmt.Errorf("the request carries %q, which is not a field of a request to prepare", key)
			}
		case len(path) == 1 && path[0] == "founded_owner":
			if !foundedOwnerFields[key] {
				return fmt.Errorf("the founding owner carries %q, which is not one of its fields", key)
			}
		case len(path) == 1 && path[0] == "owner_did":
			if !ownerDIDFields[key] {
				return fmt.Errorf("the owner's keys carry %q, which is not a member of their signed form", key)
			}
		}
		return nil
	}, nil); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("the request carries something after its one JSON object")
	}
	return nil
}

// walkJSON reads one JSON value from dec, refusing a key repeated in any
// object and calling onKey for each key with the path of object keys above
// it. Array elements keep their array's path, so a key log's events are at
// the path of the log. The outermost value must be an object.
func walkJSON(dec *json.Decoder, outermost bool, onKey func(path []string, key string) error, path []string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("the request is not readable JSON: %w", err)
	}
	delim, isDelim := tok.(json.Delim)
	if outermost && (!isDelim || delim != '{') {
		return fmt.Errorf("the request is not a JSON object")
	}
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("the request is not readable JSON: %w", err)
			}
			key, _ := kt.(string)
			if seen[key] {
				return fmt.Errorf("the request repeats the key %q", key)
			}
			seen[key] = true
			if err := onKey(path, key); err != nil {
				return err
			}
			if err := walkJSON(dec, false, onKey, append(append([]string{}, path...), key)); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec, false, onKey, append([]string{}, path...)); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("the request is not readable JSON: %w", err)
	}
	return nil
}
