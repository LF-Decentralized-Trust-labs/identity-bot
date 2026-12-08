package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"identity-agent-core/internal/oneform"
)

// What each party signs and hashes in a restore by an owner's approval
// (ADR-029 Amendment 6, contracts/recovery/recovery-exchange.md). Every text is
// in the one form; each carries a role.

const (
	restoreRoleRestore = "restore_identity"
	restoreRoleCheck   = "backup_check"
	restoreRoleAAD     = "restore_content_key"
	restoreRoleDecline = "decline_restore"
	restoreRoleStatus  = "restore_status"
)

// The states a restore exchange answers with.
const (
	restoreStateOffered   = "offered"
	restoreStateOpening   = "opening"
	restoreStateRestoring = "restoring"
	// restoreStateAwaitingOwners is a restore whose recovery rotation this
	// machine made and signed, and that waits for the owner's device to sign
	// it too.
	restoreStateAwaitingOwners = "awaiting_owners"
	restoreStateLive           = "live"
	restoreStatePassed         = "passed"
	restoreStateRefused        = "refused"
	restoreStateExpired        = "expired"
	restoreStateUnknown        = "unknown"
)

// restoreApproval is the approval an owner identity signs, field for field.
type restoreApproval struct {
	AttestationNonce string `json:"attestation_nonce"`
	BackupSigningKey string `json:"backup_signing_key"`
	CiphertextDigest string `json:"ciphertext_digest"`
	ExchangeID       string `json:"exchange_id"`
	ExpiresAt        string `json:"expires_at"`
	HeaderDigest     string `json:"header_digest"`
	Identifier       string `json:"identifier"`
	KelSAID          string `json:"kel_said"`
	KelSN            string `json:"kel_sn"`
	MachineURL       string `json:"machine_url"`
	Measurement      string `json:"measurement"`
	OwnerAID         string `json:"owner_aid"`
	// The owner's part of the recovery rotation, in a restore that goes live
	// of an identity whose owners name its keys (ADR-087 Amendment 6, rule
	// 9): the key the owner reveals, and the digests of its new pair. All
	// three or none; a check run, which makes no rotation, carries none.
	OwnerKey                   string `json:"owner_key,omitempty"`
	OwnerNextDigest            string `json:"owner_next_digest,omitempty"`
	OwnerNextPostQuantumDigest string `json:"owner_next_post_quantum_digest,omitempty"`
	RestorePublicKeyB64        string `json:"restore_public_key_b64"`
	Role                       string `json:"role"`
	SealedKeyDigest            string `json:"sealed_key_digest"`
	WitnessedSAID              string `json:"witnessed_said"`
	WitnessedSN                string `json:"witnessed_sn"`
}

func (a restoreApproval) fields() map[string]string {
	raw, _ := json.Marshal(a)
	var out map[string]string
	_ = json.Unmarshal(raw, &out)
	return out
}

// text is the approval in the one form.
func (a restoreApproval) text() ([]byte, error) { return oneform.Text(a.fields()) }

// namesTheOwnersKeys is whether the approval carries the owner's part of a
// recovery rotation, and whether it carries all of it or none.
func (a restoreApproval) namesTheOwnersKeys() (names, whole bool) {
	n := 0
	for _, v := range []string{a.OwnerKey, a.OwnerNextDigest, a.OwnerNextPostQuantumDigest} {
		if v != "" {
			n++
		}
	}
	return n > 0, n == 0 || n == 3
}

// readRestoreApproval reads an approval text, refusing one that is not in the
// one form or carries any field but the approval's.
func readRestoreApproval(text string) (restoreApproval, error) {
	var fields map[string]string
	if err := json.Unmarshal([]byte(text), &fields); err != nil {
		return restoreApproval{}, fmt.Errorf("the approval is not an object of strings: %w", err)
	}
	var a restoreApproval
	raw, _ := json.Marshal(fields)
	if err := json.Unmarshal(raw, &a); err != nil {
		return restoreApproval{}, err
	}
	again, err := a.text()
	if err != nil || string(again) != text || len(fields) != len(a.fields()) {
		return restoreApproval{}, fmt.Errorf("the approval is not in the one form, or carries a field it does not name")
	}
	return a, nil
}

// restoreAAD is the associated data of a sealed content key: values both sides
// hold before anything is sealed, and nothing that depends on the seal.
func restoreAAD(exchangeID, headerDigest, ownerAID, restorePublicKeyB64 string) ([]byte, error) {
	return oneform.Text(map[string]string{
		"exchange_id": exchangeID, "header_digest": headerDigest, "owner_aid": ownerAID,
		"restore_public_key_b64": restorePublicKeyB64, "role": restoreRoleAAD,
	})
}

func restoreDeclineText(code, exchangeID, ownerAID string) ([]byte, error) {
	return oneform.Text(map[string]string{"code": code, "exchange_id": exchangeID, "owner_aid": ownerAID, "role": restoreRoleDecline})
}

func restoreStatusText(code, exchangeID, identifier, nonce, state string) ([]byte, error) {
	return oneform.Text(map[string]string{"code": code, "exchange_id": exchangeID, "identifier": identifier,
		"nonce": nonce, "role": restoreRoleStatus, "state": state})
}

// restoreCode is the device code a carrier shows: the machine's URL and the
// exchange, in the protocol's neutral scheme (ADR-041).
func restoreCode(machineURL, exchangeID string) string {
	return "identity-agent://restore?at=" + url.QueryEscape(machineURL) + "&x=" + url.QueryEscape(exchangeID)
}

// readRestoreCode reads a device code back.
func readRestoreCode(code string) (machineURL, exchangeID string, err error) {
	u, err := url.Parse(strings.TrimSpace(code))
	if err != nil || u.Scheme != "identity-agent" || u.Host != "restore" {
		return "", "", fmt.Errorf("this is not a restore code")
	}
	machineURL, exchangeID = u.Query().Get("at"), u.Query().Get("x")
	if machineURL == "" || exchangeID == "" || !isAMachineURL(machineURL) {
		return "", "", fmt.Errorf("a restore code names the machine's URL and the exchange")
	}
	return machineURL, exchangeID, nil
}

// isAnOrigin is scheme, host and port as RFC 6454 serialises one: no path,
// query, fragment or trailing slash.
func isAnOrigin(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" &&
		u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.User == nil && !strings.HasSuffix(s, "/")
}

// isAMachinePath is the path a machine is served under, beneath an origin
// several machines may share: one or more segments, each "/" and then
// letters, digits, "-", "_", "." or "~", not "." or "..", with no trailing
// slash. Empty is no path.
func isAMachinePath(p string) bool {
	if p == "" {
		return true
	}
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.~", c)) {
				return false
			}
		}
	}
	return true
}

// isAMachineURL is where a machine's restore routes are reached: an origin,
// then the path the machine is served under, if any (ADR-034 Amendment 4).
func isAMachineURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || strings.HasSuffix(s, "?") || strings.HasSuffix(s, "#") {
		return false
	}
	return isAnOrigin(strings.TrimSuffix(s, u.Path)) && isAMachinePath(u.Path)
}
