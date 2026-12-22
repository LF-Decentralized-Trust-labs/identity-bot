package secureenclave

import "time"

const PayloadVersion = 1

// AttestationPayload is signed by the platform enclave key.
type AttestationPayload struct {
	Version    int               `json:"version"`
	Timestamp  string            `json:"timestamp"`
	Platform   string            `json:"platform"`
	Signer     string            `json:"signer"`
	Components map[string]string `json:"components"`
	ChainHash  string            `json:"chain_hash"`
}

// AttestationRecord is the persisted self-attestation artifact.
type AttestationRecord struct {
	Payload   AttestationPayload `json:"payload"`
	Signature string             `json:"signature"`
	PublicKey string             `json:"public_key"`
	SignedAt  time.Time          `json:"signed_at"`
}

// FreshnessAxis reports whether the enclave self-attestation is within cadence.
type FreshnessAxis struct {
	Status         string `json:"status"` // fresh | stale | failed | unknown
	LastAttestedAt string `json:"last_attested_at,omitempty"`
	NextDueAt      string `json:"next_due_at,omitempty"`
	CadenceHours   int    `json:"cadence_hours,omitempty"`
	Message        string `json:"message,omitempty"`
	// LastFailure is why the last attempt to attest failed, while no attempt
	// has succeeded since. For the owner: it is kept out of Message, which a
	// refusal carries to whoever asked for the sign-in.
	LastFailure string `json:"last_failure,omitempty"`
}

// EnclaveGenuinenessAxis reports hardware-backed chain attestation.
type EnclaveGenuinenessAxis struct {
	Status         string `json:"status"` // verified | mismatch | failed | unknown
	ChainHash      string `json:"chain_hash,omitempty"`
	SignedChain    string `json:"signed_chain_hash,omitempty"`
	SignerPlatform string `json:"signer_platform,omitempty"`
	Message        string `json:"message,omitempty"`
}
