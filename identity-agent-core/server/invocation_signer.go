package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"identity-agent-core/activitylog"
	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// invocationSigner signs invocation-log events (activitylog.EventSigner) with a stable
// pairwise identity: an HD-derived key (same derivation the ask-sign layer uses) whose
// AID is minted once via the KERI driver and persisted, so every audit event across
// restarts verifies against one published signer. The signing seed is re-derived from
// the root seed on demand — never stored.
type invocationSigner struct {
	s    *CoreServer
	mu   sync.Mutex
	aid  string
	key  ed25519.PrivateKey
	done bool
}

// readInvocationSignerRecord reads the signer's record; found is false when
// there is none.
func readInvocationSignerRecord(dataDir string) (rec coretypes.LogSignerRecord, found bool, err error) {
	data, err := os.ReadFile(filepath.Join(dataDir, "invocation_signer.json"))
	if os.IsNotExist(err) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, false, err
	}
	return rec, rec.AID != "", nil
}

// writeInvocationSignerRecord replaces the record in one step, so a crash
// never leaves half a record.
func writeInvocationSignerRecord(dataDir string, rec coretypes.LogSignerRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dataDir, "invocation_signer.json"), data, 0600)
}

// ChainStart implements activitylog.ChainKeeper.
func (sg *invocationSigner) ChainStart() (activitylog.ChainStart, bool, error) {
	rec, found, err := readInvocationSignerRecord(sg.s.DataDir)
	if err != nil || !found || rec.ChainStart == nil {
		return activitylog.ChainStart{}, false, err
	}
	return *rec.ChainStart, true, nil
}

// KeepChainStart implements activitylog.ChainKeeper. A start is kept once; after
// that the only change is filling in the hash of a start stamped when the
// signer was created, from the first row it signed, which can only be at or
// after the stamped id.
func (sg *invocationSigner) KeepChainStart(start activitylog.ChainStart) error {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	rec, found, err := readInvocationSignerRecord(sg.s.DataDir)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("invocation signer: no signer on record to keep the chain start with")
	}
	if rec.ChainStart != nil {
		if rec.ChainStart.Hash != "" || start.ID < rec.ChainStart.ID {
			return nil
		}
		rec.ChainStart.ID, rec.ChainStart.Hash = start.ID, start.Hash
		return writeInvocationSignerRecord(sg.s.DataDir, rec)
	}
	rec.ChainStart = &start
	return writeInvocationSignerRecord(sg.s.DataDir, rec)
}

// invocationSignerKeyFile holds a scheme 1 log signer's 32 bytes. It is
// beside the record and, unlike the record, never carried in a backup: a
// restore never brings the log signer's key back (ADR-089 Amendment 1).
const invocationSignerKeyFile = "invocation_signer_key.json"

// logSignerBytes is what invocationSignerKeyFile holds.
type logSignerBytes struct {
	AID      string `json:"aid"`
	BytesB64 string `json:"bytes_b64"`
}

// logSignerKeys are the current signer's key of generation 0 and the public
// half of its key of generation 1, by the record's scheme. found is false where
// a scheme 1 record has no bytes beside it here: a record a restore brought
// back, whose key stayed on the device it was made on.
func logSignerKeys(dataDir string, root []byte, rec coretypes.LogSignerRecord) (key ed25519.PrivateKey, next string, found bool, err error) {
	switch rec.Scheme {
	case 0:
		if rec.Index <= 0 {
			return nil, "", false, fmt.Errorf("the log signer's record names neither a scheme nor an index")
		}
		seed, err := backup.DerivePairwiseSeed(root, rec.Index, 0)
		if err != nil {
			return nil, "", false, err
		}
		nextSeed, err := backup.DerivePairwiseSeed(root, rec.Index, 1)
		if err != nil {
			return nil, "", false, err
		}
		return ed25519.NewKeyFromSeed(seed), heldKeyOf(nextSeed).pub, true, nil
	case 1:
		var kept logSignerBytes
		found, err := readKeptRecord(filepath.Join(dataDir, invocationSignerKeyFile), "the log signer's key",
			"this Identity Agent cannot sign its log", coretypes.ErrKeysUnavailable, &kept)
		if err != nil {
			return nil, "", false, err
		}
		if !found || kept.AID != rec.AID {
			return nil, "", false, nil
		}
		b, err := base64.StdEncoding.DecodeString(kept.BytesB64)
		if err != nil {
			return nil, "", false, fmt.Errorf("the log signer's bytes are unreadable: %w", err)
		}
		k0, err := keyderivation.Ed25519Key(root, keyderivation.LogSigner, 0, b, 0)
		if err != nil {
			return nil, "", false, err
		}
		if rec.PublicKey != "" && iacrypto.VerkeyQB64(k0.Public().(ed25519.PublicKey)) != rec.PublicKey {
			return nil, "", false, fmt.Errorf("the log signer's bytes do not make the key its record names")
		}
		k1, err := keyderivation.Ed25519Key(root, keyderivation.LogSigner, 0, b, 1)
		if err != nil {
			return nil, "", false, err
		}
		return k0, iacrypto.VerkeyQB64(k1.Public().(ed25519.PublicKey)), true, nil
	}
	return nil, "", false, fmt.Errorf("the log signer's record is of key scheme %d, which this build does not know", rec.Scheme)
}

// init makes (or reads) the signer identity lazily, on first sign — server
// dependencies (root seed, KERI driver) are ready by then.
//
// A record that cannot be read is refused, never written over: it may be the
// only record of the signer every earlier row was signed by. A record whose key
// is not here (a restore brought the record and not the key) is kept as an
// earlier signer, and a new signer is made whose rows carry on the same chain.
func (sg *invocationSigner) init() error {
	if sg.done {
		return nil
	}
	rootSeed, err := secureenclave.LoadRootSeed(sg.s.DataDir)
	if err != nil {
		return fmt.Errorf("invocation signer: root seed unavailable: %w", err)
	}

	rec, found, rerr := readInvocationSignerRecord(sg.s.DataDir)
	if rerr != nil {
		return fmt.Errorf("%w: invocation signer: its record cannot be read, so no row is signed: %v",
			coretypes.ErrKeysUnavailable, rerr)
	}
	var earlier []coretypes.EarlierLogSigner
	var chainStart *activitylog.ChainStart
	if found {
		key, _, have, kerr := logSignerKeys(sg.s.DataDir, rootSeed, rec)
		if kerr != nil {
			return fmt.Errorf("invocation signer: %w", kerr)
		}
		publicKey := rec.PublicKey
		if have && rec.Scheme == 0 {
			// A signer of the earlier scheme signs no more: its key comes from
			// the root alone, so a device restored from a backup would make the
			// same key and could sign a second row where the first signed one.
			// It is kept as an earlier signer, by its public key, and a new
			// signer from a draw carries on its chain.
			publicKey = iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))
			clear(key)
			have = false
		}
		if have {
			sg.aid, sg.key, sg.done = rec.AID, key, true
			return nil
		}
		earlier = append(append(earlier, rec.Earlier...), coretypes.EarlierLogSigner{AID: rec.AID, PublicKey: publicKey})
		chainStart = rec.ChainStart
	}

	if sg.s.KeriDriver == nil {
		return fmt.Errorf("invocation signer: keri driver required to mint the signer AID")
	}
	// Drawn, and a repeat refused outright: a log signer whose key repeated
	// another's could sign as it.
	drawn, derr := sg.s.drawForAKey(keyderivation.LogSigner, false)
	if derr != nil {
		return fmt.Errorf("invocation signer: %w", derr)
	}
	keys, kerr := contractKeysOf(rootSeed, keyderivation.LogSigner, 0, drawn)
	if kerr != nil {
		return fmt.Errorf("invocation signer: make its keys: %w", kerr)
	}
	nameHash := sha256.Sum256([]byte(keys.PublicKey))
	icp, ierr := sg.s.KeriDriver.Incept(drivers.InceptionRequest{
		PublicKey:      keys.PublicKey,
		NextPublicKey:  keys.NextPublicKey,
		NextKeyDigests: keys.NextDigests,
		NextThreshold:  "1",
		Name:           fmt.Sprintf("invocation-log-%x", nameHash[:8]),
		Sign:           login.FoundingSigner(keys.Key.Seed()),
	})
	if ierr != nil || icp.AID == "" {
		return fmt.Errorf("invocation signer: mint inception: %w", ierr)
	}
	// The bytes first, then the record that names the signer: a record whose
	// bytes were never written would make the next start a new signer again.
	kept, _ := json.Marshal(logSignerBytes{AID: icp.AID, BytesB64: base64.StdEncoding.EncodeToString(drawn)})
	if werr := atomicfile.Write(filepath.Join(sg.s.DataDir, invocationSignerKeyFile), kept, 0o600); werr != nil {
		return fmt.Errorf("invocation signer: persist its key: %w", werr)
	}
	// The chain begins with the first signer: stamp where, before it signs
	// anything, so no row it writes is ever outside the chain, even if the
	// process stops between writing the first row and recording it. A signer
	// after a restore carries on the chain its earlier signers began.
	rec = coretypes.LogSignerRecord{AID: icp.AID, Scheme: 1, PublicKey: keys.PublicKey, Earlier: earlier, ChainStart: chainStart}
	if rec.ChainStart == nil && sg.s.ActivityLog != nil {
		next, nerr := sg.s.ActivityLog.NextEventID()
		if nerr != nil {
			return fmt.Errorf("invocation signer: find where its chain begins: %w", nerr)
		}
		rec.ChainStart = &activitylog.ChainStart{ID: next, Linked: true, PayloadFrom: next}
	}
	if werr := writeInvocationSignerRecord(sg.s.DataDir, rec); werr != nil {
		return fmt.Errorf("invocation signer: persist record: %w", werr)
	}
	sg.aid = icp.AID
	sg.key = keys.Key
	sg.done = true
	return nil
}

// SignEvent implements activitylog.EventSigner.
func (sg *invocationSigner) SignEvent(payload []byte) (string, string, error) {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	if err := sg.init(); err != nil {
		return "", "", err
	}
	sig := ed25519.Sign(sg.key, payload)
	return sg.aid, base64.RawURLEncoding.EncodeToString(sig), nil
}

// invocationSignerKey returns the public key of this agent's log signer when aid
// is that signer, for checking the log's signatures. It only reads: checking a
// log must never be what mints a signer, or a log with no signer would come back
// signed by one created to check it.
//
// When the key cannot be had right now (no signer record to read, no root
// seed), the error wraps activitylog.ErrCannotCheck: that is a reason the log
// cannot be checked, never evidence that it was changed.
func (s *CoreServer) invocationSignerKey(aid string) (ed25519.PublicKey, error) {
	rec, found, err := readInvocationSignerRecord(s.DataDir)
	if err != nil {
		return nil, fmt.Errorf("%w: the log signer's record cannot be read: %v", activitylog.ErrCannotCheck, err)
	}
	if !found {
		return nil, fmt.Errorf("%w: this agent has no log signer on record", activitylog.ErrCannotCheck)
	}
	for _, e := range rec.Earlier {
		if e.AID == aid {
			return publicKeyOfQB64(e.PublicKey)
		}
	}
	if rec.AID != aid {
		return nil, fmt.Errorf("not this agent's log signer (%s)", rec.AID)
	}
	if rec.Scheme == 1 {
		return publicKeyOfQB64(rec.PublicKey)
	}
	rootSeed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return nil, fmt.Errorf("%w: root seed unavailable: %v", activitylog.ErrCannotCheck, err)
	}
	seed, err := backup.DerivePairwiseSeed(rootSeed, rec.Index, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", activitylog.ErrCannotCheck, err)
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// publicKeyOfQB64 is the Ed25519 key a qb64 verkey names.
func publicKeyOfQB64(qb64 string) (ed25519.PublicKey, error) {
	raw, err := iacrypto.KeyFromVerkeyQB64(qb64)
	if err != nil {
		return nil, fmt.Errorf("the log signer's key on record cannot be read: %w", err)
	}
	return ed25519.PublicKey(raw), nil
}

// forgetTheLogSigner drops the signer held in memory, so the next row is
// signed by whatever the data directory now names: after the root changes, or
// a restore is put back.
func (sg *invocationSigner) forget() {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	clear(sg.key)
	sg.aid, sg.key, sg.done = "", nil, false
}

// forgetTheLogSignersKey has the log signer read its key again at the next row.
func (s *CoreServer) forgetTheLogSignersKey() {
	if s.activityLogSigner != nil {
		s.activityLogSigner.forget()
	}
}
