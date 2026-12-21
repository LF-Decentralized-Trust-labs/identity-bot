package witness

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// Who may read a key log from a witness.
//
// A witness holds the key logs of the identities it witnesses, and for a root
// identity that set is the owner's contact graph (a root identifier is witnessed
// by the owner's contacts). Answering "do you hold X?" to anybody, with a 404
// against a log or a tip of -1 against a real one, tells a stranger who
// witnesses whom. So a read is answered from what is held only to the
// identity itself, or to the identity it is delegated from, proving it with a
// signature by its current key. Anybody else is answered exactly as if nothing
// were held for the identifier.
const (
	// HeaderReader, HeaderReadStamp and HeaderReadSignature carry the proof.
	HeaderReader        = "X-Reader-AID"
	HeaderReadStamp     = "X-Read-Stamp"
	HeaderReadSignature = "X-Read-Signature"

	// HeaderInception carries, base64url, the inception event of the log asked
	// for. It is how a verifier that is neither the identity nor its delegator
	// reads a log it was shown: see MayRead.
	HeaderInception = "X-Inception-Event"

	// maxInceptionHeader bounds what is parsed from HeaderInception.
	maxInceptionHeader = 8 << 10

	readFreshness = 2 * time.Minute
	readMarker    = "/witness/kel/"
)

// ReadTarget is the part of a read's address that is signed: from
// "/witness/kel/" on, query included. What comes before it differs by how the
// witness is reached (a service provider is mounted without "/api").
func ReadTarget(requestURI string) string {
	i := strings.Index(requestURI, readMarker)
	if i < 0 {
		return requestURI
	}
	return requestURI[i:]
}

// ReadStatement is what a reader signs: who it is, which witness it asks (by
// host, so a read signed for one witness cannot be replayed to another), what it
// asks for, and when.
func ReadStatement(reader, host, target, stamp string) string {
	return fmt.Sprintf("witness-kel-read/v2\n%s\n%s\n%s\n%s", reader, boundHost(host), target, stamp)
}

// boundHost is the host as signed: lower case, and without a default port, so
// a proxy that adds or strips ":443" (or ":80") between reader and witness does
// not change what was signed.
func boundHost(host string) string {
	host = strings.ToLower(host)
	if h, port, err := net.SplitHostPort(host); err == nil && (port == "443" || port == "80") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return host
}

// InceptionOf finds the inception (icp or dip) in a presented key log and
// returns it parsed, with the exact bytes the controller published when the
// record carries them.
//
// The bytes are what a claim is verified by (drivers.ValidateKELInputFromRecords
// checks raw_bytes_b64 and nothing else), so they are the only part of a record
// that can be believed. event_json is text the claimant wrote beside them: it is
// read only for a record that has no bytes at all, and never when it has them,
// so changing a field there changes nothing that is acted on.
func InceptionOf(kel []map[string]interface{}) (ev map[string]interface{}, raw []byte, ok bool) {
	for _, entry := range kel {
		if b64, has := entry["raw_bytes_b64"].(string); has && b64 != "" {
			r, err := drivers.DecodeRawBytes(b64)
			if err != nil {
				continue
			}
			var parsed map[string]interface{}
			if json.Unmarshal(r, &parsed) != nil {
				continue
			}
			if t, _ := parsed["t"].(string); t == "icp" || t == "dip" {
				return parsed, r, true
			}
			continue
		}
		parsed := entry
		if _, has := entry["t"].(string); !has {
			body, _ := entry["event_json"].(string)
			parsed = nil
			if body != "" {
				_ = json.Unmarshal([]byte(body), &parsed)
			}
		}
		if parsed == nil {
			continue
		}
		if t, _ := parsed["t"].(string); t == "icp" || t == "dip" {
			return parsed, nil, true
		}
	}
	return nil, nil, false
}

// InceptionProof is the header value that lets a verifier holding a log read it
// from a witness: the log's inception event, exactly as published, which only a
// party the controller gave the log to has. ok is false when the log has no
// readable inception, and when its inception record carries no published
// bytes: a re-encoding of its fields is not the inception, and a witness never
// takes one for it (couldBeTheInceptionOf), so nothing is presented.
func InceptionProof(kel []map[string]interface{}) (string, bool) {
	_, raw, ok := InceptionOf(kel)
	if !ok || raw == nil {
		return "", false
	}
	return inceptionHeader(raw)
}

// inceptionHeader is raw, an inception's bytes, as HeaderInception carries
// it. ok is false when it is too large for a witness to read it from there.
func inceptionHeader(raw []byte) (string, bool) {
	if len(raw) == 0 || len(raw) > maxInceptionHeader*3/4 {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(raw), true
}

// SignRead adds the proof of who is reading to a request for a key log.
// Without a signer, or without a known identity, the request goes unsigned and
// is answered as a stranger's.
//
// A read of the reader's own log also presents the log's inception
// (HeaderInception) where it does not already, which the witness asked holds
// already. A witness that cannot read the log's rows then says it cannot
// answer (mayReadByInception) rather than answering as for a stranger, which
// is what a signed read alone gets while the reader's key cannot be read
// (MayRead). No other read presents the reader's inception: it names the
// identity's witnesses, and a witness asked for somebody else's log is not
// told those.
func (s *Service) SignRead(req *http.Request) {
	reader := s.ourAID()
	if s.SignAsRequester == nil || reader == "" {
		return
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	sig, err := s.SignAsRequester(ReadStatement(reader, req.URL.Host, ReadTarget(req.URL.RequestURI()), stamp))
	if err != nil {
		return
	}
	req.Header.Set(HeaderReader, reader)
	req.Header.Set(HeaderReadStamp, stamp)
	req.Header.Set(HeaderReadSignature, sig)
	if logRead(req) != reader || req.Header.Get(HeaderInception) != "" || s.KeyLogOf == nil {
		return
	}
	if events, err := s.KeyLogOf(reader); err == nil && len(events) > 0 {
		if proof, ok := inceptionHeader(events[0]); ok {
			req.Header.Set(HeaderInception, proof)
		}
	}
}

// MayRead reports whether req is a read of aid's key log by a party entitled to
// it: aid itself, or the identity aid is witnessed as a delegate of, signed
// freshly by that reader's current key; or a verifier that presents the log's
// inception event, which this witness holds and only somebody the controller
// gave the log to can reproduce (the withheld-rotation cross-check, see
// server/corroborate_the_claim.go). The verifier thereby learns only that this
// witness holds a log it already holds the start of.
//
// Both proofs are always evaluated, so that what a caller sends does not change
// how much work a held and a not-held log cost.
//
// err (ErrStoreUnreadable) is set when the store a proof is checked against
// cannot be read and the proof may be the right one. The answer is then
// unknown, not "may not read": a witness signs what it answers, and must not
// sign that it holds nothing for a log it holds but could not read. A caller
// answers that it cannot say (503), and signs nothing.
//
// A proof that could not be the right one is answered as a stranger's, so a
// log whose rows cannot be read is not told apart from a log not held by
// whoever presents it. An inception is read against the log only when it
// could be aid's (couldBeTheInceptionOf). A signed read whose reader's key
// cannot be read is answered as a stranger's read: anybody can write a
// signature that only that key could refuse. A read with no proof, and a
// signature that is not an Ed25519 signature, read nothing kept for any one
// log. (The delegated-reader check reads which identities are witnessed as
// delegates, one setting for every log, so a failure there tells nobody which
// logs are held.) The work done is the same whichever way the answer goes.
//
// So a signed read that presents no inception is answered as a stranger is
// (as for a log not held, the tip -1) while the reader's own rows cannot be
// read. That is the answer every stranger gets for a held log that can be
// read, so it is not a claim that the log is not held, and it is never
// counted as the witness holding the log. It includes a delegator's read of
// its delegate's log. A read of the reader's own log, which is what an
// identity asks before it discards events of its own log that no witness
// holds, presents the log's inception (SignRead), so it is answered that the
// witness cannot say, and that witness is left out rather than taken as
// holding nothing.
//
// An identifier that is a public key rather than a digest is no digest of its
// inception, so anybody can write an inception that could be its own: for such
// a log, a held log whose rows cannot be read is still answered 503 to any
// presented inception.
func (s *Service) MayRead(aid string, req *http.Request) (bool, error) {
	signed, errSigned := s.mayReadSigned(aid, req)
	incepted, errIncepted := s.mayReadByInception(aid, req)
	if errSigned != nil {
		return false, errSigned
	}
	if errIncepted != nil {
		return false, errIncepted
	}
	return signed || incepted, nil
}

func (s *Service) mayReadSigned(aid string, req *http.Request) (bool, error) {
	reader := req.Header.Get(HeaderReader)
	stamp := req.Header.Get(HeaderReadStamp)
	sig := req.Header.Get(HeaderReadSignature)
	if aid == "" || reader == "" || stamp == "" || sig == "" {
		return false, nil
	}
	if reader != aid {
		delegator, err := s.delegateOfRead(aid)
		if err != nil {
			return false, err
		}
		if delegator != reader {
			return false, nil
		}
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || time.Since(at) > readFreshness || time.Until(at) > readFreshness {
		return false, nil
	}
	// A signature that is not an Ed25519 signature can be nobody's, so the
	// reader's key is not read for it (MayRead).
	if _, err := iacrypto.DecodeEd25519SignatureQB64(sig); err != nil {
		return false, nil
	}
	// Verified whether or not the key could be read (signedByNow), so a log
	// whose rows cannot be read and a log not held cost the same.
	ok, err := s.signedByNow(reader, ReadStatement(reader, req.Host, ReadTarget(req.URL.RequestURI()), stamp), sig)
	if err != nil {
		// The reader's key is unknown, and nothing in a signature shows this
		// is the reader: answered as a stranger is (MayRead).
		return false, nil
	}
	return ok, nil
}

// inceptionIn is the inception HeaderInception carries, decoded; presented is
// false for a header that is empty, too large or not base64url.
func inceptionIn(h string) (raw []byte, presented bool) {
	if h == "" || len(h) > maxInceptionHeader {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// mayReadByInception is whether req presents the inception of aid's log
// exactly as this witness holds it: the bytes the controller published. A held
// log that cannot be read is an error, never "may not read".
func (s *Service) mayReadByInception(aid string, req *http.Request) (bool, error) {
	raw, presented := inceptionIn(req.Header.Get(HeaderInception))
	if aid == "" || !presented || !couldBeTheInceptionOf(aid, raw) {
		return false, nil
	}
	kel, err := s.Store.GetKelEvents(aid)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
	}
	if len(kel) == 0 {
		return false, nil
	}
	// Compare bytes with the bytes the controller published, which is what the
	// verifier's claim was checked by. An event stored with no bytes, from
	// before witnesses kept them, is matched by nothing: state from then is
	// not supported.
	if kel[0].RawBytesB64 == "" {
		return false, nil
	}
	held, err := drivers.DecodeRawBytes(kel[0].RawBytesB64)
	return err == nil && bytes.Equal(raw, held), nil
}

// couldBeTheInceptionOf is whether raw could be the inception of aid's log,
// decided from raw alone, before anything held is read: it founds aid, and,
// where aid is the digest of its inception (self-addressing), raw digests to
// aid. Nobody without the inception can make bytes that pass that, so the
// store is read only for a proof that may be the right one, and a log whose
// rows cannot be read answers anybody else as a log not held does (MayRead).
// An identifier that is a public key is no digest of anything, so for one of
// those only the identifier is checked.
//
// The inception must be presented as the bytes the controller published: a
// re-encoding of its fields does not digest to aid.
func couldBeTheInceptionOf(aid string, raw []byte) bool {
	ev, err := keri.ParseEvent(raw)
	if err != nil || (ev.Ilk != "icp" && ev.Ilk != "dip") || ev.Identifier != aid {
		return false
	}
	if ev.Derivation() != keri.DerivationSelfAddressing {
		return true
	}
	said, err := keri.ComputeSAID(raw)
	return err == nil && said == aid
}

// MayReadFromAPage is whether req is a read that a browser page may be handed
// the answer to: one that presents the log's inception (mayReadByInception).
// A signed read is never a page's, so it is not widened. Only this decides
// whether the answer carries the headers that let a page read it; a stranger's
// read is answered exactly as before, and a page cannot see it. err is set
// when the store cannot be read, as for MayRead.
func (s *Service) MayReadFromAPage(aid string, req *http.Request) (bool, error) {
	return s.mayReadByInception(aid, req)
}
