package watcher

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// Service is the watcher engine (L1 self-watch + L2/L3 clients).
type Service struct {
	// l1 serialises the read, judge and write of what this agent remembers of a
	// contact, so two checks of rival logs cannot each judge against the same
	// kept log and leave whichever finished last as the record.
	l1 sync.Mutex
	// keeping is held while an alert is looked for among the alerts kept and,
	// where there is none, written (keepAlert): by a check of a presented log
	// (VerifyKel) and by whoever was shown two events by a witness
	// (RecordProvenFork, RecordProvenRecovery) alike.
	keeping sync.Mutex
	// unwritten holds, by identifier, every alert from before its write until
	// it is stored, so an alert the store refuses is not lost with the write
	// (an_alert_is_held_until_it_is_written.go). unwrittenMu guards it.
	unwrittenMu sync.Mutex
	unwritten   map[string][]*heldAlert
	// PeerAllowed gates which peers this agent will cross-check with. See
	// peer_boundary.go.
	PeerAllowed PeerAllowed
	Store       Store
	L2          *L2Client
	// PeerWatchers supplies the peers to cross-check with. See peer_selection.go.
	PeerWatchers PeerWatcherSource
	L3           *L3Client
	OnEvent      func(eventType string, payload map[string]interface{})
	// SignDigest signs the statement of a digest answer with this agent's
	// watcher key and names that key. Unset, answers go out unsigned, which no
	// verifier accepts.
	SignDigest func(statement string) (signerAID, cesrSig string, err error)
	// SignRequest signs a cross-check request to one contact, as the identifier
	// that contact knows this agent by, and names it. Unset, no peer is asked.
	// It is deliberately not the witness key: a signature by that key, which a
	// verifier can carry to others, would tell the contact (and anyone it showed)
	// that this agent asked about an identity, and the contact has no other reason
	// to know that key. The key a contact already knows us by says nothing new.
	SignRequest func(peerAID, statement string) (requesterAID, cesrSig string, err error)
	// VerifyRequester says whether requester is an accepted contact of this
	// agent and sig is its signature over statement. Unset, no cross-check is
	// answered with anything but "no match".
	VerifyRequester func(requester, statement, sig string) bool
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	replays replayCache
}

func NewService(store Store) *Service {
	s := &Service{
		Store: store,
		L2:    NewL2Client(),
		L3:    NewL3Client(),
	}
	s.L2.TrustedSigners = s.trustedL2Signers
	return s
}

// DefaultL2SignerAIDs are the watchers whose signed answers ship trusted. It is
// empty until the default watcher has an identifier of its own; until then an
// agent trusts only what its owner adds under "l2_signer_aids".
var DefaultL2SignerAIDs = []string{}

// TrustedL2Signers is every watcher whose signature on a digest answer is
// accepted: the shipped ones plus any the owner added, as a JSON list in
// watcher_config "l2_signer_aids". A stored row never replaces the shipped list.
func (s *Service) TrustedL2Signers() []string {
	out, _ := s.trustedL2Signers()
	return out
}

// trustedL2Signers is TrustedL2Signers for a check, which must not go on as if
// the owner had added nobody when the list could not be read.
func (s *Service) trustedL2Signers() ([]string, error) {
	out := append([]string{}, DefaultL2SignerAIDs...)
	if s.Store == nil {
		return out, nil
	}
	extra, err := s.OwnerTrustedL2Signers()
	return append(out, extra...), err
}

// readList reads a list kept in the settings into out, which is left alone
// where none is kept. One that does not parse is an error, like one that cannot
// be read: what it says is not known.
func (s *Service) readList(key string, out any) error {
	raw, err := s.Store.GetConfig(key)
	if err != nil || raw == "" {
		return err
	}
	return json.Unmarshal([]byte(raw), out)
}

func (s *Service) DefaultL2URL() string {
	u, _ := s.defaultL2URL()
	return u
}

// defaultL2URL is DefaultL2URL for a check, which must not ask another watcher
// than the one the owner set when the setting could not be read.
func (s *Service) defaultL2URL() (string, error) {
	if s.Store == nil {
		return DefaultL2DigestURL, nil
	}
	v, err := s.Store.GetConfig("default_l2_url")
	if err != nil {
		return DefaultL2DigestURL, fmt.Errorf("the default standing watcher could not be read: %w", err)
	}
	if v == "" {
		v = DefaultL2DigestURL
	}
	return v, nil
}

// WatcherHints is the watchers the owner names to others, never nil. On an
// error it is empty, and that is not what the owner set.
func (s *Service) WatcherHints() ([]string, error) {
	if s.Store == nil {
		return []string{}, nil
	}
	var hints []string
	if err := s.readList("watcher_hints", &hints); err != nil || hints == nil {
		return []string{}, err
	}
	return hints, nil
}

func (s *Service) SetWatcherHints(urls []string) error {
	b, err := json.Marshal(urls)
	if err != nil {
		return err
	}
	return s.Store.SetConfig("watcher_hints", string(b))
}

// RecordFirstSeen stores L1 digest at seq (creates or reinforces).
func (s *Service) RecordFirstSeen(aid string, seq int, digest string, source SourceType, sourceURL string) error {
	return s.recordFirstSeen(aid, seq, digest, source, sourceURL, false)
}

// recordFirstSeen is RecordFirstSeen that also says whether the log it comes
// from verified. A sighting once proven stays proven.
func (s *Service) recordFirstSeen(aid string, seq int, digest string, source SourceType, sourceURL string, proven bool) error {
	now := time.Now().UTC()
	existing, err := s.Store.getFirstSeen(aid, seq)
	if err != nil {
		return err
	}
	count := 1
	if existing != nil {
		count = existing.SeenCount + 1
	}
	return s.Store.RecordFirstSeen(FirstSeenRecord{
		AID: aid, SequenceNum: seq, KelDigest: digest,
		FirstSeenAt: firstSeenTime(existing, now), LastConfirmedAt: now,
		SeenCount: count, SourceType: source, SourceURL: sourceURL, Proven: proven,
	})
}

func firstSeenTime(existing *FirstSeenRecord, now time.Time) time.Time {
	if existing != nil {
		return existing.FirstSeenAt
	}
	return now
}

// VerifyKel runs the L1 + L2-standing verification pipeline for a KEL encounter.
//
// An error is a check that could not be completed. A store that cannot be read
// is always one: what it holds may be the very thing that refuses this log, so
// it is never taken for a store that holds nothing. The caller refuses the log.
func (s *Service) VerifyKel(ctx context.Context, in VerifyKelInput) (*VerifyKelResult, error) {
	// A log that verifies is placed and digested from the events its signed bytes
	// are, and from nothing served beside them: fields a signature does not cover
	// could otherwise make "proven" and "digest" describe different logs, which
	// would let a digest be planted from a real signed log with one field edited,
	// or make one honest log digest differently by the shape it arrived in.
	proven := false
	basis := digestBasis(in)
	if _, ok := provenEvents(in); ok {
		proven = true
	}
	seq, err := witnessproto.CurrentSeq(basis)
	if err != nil {
		// Refused rather than passed over. An error here reaches callers as
		// "nothing to say", so a log that could not be placed would skip every
		// check below, and one malformed event is all it would take.
		return &VerifyKelResult{
			OK: false, Blocked: true, AID: in.AID, SequenceNum: -1,
			Reason: keri.ShortReason("the key log has an unreadable sequence number: " + err.Error()), OverallOutcome: "unreadable",
		}, nil
	}
	if seq < 0 {
		return &VerifyKelResult{OK: false, Reason: "empty KEL"}, nil
	}
	digest, err := witnessproto.KelDigestAtSeq(basis, seq)
	if err != nil {
		return nil, err
	}

	result := &VerifyKelResult{
		AID: in.AID, SequenceNum: seq, Digest: digest,
		sourcesQueried: []SourceOutcome{},
	}

	// A fork proven earlier whose alert the store would not take holds the
	// identifier from here until it is written, and is written first.
	if held := s.writeHeldAlerts(ctx, in.AID); held != nil {
		result.Blocked = true
		result.Reason = "proof of duplicity was found earlier, and the alert about it could not be stored yet"
		result.OverallOutcome = "duplicity"
		s.emit("kel_duplicity_detected", map[string]interface{}{
			"aid": in.AID, "seq": seq, "place": contestedPlace(*held), "reason": result.Reason,
		})
		return result, nil
	}

	var (
		existing     *FirstSeenRecord
		firstContact bool
		l1Outcome    string
		l1Fork       *proof   // the proof, when this agent's own kept log shows a fork
		l1Latest     [][]byte // the kept log, when it supersedes the presented one by recovery
	)
	// What is remembered of a contact is read, judged and written one check at a
	// time, and released on any exit, a panic included.
	if err := func() error {
		s.l1.Lock()
		defer s.l1.Unlock()
		var err error
		if existing, err = s.Store.getFirstSeen(in.AID, seq); err != nil {
			return fmt.Errorf("what was first seen of this identity could not be read: %w", err)
		}
		firstContact = existing == nil

		// A digest is remembered from any log, but only a log that verifies (signed
		// by its own controller) can found a sighting that later refuses a log.
		// Otherwise anybody could plant a digest for an identity they do not
		// control with a made-up log, and the identity's real log would be refused
		// for differing from it. A proven log replaces a planted sighting; an
		// unproven one never contradicts a proven one.
		//
		// A log sent unasked is judged against what is remembered and never
		// remembered itself: a sender could otherwise found the record that later
		// refuses the identity's own log.
		remember := in.SourceType != SourceUnasked
		var keep [][]byte // the log to keep as the one last accepted
		stale := false    // the presented log is a branch the kept log retired
		switch {
		case proven:
			seen, err := s.Store.getSeenLog(in.AID)
			if err != nil {
				return fmt.Errorf("the key log kept of this identity could not be read: %w", err)
			}
			switch {
			case seen == nil && existing != nil && existing.Proven && existing.KelDigest != digest:
				// A sighting from a proven log whose events are not kept: a
				// difference cannot be proven, so it is shown, not refused on.
				l1Outcome = "unproven_mismatch"
			case seen == nil:
				l1Outcome, keep = "first_seen", in.Signed
			default:
				v, p, merged := judgeAgainstSeen(in.AID, seen, in.Signed)
				switch v {
				case seenFork:
					l1Outcome, l1Fork = "mismatch", &p
				case seenUnprovable:
					l1Outcome = "unproven_mismatch"
				case seenMoved:
					l1Outcome, keep = "first_seen", merged
				case seenStale:
					l1Outcome, l1Latest, stale = "match", merged, true
				default:
					l1Outcome = "match"
				}
			}
			if remember && (l1Outcome == "first_seen" || l1Outcome == "match") {
				// Remembered, and a retired branch's digest at this place is replaced.
				// Not when the presented log is the retired branch itself: what is
				// remembered at this place stays the recovered log's, so nothing
				// built from it names the branch recovery replaced.
				if !stale {
					if err := s.recordFirstSeen(in.AID, seq, digest, in.SourceType, in.SourceURL, true); err != nil {
						return err
					}
				}
				if keep != nil {
					if err := s.Store.saveSeenLog(in.AID, keep, seq, s.now()); err != nil {
						return err
					}
				}
			}
		case existing == nil:
			l1Outcome = "first_seen"
			if remember {
				if err := s.recordFirstSeen(in.AID, seq, digest, in.SourceType, in.SourceURL, false); err != nil {
					return err
				}
			}
		case existing.KelDigest == digest:
			l1Outcome = "match"
			if remember {
				if err := s.recordFirstSeen(in.AID, seq, digest, in.SourceType, in.SourceURL, false); err != nil {
					return err
				}
			}
		default:
			// Shown, never refused on: this log proves nothing.
			l1Outcome = "unproven_mismatch"
		}
		return nil
	}(); err != nil {
		return nil, err
	}
	result.firstContact = firstContact
	result.sourcesQueried = append(result.sourcesQueried, SourceOutcome{Type: "L1", Outcome: l1Outcome})

	// Every standing watcher is asked. The first is the default one, whose
	// answer the rest of this pipeline (open alerts, escalation) is built on.
	// A watcher whose digest differs is then asked for its log and judged on
	// it: what it can prove is acted on, what it cannot is shown.
	answers, err := s.askStanding(ctx, in.AID, seq, digest)
	if err != nil && l1Fork == nil {
		return nil, err
	}
	if err != nil {
		// The kept log has proven a fork already, which no watcher can take
		// back: the check goes on to keep that proof, and refuses on it.
		log.Printf("[watcher] no standing watcher was asked about %s: %v", in.AID, err)
		answers = []standingAnswer{{w: StandingWatcher{URL: s.DefaultL2URL()}, outcome: "unavailable"}}
	}
	for i := range answers {
		s.judge(ctx, in, &answers[i])
		result.sourcesQueried = append(result.sourcesQueried, SourceOutcome{
			Type: "L2_standing", URL: answers[i].w.URL, Outcome: answers[i].outcome,
		})
	}
	l2URL, l2Outcome, l2Resp := answers[0].w.URL, answers[0].outcome, answers[0].resp
	var fork *standingAnswer
	for i := range answers {
		if answers[i].outcome == "fork" {
			fork = &answers[i]
			break
		}
	}

	// Bootstrap hints — advisory only (never block alone)
	for _, hint := range in.BootstrapL2 {
		if hint == l2URL {
			continue
		}
		var resp *DigestResponse
		err := s.L2.worthAsking()
		if err == nil {
			resp, _, err = s.L2.QueryDigest(ctx, hint, in.AID, seq)
		}
		outcome := "unknown"
		if err != nil {
			outcome = "unavailable"
		} else if resp.Digest != nil {
			if *resp.Digest == digest {
				outcome = "match"
			} else {
				outcome = "mismatch"
			}
		}
		result.sourcesQueried = append(result.sourcesQueried, SourceOutcome{
			Type: "L2_bootstrap", URL: hint, Outcome: outcome,
		})
	}

	// Every log that is ahead of the presented one is compared with the others
	// before one is chosen (see reconcileAhead).
	var cands []aheadLog
	aheadReason := ""
	if l1Latest != nil {
		cands = append(cands, aheadLog{messages: l1Latest})
		aheadReason = "the presented log is a branch a recovery rotation this agent kept has replaced"
	}
	for _, an := range answers {
		if (an.outcome == "ahead" || an.outcome == "superseded") && an.proof != nil {
			cands = append(cands, aheadLog{messages: an.proof.LatestMessages, url: an.w.URL})
			aheadReason = an.proof.Reason
		} else if an.proof != nil && an.proof.Kind == proofUnprovable && len(an.proof.LatestMessages) > 0 {
			cands = append(cands, aheadLog{messages: an.proof.LatestMessages, url: an.w.URL, partial: true})
		}
	}
	aheadBest, aheadFork, aheadForkURL := reconcileAhead(in.AID, cands)

	// Blocking: a standing watcher proved two histories, or this agent's own kept
	// log and the presented one hold two events at one place, each validly signed:
	// two events by the one controller, which one source's evidence is enough to show.
	shouldBlock := false
	blockReason := ""
	place := seq // the contested one, which the presented log may go on past
	var heldAlert *DuplicityAlert
	var evidence string
	if l1Fork != nil {
		// This agent's own kept log and the presented one hold two events at one
		// place, each signed by the controller: proof, shown by both events.
		shouldBlock = true
		blockReason, place = "proof of duplicity: "+l1Fork.Reason, l1Fork.Evidence.SequenceNum
		evidence = l1Fork.Evidence.json()
	} else if aheadFork != nil {
		// Two logs that are each ahead of the presented one, and conflict, each
		// validly signed: a fork, shown by the two events whoever holds them.
		shouldBlock = true
		blockReason, place = "proof of duplicity: "+aheadFork.Reason, aheadFork.Evidence.SequenceNum
		l2URL = aheadForkURL
		evidence = aheadFork.Evidence.json()
	} else if fork != nil {
		shouldBlock = true
		blockReason, place = "proof of duplicity: "+fork.proof.Reason, fork.proof.Evidence.SequenceNum
		l2URL, l2Resp = fork.w.URL, fork.resp
		evidence = fork.proof.Evidence.json()
	} else if held, err := s.forkedByOpenAlert(ctx, in, answers, seq); err != nil {
		return nil, err
	} else if held != nil {
		// Not only the first time: the first sighting is recorded before this
		// verdict, so a second try finds this agent's own record agreeing and
		// would pass a log the standing watcher disagrees with. And not only the
		// same log: the same fork one event longer has a new tip and no first
		// sighting, but it still carries the history an open alert is about. So
		// for every open alert, the presented log's digest at the alert's own
		// sequence number is compared with the alert's; where it is the same
		// history, the log stays blocked unless the standing watcher now
		// positively answers match at that sequence. An unreachable watcher
		// cannot be used to wait the block out, and neither can one more event.
		// The owner resolving the alert ends it.
		shouldBlock = true
		heldAlert, place = held, contestedPlace(*held)
		blockReason = "an alert about two histories of this identity is still open"
	}

	// A watcher that disagrees and cannot show why. That is one watcher against
	// what this log says, not proof of anything, so it blocks nothing; the owner
	// is told rather than left to find out. (One that can show its log is judged
	// above: a fork blocks, and one whose answer does not hold up is flagged below.)
	unproven := false
	for _, an := range answers {
		unproven = unproven || an.outcome == "mismatch"
	}
	escalate := !shouldBlock && (unproven || l1Outcome == "unproven_mismatch")

	// L3 — the contacts the owner chose, when the owner turned peer checks on.
	//
	// Asking tells a contact whom this agent is dealing with, so it is done only
	// where the answer is worth that. The answer is context: it is recorded and
	// never quiets or changes the escalation, because the contact able to answer
	// is the identity's own controller, which is also the party that showed this
	// agent the branch in question.
	if escalate && !firstContact {
		peerOutcomes, _ := s.crossCheckPeers(ctx, in.AID, seq, digest, in.SourceURL)
		result.sourcesQueried = append(result.sourcesQueried, peerOutcomes...)
	}

	// A watcher whose answer did not hold up is raised as an alert about the
	// watcher, not the contact, whether or not the contact goes ahead: a valid
	// rival can be acted on beside an invalid one.
	flagFaulty := func() {
		for _, an := range answers {
			switch {
			case an.outcome == "faulty":
				s.flagWatcher(ctx, in.AID, seq, digest, an, an.proof.Reason, an.proof.Code, an.proof.WrongIdentity)
				result.FlaggedWatchers = append(result.FlaggedWatchers, an.w.URL)
			case an.proof != nil && an.proof.AlsoFaulty != "":
				s.flagWatcher(ctx, in.AID, seq, digest, an, an.proof.AlsoFaulty, an.proof.AlsoCode, an.proof.AlsoWrongIdentity)
				result.FlaggedWatchers = append(result.FlaggedWatchers, an.w.URL)
			}
		}
	}

	if shouldBlock && in.SourceType == SourceUnasked {
		// Refused, and nothing more. An alert would hold the identity on every
		// route, and whoever has a key it has since replaced can sign a second
		// history and send it here unasked, as often as they like.
		result.OK, result.Blocked = false, true
		result.Reason, result.OverallOutcome = blockReason, "duplicity"
		return result, nil
	}

	if shouldBlock {
		// Blocked by an alert that is already open: that alert is the record,
		// and no second one is added for the same history.
		alert := heldAlert
		if alert == nil {
			var err error
			if _, alert, err = s.recordDuplicityContext(ctx, in.AID, seq, digest, l2URL, existing, l2Resp, evidence); err != nil {
				// This check is refused all the same: a store fault must not
				// let a proven fork through. The alert is held until it can be
				// written, and holds the identifier meanwhile.
				log.Printf("[watcher] the duplicity alert for %s at %d could not be stored yet, and is held until it is: %v", in.AID, seq, err)
				alert = nil
			}
		}
		// After the alert that holds the identifier, which must not wait for these.
		flagFaulty()
		result.Blocked = true
		result.OK = false
		result.Reason = blockReason
		result.OverallOutcome = "duplicity"
		result.duplicityAlert = alert
		s.emit("kel_duplicity_detected", map[string]interface{}{
			"aid": in.AID, "seq": seq, "place": place, "reason": blockReason,
		})
		_ = s.AnchorAlertToKEL(alert)
		return result, nil
	}

	if firstContact && l1Outcome == "first_seen" && !escalate && (l2Outcome == "match" || l2Outcome == "unknown") {
		s.emit("kel_first_contact_confirmed", map[string]interface{}{"aid": in.AID, "seq": seq})
	}

	result.OK = true
	result.OverallOutcome = "confirmed"
	// A watcher whose answer did not hold up is raised as an alert about the
	// watcher, not the contact, which goes ahead.
	flagFaulty()
	if aheadBest != nil {
		// A source holds validly signed later events, or this agent's own kept log
		// holds the recovery that retired the presented branch: the presented log
		// showed a stale key state. Handed back for the caller to adopt before it
		// verifies anything signed.
		v, err := keri.ValidateSignedKEL(aheadBest.messages)
		recs, ok := drivers.RecordsFromSignedMessages(aheadBest.messages)
		if err != nil || !ok {
			// The key state in force cannot be handed on, and the presented one may
			// be the retired one: nothing is verified against it.
			result.OK, result.Blocked, result.OverallOutcome = false, true, "stale"
			result.Reason = "a later log holds the keys now in force, and it could not be handed on"
			return result, nil
		}
		result.Latest, result.LatestKeys, result.LatestRecords = aheadBest.messages, v.Keys, recs
		result.LatestSeq = int(v.State().SN())
		result.Reason = aheadReason
	}
	if escalate {
		// Not a block: no proof. But a watcher holds a different digest, so the
		// owner is told rather than left to find out, whatever a contact says.
		result.OverallOutcome = "escalated"
		s.escalate(in.AID, seq)
	}
	s.emit("kel_verification", map[string]interface{}{
		"aid": in.AID, "sequence_num": seq, "sources": result.sourcesQueried,
		"overall_outcome": result.OverallOutcome,
	})
	if err := s.pruneAID(in.AID, seq); err != nil {
		log.Printf("[watcher] what was first seen of %s could not be trimmed: %v", in.AID, err)
	}
	return result, nil
}

// HeldWithoutALog is the refusal of an identity that showed no key log while a
// duplicity alert about it is open, and nil where nothing holds it. With no log
// there is nothing a standing watcher could match, so nothing clears the alert
// here but the owner resolving it. Alerts that cannot be read refuse too, as in
// VerifyKel.
func (s *Service) HeldWithoutALog(aid string) *VerifyKelResult {
	res := &VerifyKelResult{AID: aid, Blocked: true, SequenceNum: -1, OverallOutcome: "duplicity",
		Reason: "it showed no key log, and an alert about two histories of it is still open"}
	open, err := s.openDuplicity(aid)
	switch {
	case err != nil:
		res.OverallOutcome = "unchecked"
		res.Reason = "the check of this identity could not be completed, so it is not trusted: " + err.Error()
	case len(open) == 0:
		return nil
	}
	return res
}

// openDuplicity is every duplicity alert open about aid, those still waiting to
// be written included.
func (s *Service) openDuplicity(aid string) ([]DuplicityAlert, error) {
	// The ones waiting are read first: an alert leaves them only once it is
	// stored, so read in this order none is missed between the two.
	open := s.heldDuplicity(aid)
	alerts, err := s.Store.listDuplicityAlerts(aid)
	if err != nil {
		return nil, fmt.Errorf("the alerts about this identity could not be read: %w", err)
	}
	for _, a := range alerts {
		if !a.Resolved && isDuplicity(a) {
			open = append(open, a)
		}
	}
	return open, nil
}

func isDuplicity(a DuplicityAlert) bool { return a.Kind == "" || a.Kind == AlertKindDuplicity }

// forkedByOpenAlert returns an open duplicity alert that holds the presented log,
// or nil when there is none or the standing watcher clears the log.
//
// While any duplicity alert is open for the identity, every presented log is
// blocked unless the default watcher answers match at the log's tip and at each
// open alert's own sequence number, when the log reaches that far, and no
// standing watcher answers with another log at either (at the tip, one found
// faulty does not count). Nothing is inferred from the log alone:
// a fork that split before the tip it was first blocked at, or is cut shorter
// than it, has no first sighting and may not be able to compute the alerted
// digest, so only a positive answer lets it through. An unreachable default
// watcher cannot be used to wait the block out.
//
// The standing watchers are asked at the place an alert's two events stand at
// too: one alert stands for the fork whatever tip it was raised at, and there
// any watcher that holds the other branch disagrees, however short its copy.
// One that disagrees there keeps the log blocked. The default watcher need not
// match there (see alertPlace.below).
//
// An alert still waiting to be written counts as open: another check may have
// proven the fork while this one was under way.
func (s *Service) forkedByOpenAlert(ctx context.Context, in VerifyKelInput, answers []standingAnswer, seq int) (*DuplicityAlert, error) {
	open, err := s.openDuplicity(in.AID)
	if err != nil {
		return nil, err
	}
	if len(open) == 0 {
		return nil, nil
	}
	// The default watcher must positively match. Any other standing watcher
	// that disagrees also keeps the log blocked, but one that is silent or
	// unreachable does not: it was never required to answer.
	if answers[0].outcome != "match" {
		return &open[0], nil
	}
	for _, an := range answers[1:] {
		if an.outcome == "mismatch" || an.outcome == "fork" {
			return &open[0], nil
		}
	}
	asked := map[int]bool{seq: true} // the tip, already confirmed above
	for _, p := range placesOf(open) {
		if asked[p.seq] {
			continue
		}
		asked[p.seq] = true
		d, err := witnessproto.KelDigestAtSeq(digestBasis(in), p.seq)
		if err != nil {
			continue // the log does not reach that far
		}
		for i, an := range answers {
			resp, _, err := s.L2.QueryDigest(ctx, an.w.URL, in.AID, p.seq)
			if errors.Is(err, errTrustUnread) {
				return nil, err
			}
			agrees := err == nil && resp != nil && resp.Digest != nil && *resp.Digest == d
			disagrees := err == nil && resp != nil && resp.Digest != nil && *resp.Digest != d
			if disagrees || i == 0 && !agrees && !p.below {
				return p.alert, nil
			}
		}
	}
	return nil, nil
}

// alertPlace is a place of a key log an open alert is asked about at.
type alertPlace struct {
	alert *DuplicityAlert
	seq   int
	// below is the place of the fork itself, below the tip the alert was raised
	// at. The default watcher need not answer there: one that keeps only the
	// tips it met has no answer, and what it matched covers the log below it.
	below bool
}

// placesOf is the tips the open alerts were raised at, then the places of
// their forks.
func placesOf(open []DuplicityAlert) []alertPlace {
	var out, forks []alertPlace
	for i := range open {
		a := &open[i]
		out = append(out, alertPlace{alert: a, seq: a.SequenceNum})
		if place, one, _ := forkedEvents(*a); one != "" {
			forks = append(forks, alertPlace{alert: a, seq: place, below: true})
		}
	}
	return append(out, forks...)
}

func (s *Service) recordDuplicity(aid string, seq int, ourDigest, sourceURL string, existing *FirstSeenRecord, l2 *DigestResponse, evidence string) (int64, *DuplicityAlert, error) {
	return s.recordDuplicityContext(context.Background(), aid, seq, ourDigest, sourceURL, existing, l2, evidence)
}

func (s *Service) recordDuplicityContext(ctx context.Context, aid string, seq int, ourDigest, sourceURL string, existing *FirstSeenRecord, l2 *DigestResponse, evidence string) (int64, *DuplicityAlert, error) {
	their := ""
	if existing != nil && existing.KelDigest != ourDigest {
		their = existing.KelDigest
	}
	if l2 != nil && l2.Digest != nil && *l2.Digest != ourDigest {
		their = *l2.Digest
	}
	kept, err := s.keepAlert(ctx, DuplicityAlert{
		AID: aid, SequenceNum: seq, Kind: AlertKindDuplicity, OurDigest: ourDigest, TheirDigest: their,
		SourceURL: sourceURL, DetectedAt: s.now().UTC(), Evidence: evidence,
	}, alertWriteBudget, nil)
	if err != nil {
		return 0, nil, err
	}
	return kept.stored.ID, kept.stored, nil
}

// Disclosable returns this watcher's first-seen record for aid at seq, or nil
// when there is none OR the identity opted out, so an opted-out identity is
// indistinguishable from one never seen. It and DisclosableAll and
// DisclosableAlerts are the only exported ways to read what the watcher has
// seen or caught: the store's reads are unexported, and
// TestNoExportedReadReturnsAnObservation fails on any other exported method
// that returns one. That keeps a route in another package from skipping the
// opt-out; it does not stop code inside this package from reading the store.
func (s *Service) Disclosable(aid string, seq int) (*FirstSeenRecord, error) {
	return disclose(s, aid, func() (*FirstSeenRecord, error) { return s.Store.getFirstSeen(aid, seq) })
}

// DisclosableAll is Disclosable for every sequence number held for aid.
func (s *Service) DisclosableAll(aid string) ([]FirstSeenRecord, error) {
	return disclose(s, aid, func() ([]FirstSeenRecord, error) { return s.Store.listFirstSeen(aid) })
}

// DisclosableAlerts is Disclosable for the duplicity alerts raised about aid.
func (s *Service) DisclosableAlerts(aid string) ([]DuplicityAlert, error) {
	return disclose(s, aid, func() ([]DuplicityAlert, error) { return s.Store.listDuplicityAlerts(aid) })
}

// disclose is the one opt-out check. The read runs whether or not the identity
// opted out and its result is then dropped, so an opted-out identity costs the
// same queries as one never seen and the time an answer takes does not tell
// them apart.
func disclose[T any](s *Service, aid string, read func() (T, error)) (T, error) {
	var none T
	opted, err := s.Store.IsOptedOut(aid)
	if err != nil {
		return none, err
	}
	found, err := read()
	if err != nil || opted {
		return none, err
	}
	return found, nil
}

// DisclosableAllAlerts is DisclosableAlerts for every identity: every alert this
// watcher holds except those about an identity that opted out.
func (s *Service) DisclosableAllAlerts() ([]DuplicityAlert, error) {
	all, err := s.Store.listAllAlerts()
	if err != nil {
		return nil, err
	}
	out := []DuplicityAlert{}
	opted := map[string]bool{}
	for _, a := range all {
		o, seen := opted[a.AID]
		if !seen {
			if o, err = s.Store.IsOptedOut(a.AID); err != nil {
				return nil, err
			}
			opted[a.AID] = o
		}
		if !o {
			out = append(out, a)
		}
	}
	return out, nil
}

// DisclosableCheck is Disclosable for the newest check of aid: nil when there is
// none or the identity opted out.
func (s *Service) DisclosableCheck(aid string) (*ContactCheck, error) {
	return disclose(s, aid, func() (*ContactCheck, error) { return s.Store.getContactCheck(aid) })
}

// DisclosableChecks is DisclosableCheck for every identity checked.
func (s *Service) DisclosableChecks() ([]ContactCheck, error) {
	all, err := s.Store.listContactChecks()
	if err != nil {
		return nil, err
	}
	out := []ContactCheck{}
	for _, c := range all {
		opted, err := s.Store.IsOptedOut(c.AID)
		if err != nil {
			return nil, err
		}
		if !opted {
			out = append(out, c)
		}
	}
	return out, nil
}

// ErrNoSuchAlert is returned for an alert that does not exist or is about an
// identity that opted out, which an owner cannot tell apart.
var ErrNoSuchAlert = errors.New("no such alert")

// ErrAlertAlreadyResolved is returned when an alert is resolved a second time:
// the alert is an audit record and its first note stands.
var ErrAlertAlreadyResolved = errors.New("alert already resolved")

// AcknowledgeAlert records that the owner has seen alert id.
func (s *Service) AcknowledgeAlert(id int64) error {
	if err := s.alertVisible(id); err != nil {
		return err
	}
	return s.Store.AcknowledgeAlert(id, time.Now())
}

// ResolveAlert closes alert id with the owner's note. The alert is kept, marked
// resolved, as an audit record: resolving never deletes it.
func (s *Service) ResolveAlert(id int64, note string) error {
	if err := s.alertVisible(id); err != nil {
		return err
	}
	return s.Store.ResolveAlert(id, note, time.Now())
}

func (s *Service) alertVisible(id int64) error {
	a, err := s.Store.getAlert(id)
	if err != nil {
		return err
	}
	if a == nil {
		return ErrNoSuchAlert
	}
	opted, err := s.Store.IsOptedOut(a.AID)
	if err != nil {
		return err
	}
	if opted {
		return ErrNoSuchAlert
	}
	return nil
}

// SetTrustedL2Signers replaces the watchers the owner trusts, on top of the
// shipped list. The shipped list is never replaced.
func (s *Service) SetTrustedL2Signers(aids []string) error {
	b, err := json.Marshal(aids)
	if err != nil {
		return err
	}
	return s.Store.SetConfig("l2_signer_aids", string(b))
}

// OwnerTrustedL2Signers is only the watchers the owner added, never nil. On an
// error it is empty, and that is not what the owner set.
func (s *Service) OwnerTrustedL2Signers() ([]string, error) {
	var added []string
	if err := s.readList("l2_signer_aids", &added); err != nil || added == nil {
		return []string{}, err
	}
	return added, nil
}

// RecordCheck keeps the newest check of the identity a result is about.
func (s *Service) RecordCheck(res *VerifyKelResult) error {
	if res == nil || res.AID == "" {
		return nil
	}
	c := res.Check()
	// A duplicity verdict stands while its alert is open: a later check that
	// found nothing new must not show "confirmed" beside an alert nobody closed.
	if c.Verdict != VerdictDuplicity {
		// Where that cannot be read, the check kept before stays.
		prev, err := s.Store.getContactCheck(res.AID)
		if err != nil {
			return err
		}
		if prev != nil && prev.Verdict == VerdictDuplicity {
			if len(s.heldDuplicity(res.AID)) > 0 {
				return nil
			}
			alerts, err := s.Store.listDuplicityAlerts(res.AID)
			if err != nil {
				return err
			}
			for _, a := range alerts {
				if !a.Resolved && isDuplicity(a) {
					return nil
				}
			}
		}
	}
	return s.Store.SaveContactCheck(c)
}

// GetPublicDigest serves this agent's L1 observation for /public/kel-digest.
//
// Only an Identity Agent whose owner has opted in as a public watcher service
// (PublicWatcherService) answers truthfully: the digest and the time it was first
// seen, for every identity held, would otherwise let anyone list whom this agent
// has dealt with and when. Everyone else gets the signed "never seen" answer,
// which is a valid DigestStatement, so a client cannot tell it from a watcher
// that has not met the identity. The read runs either way, so it costs the same.
// A first sighting that was not proven under the controller's own signatures is
// answered the same way.
func (s *Service) GetPublicDigest(aid string, seq int) (*DigestResponse, error) {
	rec, err := s.Disclosable(aid, seq)
	if err != nil {
		return nil, err
	}
	if !s.PublicWatcherService() {
		rec = nil
	}
	// Only a first sighting of a log its own controller signed is testimony. An
	// unproven one is a digest of whatever was shown, which nobody can check, so
	// it is answered as never seen rather than served as a signed fact.
	if rec != nil && !rec.Proven {
		rec = nil
	}
	resp := DigestResponse{AID: aid, SequenceNumber: seq}
	if rec == nil {
		s.signDigest(&resp)
		return &resp, nil
	}
	d := rec.KelDigest
	fs := rec.FirstSeenAt.UTC().Format(time.RFC3339)
	os := rec.FirstSeenAt.UTC().Format(time.RFC3339)
	resp.Digest = &d
	resp.FirstSeenAt = &fs
	resp.ObservedSince = &os
	s.signDigest(&resp)
	return &resp, nil
}

// signDigest signs the answer over the one statement witnessproto defines. If it
// cannot, the answer goes out unsigned: that is refused by every client, which
// is the honest outcome for a watcher that cannot prove who it is.
func (s *Service) signDigest(r *DigestResponse) {
	if s.SignDigest == nil {
		return
	}
	stmt, err := witnessproto.DigestStatementWithRival(r.AID, r.SequenceNumber, r.Digest, r.FirstSeenAt, r.ObservedSince, r.RivalAtOrBelow)
	if err != nil {
		return
	}
	if by, sig, err := s.SignDigest(stmt); err == nil {
		r.SignedBy, r.Signature = by, sig
	}
}

// KelCheck handles POST /public/kel-check (L3 peer cross-check).
//
// It answers only a contact of this agent's, who signed the request, and only
// about an identity whose log this agent serves at its own address (the set
// GET /public/oobi/{aid} answers), comparing the digest with its own copy of
// that log. A contact cannot ask whether the owner has met some third party
// whose log it can fetch. And only with whether the digest it gave is the one
// held. Never the digest, never when it was first seen. Everything else, a request that is unsigned, signed by
// anybody who is not an accepted contact, for another address, outside the
// window, repeated, or about an identity not held, never seen, or opted out, gets
// the same "no match". That is what closes the oracle: anybody who can fetch an
// identity's key log can compute its digest, so a yes/no to a stranger would say
// whether this agent has met that identity.
//
// to is this agent's own public base URL, which the request must name. The
// second result says whether the request was from a contact, so the caller can
// hold only strangers to the shared limit.
// served gives the log this agent serves for an identifier, if it serves it.
func (s *Service) KelCheck(req KelCheckRequest, to string, served func(aid string) ([]map[string]interface{}, bool)) (*KelCheckResponse, bool, error) {
	noMatch := &KelCheckResponse{Match: false}
	if s.VerifyRequester == nil || to == "" || req.Requester == "" || req.Signature == "" || req.At == 0 || req.Digest == "" {
		return noMatch, false, nil
	}
	now := s.now()
	if d := now.Unix() - req.At; d > int64(kelCheckWindow/time.Second) || d < -int64(kelCheckWindow/time.Second) {
		return noMatch, false, nil
	}
	if !s.VerifyRequester(req.Requester, KelCheckRequestStatement(req.AID, req.Seq, req.Digest, strings.TrimRight(to, "/"), req.At), req.Signature) {
		return noMatch, false, nil
	}
	if !s.replays.first(fmt.Sprintf("%s\n%d\n%s\n%d", req.Requester, req.At, req.AID, req.Seq), now) {
		return noMatch, false, nil
	}
	// Both reads run whatever the answer, so an identity that is not served or
	// opted out costs what one served does.
	opted, err := s.Store.IsOptedOut(req.AID)
	if err != nil {
		return nil, true, err
	}
	var kel []map[string]interface{}
	ok := false
	if served != nil {
		kel, ok = served(req.AID)
	}
	// The asker digests a log that verifies from its signed bytes, and any other
	// from the records as presented, so either of the two is a match.
	ours, derr := witnessproto.KelDigestAtSeq(kel, req.Seq)
	if !ok || opted || derr != nil {
		return noMatch, true, nil
	}
	match := subtle.ConstantTimeCompare([]byte(ours), []byte(req.Digest)) == 1
	if signed, err := drivers.SignedMessagesFromRecords(kel); err == nil {
		in := VerifyKelInput{AID: req.AID, KEL: kel, Signed: signed}
		if events, proven := provenEvents(in); proven {
			if d, err := witnessproto.KelDigestAtSeq(events, req.Seq); err == nil {
				match = match || subtle.ConstantTimeCompare([]byte(d), []byte(req.Digest)) == 1
			}
		}
	}
	return &KelCheckResponse{Match: match}, true, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// escalate tells the owner that the standing watcher disagrees with this Identity Agent's
// own record on a repeat contact. It is a broadcast event and nothing more:
// no duplicity alert is stored, because every open alert blocks the next check
// of that identity, and a disagreement that is not proof of anything must not.
func (s *Service) escalate(aid string, seq int) {
	s.emit("kel_l3_escalation", map[string]interface{}{
		"aid": aid, "seq": seq, "reason": "the standing watcher disagrees with this Identity Agent's record",
	})
}

// flagWatcher raises an alert about a standing watcher whose answer did not hold
// up: the alert is about the watcher (its URL), not the contact, and holds
// nothing up. One alert is kept per watcher and sequence number however often
// the same answer is met, and at most maxOpenAlerts per watcher and identity.
//
// Its write is tried once and not again while the check waits, because nothing
// depends on it: one the store refuses is held and written later.
func (s *Service) flagWatcher(ctx context.Context, aid string, seq int, digest string, an standingAnswer, why, code string, wrongIdentity bool) {
	their := ""
	if an.resp != nil && an.resp.Digest != nil {
		their = *an.resp.Digest
	}
	_, err := s.keepAlert(ctx, DuplicityAlert{
		AID: aid, SequenceNum: seq, OurDigest: digest, TheirDigest: their,
		SourceURL: an.w.URL, DetectedAt: s.now().UTC(), Kind: AlertKindWatcher,
		Evidence: Evidence{Kind: "watcher", SequenceNum: seq, Watcher: an.w.URL, Why: why, WhyCode: code, WrongIdentity: wrongIdentity}.json(),
	}, 0, func() {
		s.emit("kel_watcher_flagged", map[string]interface{}{"aid": aid, "seq": seq, "watcher": an.w.URL, "why": why, "why_code": code})
	})
	if err != nil {
		log.Printf("[watcher] the alert about the watcher %s could not be stored yet, and is held until it is: %v", an.w.URL, err)
	}
}

// AnchorAlertToKEL anchors a duplicity alert SAID to the verifier KEL (D12 default-on).
// Full ixn creation is deferred to KERI driver integration; we log the intent now.
func (s *Service) AnchorAlertToKEL(alert *DuplicityAlert) error {
	if alert == nil {
		return nil
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"aid": alert.AID, "seq": alert.SequenceNum,
		"our_digest": alert.OurDigest, "their_digest": alert.TheirDigest,
		"detected_at": alert.DetectedAt.UTC().Format(time.RFC3339),
	})
	said := iacrypto.Blake3QB64Must(payload)
	log.Printf("[watcher] AnchorAlertToKEL: alert_id=%d said=%s (ixn deferred)", alert.ID, said)
	return nil
}

// Prune applies retention: keep min+max seq per AID, drop stale AIDs.
func (s *Service) Prune() error {
	// Stale TTL prune is store-wide; per-AID min/max handled on verify.
	cutoff := time.Now().UTC().Add(-defaultStaleTTL)
	n, err := s.Store.PruneStale(cutoff)
	if err != nil {
		return err
	}
	if n > 0 {
		log.Printf("[watcher] pruned %d stale first-seen rows", n)
	}
	return nil
}

func (s *Service) pruneAID(aid string, latestSeq int) error {
	rows, err := s.Store.listFirstSeen(aid)
	if err != nil || len(rows) <= 2 {
		return err
	}
	minSeq, maxSeq := rows[0].SequenceNum, rows[0].SequenceNum
	for _, r := range rows[1:] {
		if r.SequenceNum < minSeq {
			minSeq = r.SequenceNum
		}
		if r.SequenceNum > maxSeq {
			maxSeq = r.SequenceNum
		}
	}
	keep := []int{minSeq, maxSeq}
	if latestSeq != minSeq && latestSeq != maxSeq {
		keep = append(keep, latestSeq)
	}
	return s.Store.PruneIntermediate(aid, keep)
}

func (s *Service) emit(eventType string, payload map[string]interface{}) {
	if s.OnEvent != nil {
		s.OnEvent(eventType, payload)
	}
}

// provenEvents is the events of a presented log when it verifies: its signed
// messages are exactly those its own records carry, the log is self-certifying
// and every event is signed by the key in force, and it is the identity's own.
// The events are read from the signed bytes, one per message, in order.
func provenEvents(in VerifyKelInput) ([]map[string]interface{}, bool) {
	if len(in.Signed) == 0 || len(in.Signed) != len(in.KEL) {
		return nil, false
	}
	own, err := drivers.SignedMessagesFromRecords(in.KEL)
	if err != nil || len(own) != len(in.Signed) {
		return nil, false
	}
	events := make([]map[string]interface{}, 0, len(in.KEL))
	for i, rec := range in.KEL {
		if !bytes.Equal(own[i], in.Signed[i]) {
			return nil, false
		}
		rawB64, _ := rec["raw_bytes_b64"].(string)
		raw, err := drivers.DecodeRawBytes(rawB64)
		if err != nil {
			return nil, false
		}
		var ev map[string]interface{}
		if json.Unmarshal(raw, &ev) != nil || ev == nil {
			return nil, false
		}
		events = append(events, ev)
	}
	v, err := keri.ValidateSignedKEL(in.Signed)
	if err != nil || v.Identifier != in.AID {
		return nil, false
	}
	return events, true
}

// digestBasis is what a presented log is placed and digested from: the events
// of its signed bytes when it verifies, otherwise the records as presented.
func digestBasis(in VerifyKelInput) []map[string]interface{} {
	if events, ok := provenEvents(in); ok {
		return events
	}
	return in.KEL
}
