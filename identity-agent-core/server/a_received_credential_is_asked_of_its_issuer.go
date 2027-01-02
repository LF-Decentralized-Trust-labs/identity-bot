package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/backoff"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// A credential received from somebody is asked of its issuer.
//
// A credential names its issuer, and that alone does not show that the issuer
// issued it. What shows it is the issuer's own signed key log, which holds a seal of every credential it issued and of every one it
// withdrew, and the registry log its witnesses serve. So each credential
// received is checked against those (issuerForVerification, as the verify route
// does), and the answer is kept with the time it was given.
//
// THE PERSON NEVER WAITS FOR IT. The issuer is asked in the background: when the
// credential arrives, and again later. Where nothing can be learned, the
// credential stays, is said to be not checked, and may be accepted and
// presented: whoever it is presented to checks it too.
//
// TWO ANSWERS REFUSE IT. One its issuer withdrew, and one its issuer never
// issued, are neither accepted nor presented to anybody (whyNotPresented).
// Withdrawn is final. Never issued is said only where as many of the issuer's
// witnesses as its key log requires hold that log as far as it goes, and it has
// no seal of the credential, and that is so again issuerHasADayToPublish after
// it was first seen: an issuer sends its log to its witnesses again after at
// most six hours (telPushRetryMax), so a genuine one is there by then. One whose
// issuer was away for longer is refused meanwhile. It is asked about daily after
// that too, and is no longer refused once the key log seals it.
//
// WHERE THE KEY LOG HELD HERE HAS NO SEAL OF IT, that is what is said, also when
// too few witnesses or none could show how far the log goes by now. It is not
// refused for that: the log held may be behind.
//
// AN ANSWER GETS OLD. A credential can be withdrawn after it was checked, so one
// issued is asked about again once a day, and an answer older than two days is
// no longer called checked. A question no witness answered is asked again after
// five minutes, doubling to six hours.
//
// WHAT THE WITNESSES LEARN. The request asks for the issuer's whole registry log
// and names no credential (fetchRegistryLogs).

const (
	issuerNotAskedYet    = issuerNotCheckedFmt + "its issuer has not been asked yet"
	issuerTooFewAnswered = issuerNotCheckedFmt + "too few of the issuer's witnesses could be asked"
	issuerHasItNotYet    = issuerNotCheckedFmt + "the issuer's records do not have it yet"
	issuerLogHasItNot    = issuerNotCheckedFmt + "the issuer's key log, as held here, does not have it"
	issuerAnswerIsOld    = issuerNotCheckedFmt + "its issuer was last asked too long ago"
	issuerUnreadable     = issuerNotCheckedFmt + "the credential cannot be read"
	issuerLogStopped     = issuerNotCheckedFmt + "the issuer's key log cannot be relied on"
	// issuerHasNoWitness is not "not checked": there is nobody to ask, today or
	// later, so the credential is never checked while that is so.
	issuerHasNoWitness  = "cannot be checked: its issuer has no witnesses"
	issuerWithdrewIt    = "withdrawn by its issuer"
	issuerNeverIssuedIt = "never issued: the issuer's records do not have it"
)

const (
	issuerAskedAgainAfter  = 24 * time.Hour
	issuerAnswerHolds      = 48 * time.Hour
	issuerHasADayToPublish = 24 * time.Hour
	issuerRetryFirst       = 5 * time.Minute
	issuerRetryMax         = 6 * time.Hour
	// issuersAskedAtOnce is how many credentials one pass asks about. The next
	// pass goes on with those asked longest ago.
	issuersAskedAtOnce = 20
)

var (
	errIssuerWithdrewIt    = errors.New("This credential was withdrawn by its issuer, so it can't be used.")
	errIssuerNeverIssuedIt = errors.New("The issuer named in this credential has no record of issuing it, so it can't be used.")
)

// issuerLook is what one look at an issuer's records found.
type issuerLook struct {
	answer  string // store.IssuerAnswer…, or "" for none
	missing bool   // the records were read and do not have the credential
	sealed  bool   // the issuer's key log seals it, so the issuer did issue it
	unsafe  bool   // what was read contradicts itself, so an earlier answer does not stand
	reason  string // why there is no answer
}

// afterALook is the answer to keep after look, where before was kept.
func afterALook(before store.IssuerAnswer, look issuerLook, now time.Time) store.IssuerAnswer {
	at := now.UTC().Format(time.RFC3339)
	next := before
	next.AskedAt = at
	if look.missing {
		if next.MissingSince == "" {
			next.MissingSince = at
		}
		if since, err := time.Parse(time.RFC3339, next.MissingSince); err == nil && now.Sub(since) >= issuerHasADayToPublish {
			look.answer = store.IssuerAnswerNeverIssued
		}
	}
	if look.answer != "" {
		next.Answer, next.AnsweredAt, next.Unanswered, next.Reason = look.answer, at, 0, ""
		if !look.missing {
			next.MissingSince = ""
		}
		return next
	}
	next.Unanswered++
	next.Reason = look.reason
	if before.Answer == store.IssuerAnswerIssued && (look.missing || look.unsafe) {
		next.Answer, next.AnsweredAt = "", ""
	}
	if look.sealed {
		next.MissingSince = ""
		if before.Answer == store.IssuerAnswerNeverIssued {
			next.Answer, next.AnsweredAt = "", ""
		}
	}
	return next
}

// dueAgain says whether the issuer is to be asked now.
func dueAgain(a store.IssuerAnswer, now time.Time) bool {
	if a.Answer == store.IssuerAnswerWithdrawn {
		return false
	}
	asked, err := time.Parse(time.RFC3339, a.AskedAt)
	if err != nil || asked.After(now) {
		return true // never asked, or by a clock that was ahead
	}
	wait := issuerAskedAgainAfter
	if a.Unanswered > 0 {
		wait = backoff.Wait(issuerRetryFirst, issuerRetryMax, a.Unanswered-1)
	}
	return now.Sub(asked) >= wait
}

// issuerStatusOf is what is said of a received credential, in the words the
// verify route uses where it says the same.
func issuerStatusOf(a store.IssuerAnswer, now time.Time) string {
	switch a.Answer {
	case store.IssuerAnswerWithdrawn:
		return issuerWithdrewIt
	case store.IssuerAnswerNeverIssued:
		return issuerNeverIssuedIt
	case store.IssuerAnswerIssued:
		at, err := time.Parse(time.RFC3339, a.AnsweredAt)
		if err != nil || at.After(now.Add(time.Minute)) || now.Sub(at) > issuerAnswerHolds {
			if a.Reason != "" {
				return a.Reason // what was found since
			}
			return issuerAnswerIsOld
		}
		return issuerChecked
	}
	if a.Reason != "" {
		return a.Reason
	}
	return issuerNotAskedYet
}

// refusedByItsIssuer is why a credential of this answer is not used, or nil.
func refusedByItsIssuer(a store.IssuerAnswer) error {
	switch a.Answer {
	case store.IssuerAnswerWithdrawn:
		return errIssuerWithdrewIt
	case store.IssuerAnswerNeverIssued:
		return errIssuerNeverIssuedIt
	}
	return nil
}

// whyNotPresented is why the credential said is not presented to anybody, nor
// accepted: its issuer withdrew it or never issued it. Nil for any other, one
// not checked included. An answer that cannot be read refuses it.
func (s *CoreServer) whyNotPresented(said string) error {
	answers, err := s.DataStore.IssuerAnswers()
	if err != nil {
		return err
	}
	return refusedByItsIssuer(answers[said])
}

// credentialView is a credential as a front end is given it: with what its
// issuer's records say, for one received.
type credentialView struct {
	store.CredentialRecord
	IssuerStatus string `json:"issuer_status,omitempty"`
	// IssuerCheckedAt is when the issuer's records last gave an answer.
	IssuerCheckedAt string `json:"issuer_checked_at,omitempty"`
	refused         bool
}

func (s *CoreServer) viewsOfCredentials(creds []store.CredentialRecord) ([]credentialView, error) {
	answers, err := s.DataStore.IssuerAnswers()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]credentialView, 0, len(creds))
	for _, c := range creds {
		v := credentialView{CredentialRecord: c}
		if store.ReceivedCredential(c.Status) {
			a := answers[c.SAID]
			v.IssuerStatus, v.IssuerCheckedAt = issuerStatusOf(a, now), a.AnsweredAt
			v.refused = refusedByItsIssuer(a) != nil
		}
		out = append(out, v)
	}
	return out, nil
}

// issuersAsked holds whether a pass is running, so there is one at a time.
type issuersAsked struct {
	mu      sync.Mutex
	running bool
	again   bool // a credential arrived while it ran
}

// askTheIssuers asks, in the background, about every credential received that is
// due. While a pass runs, another follows it instead of running beside it.
func (s *CoreServer) askTheIssuers() {
	p := &s.issuersAsked
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		p.again = true
		return
	}
	p.running = s.inBackground(func(ctx context.Context) {
		for {
			if err := s.askTheIssuersOnce(ctx, telClient, time.Now()); err != nil {
				log.Printf("[credential] asking issuers about credentials received: %v", err)
			}
			p.mu.Lock()
			if !p.again || ctx.Err() != nil {
				p.running, p.again = false, false
				p.mu.Unlock()
				return
			}
			p.again = false
			p.mu.Unlock()
		}
	})
}

// askTheIssuersOnce is one pass, at the time now.
func (s *CoreServer) askTheIssuersOnce(ctx context.Context, client *http.Client, now time.Time) error {
	if s.KeriDriver == nil || s.itIsNotTheIdentityYet() {
		return nil
	}
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		return err
	}
	answers, err := s.DataStore.IssuerAnswers()
	if err != nil {
		return err
	}
	var due []store.CredentialRecord
	for _, c := range creds {
		if store.ReceivedCredential(c.Status) && dueAgain(answers[c.SAID], now) {
			due = append(due, c)
		}
	}
	sort.SliceStable(due, func(x, y int) bool { return answers[due[x].SAID].AskedAt < answers[due[y].SAID].AskedAt })
	for _, c := range due[:min(len(due), issuersAskedAtOnce)] {
		if ctx.Err() != nil {
			return nil
		}
		before := answers[c.SAID]
		before.CredentialSAID = c.SAID
		look := s.lookAtTheIssuersRecords(ctx, client, c)
		if ctx.Err() != nil {
			return nil // cut short by stopping: nothing was learned
		}
		next := afterALook(before, look, now)
		if err := s.DataStore.KeepIssuerAnswer(next); err != nil {
			return err
		}
		if says := issuerStatusOf(next, now); says != issuerStatusOf(before, now) {
			log.Printf("[credential] %s from %s: %s", c.SAID, c.IssuerAID, says)
			if s.EventHub != nil {
				s.EventHub.Broadcast(AgentEvent{Type: "credential_issuer_status", Payload: map[string]interface{}{
					"said": c.SAID, "issuer_status": says, "issuer_checked_at": next.AnsweredAt,
				}})
			}
		}
	}
	return nil
}

// lookAtTheIssuersRecords checks one credential against its issuer's key log and
// registry log, as far as the issuer's witnesses hold them.
func (s *CoreServer) lookAtTheIssuersRecords(ctx context.Context, client *http.Client, c store.CredentialRecord) issuerLook {
	cred, err := readCredentialHere(c.AcdcJson)
	if err != nil {
		return issuerLook{reason: issuerUnreadable}
	}
	issuance, err := s.issuerForVerification(ctx, cred)
	if err != nil {
		return issuerLook{unsafe: true, reason: issuerLogStopped}
	}
	if len(issuance.issuerKel) == 0 {
		return issuerLook{reason: issuerNoLogHeld}
	}
	if !issuance.witnessesAsked {
		// The registry log came from here, or the credential names no registry:
		// neither says how far the issuer's key log goes by now.
		fetched, dup, kel, level := s.registryLogFromWitnesses(client, cred.Issuer, cred.Registry, cred.SAID, issuance.issuerKel)
		moved := false
		if len(kel) > len(issuance.issuerKel) {
			if kel, moved, err = s.checkCaughtUpIssuer(cred.Issuer, kel); err != nil {
				return issuerLook{unsafe: true, reason: issuerLogStopped}
			}
		}
		issuance.issuerKel, issuance.duplicity, issuance.witnessesLevel = kel, dup, level && !moved
		if len(fetched) > 0 {
			issuance.events, issuance.provenComplete = fetched, !moved
		}
	}
	res, err := s.verifyCredentialHere(&drivers.DriverVerifyCredentialRequest{
		AcdcJson: c.AcdcJson, IssuerKelEvents: issuance.issuerKel,
	}, cred, issuance)
	if err != nil {
		return issuerLook{reason: issuerNoProof}
	}
	if verified, _ := res.Checks["issuer_kel"].(bool); !verified {
		// Seals in a log whose signatures were not verified say nothing.
		return issuerLook{reason: issuerNoProof}
	}
	sealed, withdrawn := sealsOfACredential(issuance.issuerKel, cred.SAID)
	if withdrawn || res.RevocationStatus == revocationRevoked {
		return issuerLook{answer: store.IssuerAnswerWithdrawn}
	}
	verdict := issuerVerdict(res.DriverVerifyCredentialResponse, true)
	switch {
	case !sealed && issuance.witnessesLevel:
		return issuerLook{missing: true, reason: issuerHasItNotYet}
	case !sealed:
		return issuerLook{unsafe: true, reason: issuerLogHasItNot}
	case verdict == issuerDuplicity:
		return issuerLook{sealed: true, unsafe: true, reason: verdict}
	case len(currentWitnessKeys(keyLogBytes(issuance.issuerKel))) == 0:
		return issuerLook{sealed: true, reason: issuerHasNoWitness}
	case !issuance.witnessesLevel:
		return issuerLook{sealed: true, reason: issuerTooFewAnswered}
	case verdict == issuerChecked:
		return issuerLook{answer: store.IssuerAnswerIssued}
	}
	return issuerLook{sealed: true, reason: verdict}
}

// sealsOfACredential is what an issuer's key log says of the credential said:
// whether it seals any event of it, and whether one after its issuance, which
// can only be its withdrawal.
func sealsOfACredential(kel []map[string]interface{}, said string) (sealed, withdrawn bool) {
	for _, raw := range keyLogBytes(kel) {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			continue
		}
		seals, _ := ev.Seals()
		for _, seal := range seals {
			if seal.Identifier == said || seal.SAID == said {
				sealed = true
			}
			if seal.Identifier == said && seal.SN > 0 && seal.SAID != "" {
				withdrawn = true
			}
		}
	}
	return sealed, withdrawn
}
