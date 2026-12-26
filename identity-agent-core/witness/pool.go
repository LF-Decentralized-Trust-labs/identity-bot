package witness

import (
	"context"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"strings"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/store"
)

// SendWitnessRequest implements outbound enrollment.
func (s *Service) SendWitnessRequest(ctx context.Context, contactAID string) error {
	c, err := s.Contacts.GetContact(contactAID)
	if err != nil || c == nil {
		return fmt.Errorf("contact not found")
	}
	if !IsContactWitnessEligible(*c) {
		return fmt.Errorf("contact ineligible")
	}
	if s.ActiveWitnessCount() >= TargetContactWitnesses {
		return fmt.Errorf("witness pool full")
	}
	covers := s.AskToCoverDelegates != nil && s.AskToCoverDelegates()
	_, err = s.sendRecordedRequest(ctx, c, covers)
	return err
}

// sendRecordedRequest records a witness request to c as pending, sends it, and
// returns the witness's immediate response. A response that declines it
// closes the request with the reason, which is what the person is shown.
func (s *Service) sendRecordedRequest(ctx context.Context, c *store.ContactRecord, covers bool) (map[string]interface{}, error) {
	// Recorded before the request goes out: the witness answers on a separate
	// connection, and an answer that arrives before the request it answers is
	// recorded is refused as one nobody asked for.
	task := store.TaskRecord{
		ID:   fmt.Sprintf("witness-req-%s-%d", c.AID, time.Now().UnixNano()),
		Type: "witness_request_sent", Status: "pending", ContactAID: c.AID,
		Detail: "Witness enrollment request sent", CreatedAt: NowRFC3339(), UpdatedAt: NowRFC3339(),
	}
	if err := s.Contacts.SaveTask(task); err != nil {
		return nil, err
	}
	out, err := s.postWitnessRequest(ctx, c, task.ID, covers)
	if err != nil {
		_ = s.completeTask(task, "failed", fmt.Sprintf("The request could not be sent: %v", err))
		return nil, err
	}
	if out["status"] == "declined" {
		reason, _ := out["reason"].(string)
		if reason == "" {
			reason = "declined"
		}
		_ = s.completeTask(task, "failed", fmt.Sprintf("Declined: %s", reason))
	}
	return out, nil
}

// postWitnessRequest sends a witness request, signed by this agent's
// identity where it can sign, and returns the witness's answer.
func (s *Service) postWitnessRequest(ctx context.Context, c *store.ContactRecord, requestID string, covers bool) (map[string]interface{}, error) {
	req := map[string]interface{}{
		"requester_aid":  s.ourAID(),
		"requester_oobi": s.ourOOBI(),
		"backend_type":   s.BackendType,
		// Whether this identity asks for the identities it delegates to be
		// witnessed too.
		"covers_delegates": covers,
		"request_id":       requestID,
	}
	if s.SignAsRequester != nil {
		// To the nanosecond: a witness acts only on a stamp newer than the
		// last, and two requests in one second are not a replay.
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		if sig, err := s.SignAsRequester(RequestStatement(s.ourAID(), c.AID, s.ourOOBI(), s.BackendType, requestID, covers, stamp)); err == nil {
			req["stamp"], req["signature"] = stamp, sig
		}
	}
	body, _ := json.Marshal(req)
	// A local address is allowed only where the owner recorded it: one a
	// stranger's request left behind is not called until the owner accepts.
	ctx = s.ownersLocalAllowedFor(ctx, *c, c.OobiURL)
	return s.PostEvent(ctx, witnessRequestURL(c.OobiURL), body)
}

// AskToCoverDelegatesOf asks each of these witnesses, by the ordinary signed
// request, to witness the identities this one delegates too, and returns the
// ones that declined, with their reasons. A witness reached as a bootstrap
// service has no agreement to change and is not asked.
func (s *Service) AskToCoverDelegatesOf(ctx context.Context, designated []string) map[string]string {
	declined := map[string]string{}
	known := s.designatedTargets(designated)
	for _, key := range designated {
		w, ok := known[key]
		if !ok || w.Commercial {
			continue
		}
		c, _ := s.Contacts.GetContact(w.AID)
		if c == nil {
			declined[key] = "no contact to ask"
			continue
		}
		out, err := s.sendRecordedRequest(ctx, c, true)
		if err != nil {
			declined[key] = keri.ShortReason(err.Error())
			continue
		}
		switch {
		case out["status"] != "accepted":
			reason, _ := out["reason"].(string)
			if reason == "" {
				reason = "declined"
			}
			declined[key] = keri.ShortReason(reason)
		case out["covers_delegates"] != true:
			declined[key] = "agreed to witness this identity, but not the identities it delegates"
		}
	}
	return declined
}

func (s *Service) ourAID() string {
	if s.OurAID != nil {
		return s.OurAID()
	}
	return ""
}

func (s *Service) ourOOBI() string {
	if s.OurOOBI != nil {
		return s.OurOOBI()
	}
	return ""
}

// HandleInboundRequest is deprecated; use EvaluateInboundRequest / ProcessInboundRequest.
func (s *Service) HandleInboundRequest(reqAID, reqOOBI, reqBackend string) (bool, string) {
	return s.EvaluateInboundRequest(WitnessRequest{
		RequesterAID: reqAID, RequesterOOBI: reqOOBI, BackendType: reqBackend,
	})
}

func witnessRequestURL(oobi string) string {
	base := oobi
	if idx := strings.Index(oobi, "/public/oobi/"); idx != -1 {
		base = oobi[:idx]
	}
	return strings.TrimRight(base, "/") + "/api/witness/request"
}

// Identity is the identity this agent answers witness requests as, which a
// requester names in what it signs.
func (s *Service) Identity() string { return s.ourAID() }

func hostOf(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
