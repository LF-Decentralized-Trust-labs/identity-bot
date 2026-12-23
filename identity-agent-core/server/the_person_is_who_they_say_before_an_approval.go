package server

import (
	"errors"
	"net/http"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/permission"
)

// Before this device signs a person's approval, it asks how sure it is that
// they are the person the identity belongs to, and compares the score with the
// action's minimum (permission.MayThisPersonDoThis). The question goes to the
// authentication provider that runs with this Identity Agent; how a person
// proves who they are is the provider's choice, never an action's and never a
// front end's. It is asked here in the core, so no front end can have an
// approval signed without it, or pass a score in. An ordinary request signed as
// the owner is not checked yet (ADR-094, Limits).

// reasonPersonNotAuthenticated is the reason code of an approval this device
// did not sign because the person has not been authenticated well enough, or
// recently enough. Once the provider has authenticated them, they may approve.
const reasonPersonNotAuthenticated = "person_not_authenticated"

// personNotAuthenticated is that refusal.
type personNotAuthenticated struct {
	// needs is the score the action needs.
	needs int
	why   string
}

func (e *personNotAuthenticated) Error() string {
	return "This device needs to check it is you before you approve this, so nothing was signed: " + e.why + "."
}

// howSureThisIsThePerson is the authentication of whoever is at this device.
// Until a provider is supplied it is the one stand-in every person has. Once
// one is, only its answer counts: unlike a controller's request
// (howSureWeAreItIsThem), an answer that is missing, old or failed is never
// replaced by the stand-in.
func (s *CoreServer) howSureThisIsThePerson() authprovider.Result {
	if s.personAuthenticator != nil {
		return authprovider.Of(s.personAuthenticator)
	}
	return authprovider.UntilHumanAuthenticationIsBuilt(time.Now().UTC())
}

// thePersonMayApprove is nil where the person at this device may approve act,
// or a personNotAuthenticated saying why not. aid is the identity they approve
// as.
func (s *CoreServer) thePersonMayApprove(act permission.Action, aid string) error {
	refused := func(why string) error {
		return &personNotAuthenticated{needs: act.TheScoreItNeeds(), why: why}
	}
	sure := s.howSureThisIsThePerson()
	// Read once the provider has answered, which may take as long as the person
	// does: a time before that would make a fresh answer one from the future.
	now := time.Now().UTC()
	if sure.Measured && !freshEnough(sure, now) {
		return refused("the last check of who is here is not from the last few minutes")
	}
	if ok, why := permission.MayThisPersonDoThis(act, permission.Person{AID: aid, Authenticated: sure}); !ok {
		return refused(why)
	}
	return nil
}

// writePersonNotAuthenticated answers with the refusal err is, and says
// whether it was one.
func writePersonNotAuthenticated(w http.ResponseWriter, err error) bool {
	var refused *personNotAuthenticated
	if !errors.As(err, &refused) {
		return false
	}
	jsonreply.Write(w, http.StatusForbidden, map[string]any{
		"error": refused.Error(), "reason": reasonPersonNotAuthenticated, "needs_score": refused.needs,
	})
	return true
}
