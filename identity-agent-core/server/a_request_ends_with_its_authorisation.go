package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"

	"identity-agent-core/permission"
)

// A request runs only while what let it in stands.
//
// A request arrives over time, and is run when it is whole. So whatever proves
// who is asking is asked about again once the body has arrived, in the one place
// that proves each kind of caller, for every route. A token's caller is asked
// about as the handler reads the body. A request without a body has nothing to
// wait for and is asked about once. An event stream, which goes on after it was
// let in, is held to the same questions.

// hasABody is whether r's body may still be arriving. It is asked before the
// body is read, since reading it puts another in its place.
func hasABody(r *http.Request) bool {
	return r.ContentLength != 0 || (r.Body != nil && r.Body != http.NoBody)
}

// errEndedMeanwhile is a request whose proof stopped standing while its body
// arrived. Nothing of it was carried out.
var errEndedMeanwhile = errors.New("what this request was let in under ended while it was arriving, so it was not carried out")

func endedMeanwhile(why error) error { return fmt.Errorf("%w: %w", errEndedMeanwhile, why) }

// aMachineLetIn is a machine's grant, and who owned this identity, when the
// machine was let in.
type aMachineLetIn struct {
	grant ControllerGrant
	// owners is empty where they could not be read.
	owners string
}

// theOwnerStillStands says why was is no longer an owner with that key, or nil.
func (s *CoreServer) theOwnerStillStands(was *OwnerAuthority) error {
	oa, err := s.ownerAuthorityFor(was.AID)
	if err != nil {
		return err
	}
	if oa.AID != was.AID || !isOneKey(oa.PublicKey, was.PublicKey) {
		return fmt.Errorf("the owner, or the owner's key, has changed")
	}
	return nil
}

// theMachineStillStands says why a machine no longer stands as it was let in,
// or nil. What cannot be read does not stand.
func (s *CoreServer) theMachineStillStands(was aMachineLetIn) error {
	// The key log first: bringing it level can remove this very machine.
	if err := s.theLogKeptHereIsLevel(); err != nil {
		return err
	}
	g, live, err := s.controllers().Live(was.grant.ControllerAID, time.Now().UTC())
	if err != nil {
		return err
	}
	if !live {
		return fmt.Errorf("the machine's authorisation was removed or has expired")
	}
	if !g.GrantedAt.Equal(was.grant.GrantedAt) {
		return fmt.Errorf("the machine was authorised again since")
	}
	if err := s.theGrantDoesNotStand(g); err != nil {
		return err
	}
	owners, err := s.whoOwnsThisIdentity()
	if err != nil && was.owners != "" {
		return err
	}
	if owners != was.owners {
		return fmt.Errorf("this identity's owners have changed")
	}
	return nil
}

// aTokenIsAskedAboutEvery is how long a body may be waited for before the token
// sent with it is asked about again.
var aTokenIsAskedAboutEvery = settingOf(100 * time.Millisecond)

// whileItsTokenStands is r with its body readable only while the token it
// presented still makes its caller who it was. The handler reads that
// body, so it is asked about as it is read, and must not act on one it could
// not read whole.
func (s *CoreServer) whileItsTokenStands(r *http.Request, was permission.CallerContext) *http.Request {
	if bearerFrom(r) == "" || r.Body == nil || !hasABody(r) {
		return r
	}
	again := r.WithContext(r.Context())
	again.Body = http.NoBody
	under := r.WithContext(r.Context())
	under.Body = &aBodyUnderAToken{ReadCloser: r.Body, stands: func() bool {
		now := s.resolveCaller(again)
		now.CorrelationID = was.CorrelationID // made anew each time
		return reflect.DeepEqual(now, was)
	}}
	return under
}

type aBodyUnderAToken struct {
	io.ReadCloser
	stands func() bool
	// waited is how long the body has been waited for since stands was asked.
	waited time.Duration
	ended  error
}

func (b *aBodyUnderAToken) Read(p []byte) (int, error) {
	if b.ended != nil {
		return 0, b.ended
	}
	from := time.Now()
	n, err := b.ReadCloser.Read(p)
	if b.waited += time.Since(from); b.waited >= aTokenIsAskedAboutEvery.get() {
		if !b.stands() {
			b.ended = endedMeanwhile(errors.New("the token no longer gives what it gave"))
			return 0, b.ended
		}
		b.waited = 0
	}
	return n, err
}
