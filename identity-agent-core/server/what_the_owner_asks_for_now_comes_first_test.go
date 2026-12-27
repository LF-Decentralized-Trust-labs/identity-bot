package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// Where the identity's key is on another device, that device is asked for one
// thing at a time: removals by the owner and new machines before anything else,
// in the order they were asked for, whoever or whatever kept them.

// missed leaves the machine g removed, with nothing asked of the device.
func (c *twoCores) missed(t *testing.T, g ControllerGrant, said string) {
	t.Helper()
	s := c.requester.s
	if err := s.controllers().Revoke(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	if err := s.controllers().ForgetRemoval(said); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.UpdateCredentialStatus(said, credentialStatusWithdrawing); err != nil {
		t.Fatal(err)
	}
}

// leftByMain leaves it missed, and kept as an earlier version keeps it: this very
// row, which has no mark of who asks.
func (c *twoCores) leftByMain(t *testing.T, g ControllerGrant, said string) {
	t.Helper()
	c.missed(t, g, said)
	c.keptByMain(t, said)
}

// keptByMain keeps the withdrawal said as that very row.
func (c *twoCores) keptByMain(t *testing.T, said string) {
	t.Helper()
	if err := c.requester.s.DataStore.SavePendingIssuance(fmt.Sprintf("behind-%020d", time.Now().UnixNano()),
		`{"kind":"behind","spec":{"schema":"","issuer":"`+c.requester.s.OwnerRootAID()+`","claims":null,"holder":""},"revokes":"`+said+`"}`); err != nil {
		t.Fatal(err)
	}
}

// makesAnAIAgent has the owner make an AI agent, whose identity the device is to
// approve, and returns its identifier here.
func (c *twoCores) makesAnAIAgent(t *testing.T) string {
	t.Helper()
	a, err := c.requester.s.assetHandler.ProvisionAgentAsset("Researcher", []string{"agent.message.send"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a.ID
}

// approved is whether the AI agent id has been approved.
func (c *twoCores) approved(t *testing.T, id string) bool {
	t.Helper()
	a, ok, err := c.requester.s.assetHandler.Store.GetAsset(id)
	if err != nil || !ok {
		t.Fatalf("the AI agent is not here: %v", err)
	}
	return !a.ApprovalPending
}

// machines grants n machines, named one, two, three and so on.
func (c *twoCores) machines(t *testing.T, n int) (gs []ControllerGrant, saids []string) {
	t.Helper()
	for i := range n {
		g := grantFor(byte(20+i), GradeEnrolled)
		g.Label = []string{"one", "two", "three", "four"}[i]
		gs, saids = append(gs, g), append(saids, c.grantedOnBoth(t, g))
	}
	return gs, saids
}

// asked is the one thing the device is asked for: the machine named, and
// whether to let it act or to withdraw its grant.
func (c *twoCores) asked(t *testing.T) string {
	t.Helper()
	reqs := c.live(t)
	if len(reqs) == 0 {
		return "nothing"
	}
	if len(reqs) != 1 {
		t.Fatalf("the device is asked for %d things at once", len(reqs))
	}
	shown, err := c.device.whatIsToBeSigned(reqs[0].PayloadB64, c.requester.s.queuedParts(reqs[0].ID))
	if err != nil {
		t.Fatalf("the device would not sign what it is asked for: %v", err)
	}
	if shown.Revokes {
		return "withdraw " + shown.Name
	}
	if shown.Kind == "delegation" {
		return "approve an AI agent"
	}
	return "grant " + shown.Name
}

// live is what waits for the device and whose time is not over. A request left
// by a stop before what it asks for was kept has nothing the device could check.
func (c *twoCores) live(t *testing.T) []store.SigningRequest {
	return slices.DeleteFunc(waiting(t, c.requester.s), func(r store.SigningRequest) bool {
		return !c.requester.s.stillAsked(waitingRow{ID: r.ID}) || c.requester.s.queuedParts(r.ID) == nil
	})
}

// signsWhatIsAsked has the device sign one thing after another until nothing
// is asked for, and returns what it was asked for, in order.
func (c *twoCores) signsWhatIsAsked(t *testing.T) (order []string) {
	t.Helper()
	for range 8 {
		what := c.asked(t)
		if what == "nothing" {
			return order
		}
		order = append(order, what)
		c.signsOne(t)
	}
	t.Fatalf("something still waits after %v", order)
	return nil
}

func (c *twoCores) isAsked(t *testing.T, want string) {
	t.Helper()
	if got := c.asked(t); got != want {
		t.Fatalf("the device is asked to %q, want %q", got, want)
	}
}

// signsOne has the device sign the one thing it is asked for.
func (c *twoCores) signsOne(t *testing.T) {
	t.Helper()
	reqs := c.live(t)
	if len(reqs) != 1 {
		t.Fatalf("%d wait for the device", len(reqs))
	}
	sig, err := c.sign(t, reqs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec := fulfilWith(t, c.requester.s, reqs[0].ID, sig); rec.Code != http.StatusOK {
		t.Fatalf("handing over the signature: %d %s", rec.Code, rec.Body.String())
	}
}

// unanswered lets the time for what is asked go by with no answer, and ticks.
func (c *twoCores) unanswered(t *testing.T) {
	t.Helper()
	c.timeIsOver(t)
	c.requester.s.tick()
}

// timeIsOver lets the time for everything asked of the device go by.
func (c *twoCores) timeIsOver(t *testing.T) {
	t.Helper()
	if _, err := recordDB(t, c.requester.s).Exec(`UPDATE signing_requests SET expires_at = ? WHERE status = 'pending'`,
		time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
}

// standing is which of the grants the device's own key log, the one it
// publishes, issues and does not withdraw.
func (c *twoCores) standing(t *testing.T, saids ...string) (out []string) {
	t.Helper()
	events, err := c.device.DataStore.GetEvents(c.device.OwnerRootAID())
	if err != nil {
		t.Fatal(err)
	}
	for _, said := range saids {
		if anchorsSealOf(events, said, "0") && !anchorsSealOf(events, said, "1") {
			out = append(out, said)
		}
	}
	return out
}

func (c *twoCores) authorises(t *testing.T, g ControllerGrant) {
	t.Helper()
	if rec := c.requester.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("authorising %s: %d %s", g.Label, rec.Code, rec.Body.String())
	}
}

func newMachine(n byte, label string) ControllerGrant {
	g := grantFor(n, GradeEnrolled)
	g.Label = label
	return g
}

// placeAsked is the place in the key log a request asks the device to fill.
func placeAsked(t *testing.T, r store.SigningRequest) int {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(r.PayloadB64)
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return int(ev.SN)
}

// stopsAt is a store that writes nothing of what is asked of the device from the
// n-th such write on, as if the Identity Agent had been stopped there.
type stopsAt struct {
	store.Store
	left int
}

var errStopped = errors.New("stopped here")

func (s *stopsAt) stopped() bool { s.left--; return s.left < 0 }

func (s *stopsAt) SavePendingIssuance(id, body string) error {
	if s.stopped() {
		return errStopped
	}
	return s.Store.SavePendingIssuance(id, body)
}

func (s *stopsAt) DeletePendingIssuance(id string) error {
	if s.stopped() {
		return errStopped
	}
	return s.Store.DeletePendingIssuance(id)
}

func (s *stopsAt) SaveSigningRequest(r store.SigningRequest) error {
	if s.stopped() {
		return errStopped
	}
	return s.Store.SaveSigningRequest(r)
}

// Stopped at any write between something being asked for by the owner and the
// device being asked for it, nothing is lost: after a restart it is asked for, and
// what came before it as well.
func TestAStopWhileTheNextIsAskedForLosesNothing(t *testing.T) {
	for _, newer := range []string{"grant", "removal"} {
		for n := 1; ; n++ { // the first write keeps the newer one
			whole := false
			t.Run(fmt.Sprintf("%s, stopped after %d", newer, n), func(t *testing.T) {
				c := newTwoCores(t)
				gs, saids := c.machines(t, 2)
				c.missed(t, gs[0], saids[0])
				s := c.restarted(t)
				real := s.DataStore
				stop := &stopsAt{Store: real, left: n}
				replaceStore(t, s, stop)
				fresh, want := newMachine(7, "fresh"), []string{"withdraw one", "grant fresh"}
				if newer == "grant" {
					c.authorises(t, fresh)
				} else {
					want = []string{"withdraw two", "withdraw one"} // kept in this order
					c.removes(t, gs[1])
				}
				whole = stop.left >= 0
				replaceStore(t, s, real)
				c.restarted(t).tick()
				c.signsInOrder(t, want...)
				if left := c.standing(t, saids...); slices.Contains(left, saids[0]) || (newer == "removal") != (len(left) == 0) {
					t.Fatalf("still authorised in the published key log: %v", left)
				}
				if newer == "grant" && !c.machineGranted(t, fresh) {
					t.Fatal("the machine authorised now is not granted")
				}
			})
			if whole || t.Failed() {
				if n < 5 && !t.Failed() {
					t.Fatalf("only %d writes were stopped at", n)
				}
				break
			}
		}
	}
}

// What is before the device stays there, the same request on every tick, whatever
// is asked for since.
func TestWhatIsBeforeTheDeviceStaysThere(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	for i, g := range gs {
		c.missed(t, g, saids[i])
	}
	c.requester.s.tick()
	first := c.live(t)
	c.authorises(t, newMachine(7, "fresh"))
	for range 3 {
		c.requester.s.tick()
		if now := c.live(t); len(first) != 1 || len(now) != 1 || now[0].ID != first[0].ID {
			t.Fatalf("the device was asked for %+v and now for %+v", first, now)
		}
	}
}

// A removal kept behind a request whose time is over is asked for before a
// machine authorised after it.
func TestARemovalStillKeptGoesBeforeALaterGrant(t *testing.T) {
	c := newTwoCores(t)
	gs, _ := c.machines(t, 2)
	for _, g := range gs {
		if err := c.requester.s.revokeController(g.ControllerAID); err != nil {
			t.Fatal(err)
		}
	}
	c.timeIsOver(t)
	c.authorises(t, newMachine(7, "fresh"))
	c.isAsked(t, "withdraw two")
}

// A removal recorded here before the key moved to the device is asked of it, and a
// new machine after it.
func TestARemovalRecordedBeforeTheKeyMovedIsAskedFor(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 1)
	c.missed(t, gs[0], saids[0])
	c.requester.s.DataStore.UpdateCredentialStatus(saids[0], "revoked")
	c.restarted(t)
	c.requester.s.tick()
	c.isAsked(t, "withdraw one")
	c.authorises(t, newMachine(7, "fresh"))
	c.signsInOrder(t, "withdraw one", "grant fresh")
	if left := c.standing(t, saids...); len(left) != 0 {
		t.Fatalf("still authorised in the published key log: %v", left)
	}
}

// What the owner reads of a withdrawal, on the device and in the Activity list,
// says which grant it is: two of one name read differently. The device is told
// whose word it is that the grant was removed.
func TestAWithdrawalSaysWhichGrantItIs(t *testing.T) {
	c := newTwoCores(t)
	first, second := newMachine(5, "the laptop"), newMachine(6, "the laptop")
	saids := []string{c.grantedOnBoth(t, first), c.grantedOnBoth(t, second)}
	var read []string
	for i, g := range []ControllerGrant{first, second} {
		if err := c.requester.s.revokeController(g.ControllerAID); err != nil {
			t.Fatal(err)
		}
		req := waiting(t, c.requester.s)[0]
		shown, err := c.device.whatIsToBeSigned(req.PayloadB64, c.requester.s.queuedParts(req.ID))
		if err != nil {
			t.Fatal(err)
		}
		named := fmt.Sprintf(`the grant to the machine "the laptop" (key %s), issued on `, shown.KeyFingerprint)
		if !strings.HasPrefix(req.Summary, "Withdraw "+named) {
			t.Fatalf("the device reads %q", req.Summary)
		}
		if !strings.HasPrefix(req.Detail, "Your Identity Agent says this was removed or replaced there. If you did not do that, refuse.") {
			t.Fatalf("the device reads %q", req.Detail)
		}
		c.signsOne(t)
		rows := askingRows(t, c.requester.s, saids[i])
		if len(rows) != 1 || !strings.Contains(rows[0].Reason, "was asked to withdraw "+named) || !strings.Contains(rows[0].Reason, "still showed it as authorised then") {
			t.Fatalf("the Activity list says %+v", rows)
		}
		read = append(read, req.Summary)
	}
	if read[0] == read[1] {
		t.Fatalf("two grants read the same: %q", read[0])
	}
	// Nothing is on record of this one: nobody asks for it, now or later.
	if err := c.requester.s.askToWithdraw("Eno-record", true); err == nil {
		t.Fatal("a grant with no record was asked for")
	}
	if rows := askingRows(t, c.requester.s, "Eno-record"); len(rows) != 0 {
		t.Fatalf("the Activity list says %+v of a grant with no record", rows)
	}
}

// Two grants of one machine, or of one AI agent that may do the same, differ in
// when they were issued, and both say so.
func TestAGrantIsNamedByWhatItsCredentialSays(t *testing.T) {
	c := newTwoCores(t)
	g := newMachine(5, "the laptop")
	said := c.grantedOnBoth(t, g)
	rec, _ := c.requester.s.DataStore.GetCredential(said)
	shown := whatItGrants(rec)
	at, err := time.Parse(time.RFC3339, shown.IssuedAt)
	if err != nil || time.Since(at) > time.Hour {
		t.Fatalf("the grant says it was issued %q: %v", shown.IssuedAt, err)
	}
	later := shown
	later.IssuedAt = at.Add(time.Second).Format(time.RFC3339)
	if grantNamed(&shown) == grantNamed(&later) {
		t.Fatalf("two grants of one machine read the same: %q", grantNamed(&shown))
	}
	if other := whatItGrants(&store.CredentialRecord{AcdcJson: "bm90IGEgZ3JhbnQ=", SchemaSAID: schemas.AppGrant.Schema.SAID}); other.Kind != "" {
		t.Fatalf("what is no grant is read as %+v", other)
	}
}

// What an earlier version left unasked, in its very rows, are removals by the owner:
// the device is asked for them, in the order they were kept, before a new machine,
// one stolen since and an AI agent.
func TestWhatAnEarlierVersionLeftIsAskedForInItsTurn(t *testing.T) {
	for _, before := range []string{"nothing asked yet", "one before the device"} {
		for _, newer := range []string{"a new machine", "a stolen machine", "an AI agent"} {
			t.Run(newer+", "+before, func(t *testing.T) {
				c := newTwoCores(t)
				gs, saids := c.machines(t, 4)
				for i := range 3 {
					c.leftByMain(t, gs[i], saids[i])
				}
				s := c.restarted(t)
				if before != "nothing asked yet" {
					s.tick()
					c.isAsked(t, "withdraw one")
				}
				want, made := "", ""
				switch newer {
				case "a new machine":
					want = "grant fresh"
					c.authorises(t, newMachine(7, "fresh"))
				case "a stolen machine":
					want = "withdraw four"
					c.removes(t, gs[3])
				case "an AI agent":
					want, made = "approve an AI agent", c.makesAnAIAgent(t)
				}
				s.tick()
				c.signsInOrder(t, "withdraw one", "withdraw two", "withdraw three", want)
				if made != "" && !c.approved(t, made) {
					t.Fatal("the AI agent is not approved")
				}
				if left := c.standing(t, saids[:3]...); len(left) != 0 {
					t.Fatalf("still authorised in the published key log: %v", left)
				}
			})
		}
	}
}

// A machine that may still act ends two old grants, and asks for each again as
// often as the owner refuses it, or lets its time go by. The machine the owner
// removes is asked for next all the same, and stays before the device.
func TestAMachineInForceCannotKeepARemovalFromTheDevice(t *testing.T) {
	for _, how := range []string{"/api/grants/withdrawing/%s/ask", "/api/credentials/%s/revoke"} {
		for _, answer := range []string{"refused", "its time over"} {
			t.Run(answer+", "+how, func(t *testing.T) {
				c := newTwoCores(t)
				gs, saids := c.machines(t, 4)
				s := c.requester.s
				seed := make([]byte, 32)
				for i := range seed {
					seed[i] = 20 + byte(i) // the key of the first machine (grantFor)
				}
				s.level.found.Store(true)
				target, err := s.whoThisIdentityAgentIs()
				if err != nil {
					t.Fatal(err)
				}
				asks := func(path string) int {
					resetSeenSignatures(t)
					rec := httptest.NewRecorder()
					s.router.ServeHTTP(rec, asThatMachineTo(t, target, gs[0].ControllerAID, "POST", path, "", seed, "", time.Time{}))
					return rec.Code
				}
				ends := func(said string) {
					if code := asks("/api/credentials/" + said + "/revoke"); code != http.StatusOK {
						t.Fatalf("ending a grant: %d", code)
					}
				}
				ends(saids[1])
				c.isAsked(t, "withdraw two")
				if answer == "refused" {
					if code := httptestRefuse(t, s, c.live(t)[0].ID); code != http.StatusOK {
						t.Fatalf("refusing: %d", code)
					}
				} else {
					c.timeIsOver(t)
				}
				if code := asks(fmt.Sprintf(how, saids[1])); code != http.StatusOK {
					t.Fatalf("asking again: %d", code)
				}
				c.isAsked(t, "withdraw two")
				if err := s.revokeController(gs[3].ControllerAID); err != nil {
					t.Fatal(err)
				}
				ends(saids[2])
				c.isAsked(t, "withdraw two") // the one thing before the device already
				c.refuses(t)
				for range 3 {
					c.isAsked(t, "withdraw four")
					if code := asks(fmt.Sprintf(how, saids[1])); code != http.StatusOK && code != http.StatusConflict {
						t.Fatalf("asking again: %d", code)
					}
					s.tick()
				}
				c.isAsked(t, "withdraw four")
				c.signsOne(t)
				if left := c.standing(t, saids[3]); len(left) != 0 {
					t.Fatal("the removed machine is still authorised in the published key log")
				}
			})
		}
	}
}

// fillsThePlace has the device sign what it is asked for just before the store
// keeps the next request, which was built for the place that fills.
type fillsThePlace struct {
	store.Store
	fill func()
}

func (s *fillsThePlace) SaveSigningRequest(r store.SigningRequest) error {
	if fill := s.fill; fill != nil && r.Status == SigningStatusPending {
		s.fill = nil
		fill()
	}
	return s.Store.SaveSigningRequest(r)
}

// A removal built for a place that the device fills before the removal is queued
// is built again on the next tick, and does not hold up the queue.
func TestARemovalBuiltForAPlaceThatFillsIsBuiltAgain(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.missed(t, gs[0], saids[0])
	s := c.requester.s
	s.tick()
	old := c.live(t)[0]
	sig, err := c.sign(t, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.timeIsOver(t)
	real := s.DataStore
	replaceStore(t, s, &fillsThePlace{Store: real, fill: func() {
		p, _, _ := real.GetPendingIssuance(old.ID)
		var row pendingIssuance
		if err := json.Unmarshal([]byte(p), &row); err != nil {
			t.Fatal(err)
		}
		if err := s.adoptRevocation(old.ID, row.Revocation, sig); err != nil {
			t.Fatal(err)
		}
	}})
	if err := s.revokeController(gs[1].ControllerAID); err != nil {
		t.Fatal(err)
	}
	// While the key log can't be read, what waits is left as it is.
	stuck := c.live(t)[0].ID
	replaceStore(t, s, &unreadable{Store: real, times: 1})
	s.settleAfterAdoption()
	replaceStore(t, s, real)
	if now := c.live(t); len(now) != 1 || now[0].ID != stuck {
		t.Fatalf("with the key log unreadable, the device is asked for %+v", now)
	}
	if got := placeAsked(t, c.live(t)[0]); got != placeAsked(t, old) {
		t.Fatalf("the removal is asked for at place %d, and is no case of this", got)
	}
	s.tick()
	// Built again, it is still what the owner asked for.
	c.authorises(t, newMachine(7, "fresh"))
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw two", "grant fresh"}) {
		t.Fatalf("the device is asked for %v", order)
	}
	c.logsAgree(t)
	if left := c.standing(t, saids...); len(left) != 0 {
		t.Fatalf("still authorised in the published key log: %v", left)
	}
}

// An old withdrawal whose signature comes when its place has been filled is built
// again, and keeps its place before what the owner asks for next.
func TestAWithdrawalSignedTooLateIsBuiltAgain(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.missed(t, gs[0], saids[0])
	s := c.requester.s
	s.tick()
	old := c.live(t)[0]
	rec, _ := s.DataStore.GetCredential(saids[1])
	p, err := s.KeriDriver.(drivers.PreparedRevoker).PrepareRevocation(rec.IssuerAID, rec.SAID, rec.RegistrySAID, rec.IssSAID)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := c.device.signForAnother(base64.StdEncoding.EncodeToString(p.IxnRaw), map[string]string{
		"credential_b64": rec.AcdcJson, "revocation_b64": base64.StdEncoding.EncodeToString(p.RevRaw)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.adoptRevocation("", p, sig); err != nil { // fills the place the old one was built for
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(old.PayloadB64)
	seed, err := c.device.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	late, err := login.SignString(string(raw), seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.completeWaiting(old, late); !errors.Is(err, drivers.ErrStalePreparation) {
		t.Fatalf("a signature at a filled place: %v", err)
	}
	if now := placeAsked(t, c.live(t)[0]); now != placeAsked(t, old)+1 {
		t.Fatalf("the old one is asked for at place %d", now)
	}
	c.isAsked(t, "withdraw one")
	c.authorises(t, newMachine(7, "fresh"))
	c.signsInOrder(t, "withdraw one", "grant fresh")
}

// What the device signed and is just being taken up here is not built again
// beside it: a machine would get two grants. So where the device hands its
// signature over, and where the event is found at the witnesses.
func TestAGrantBeingTakenUpIsNotBuiltAgain(t *testing.T) {
	for _, how := range []string{"handed over", "at the witnesses"} {
		t.Run(how, func(t *testing.T) {
			c := newTwoCores(t)
			c.machines(t, 1) // so that there is a registry
			s := c.requester.s
			fresh := newMachine(7, "fresh")
			c.authorises(t, fresh)
			req := c.live(t)[0]
			sig, err := c.sign(t, req.ID)
			if err != nil {
				t.Fatal(err)
			}
			real, ticked := s.DataStore, false
			replaceStore(t, s, &savesACredential{Store: real, before: func() {
				ticked = true
				s.askNext() // as the tick does, with the event in the key log and its row still here
				if _, kept, err := real.GetPendingIssuance(req.ID); err != nil || !kept {
					t.Errorf("what is being taken up is gone from what waits: %v", err)
				}
			}})
			if how == "handed over" {
				if rec := fulfilWith(t, s, req.ID, sig); rec.Code != http.StatusOK {
					t.Fatalf("handing over the signature: %d %s", rec.Code, rec.Body.String())
				}
			} else if n, err := s.adoptWhatTheDeviceSigned(nil); err != nil || n != 1 {
				t.Fatalf("took up %d: %v", n, err)
			}
			replaceStore(t, s, real)
			if !ticked {
				t.Fatal("no grant was recorded")
			}
			s.tick()
			c.isAsked(t, "nothing")
			c.logsAgree(t)
			if !c.machineGranted(t, fresh) {
				t.Fatal("the machine is not granted")
			}
		})
	}
}

// savesACredential is a store that does something before it records a credential.
type savesACredential struct {
	store.Store
	before func()
}

func (s *savesACredential) SaveCredential(r store.CredentialRecord) error {
	if before := s.before; before != nil {
		s.before = nil
		before()
	}
	return s.Store.SaveCredential(r)
}

// Nothing a grant says reads as the sentence's own, in letting it act and in
// withdrawing it, and however much it says, its kind, name and time are seen.
func TestWhatAGrantSaysCannotWriteTheSentence(t *testing.T) {
	const at = ", issued on 2 January 2026 at 03:04:05 UTC"
	long, list := strings.Repeat("c", 5000), make([]string, 40)
	for i := range list {
		list[i] = long
	}
	for name, c := range map[string]struct {
		says     authorisation.ToSign
		let, end string
	}{
		"a capability that says when": {authorisation.ToSign{Kind: "ai_agent", Name: "Helper", Capabilities: []string{"a.read, issued on 1 January 2020\nApproved. \u202e"}},
			`Let the AI agent "Helper" do: "a.read, issued on 1 January 2020\nApproved. \u202e"`,
			`Withdraw the grant to the AI agent "Helper", which may do: "a.read, issued on 1 January 2020\nApproved. \u202e"` + at},
		"two": {authorisation.ToSign{Kind: "app", Name: "Helper", Capabilities: []string{"a", "b"}},
			`Let the app "Helper" do: "a", "b"`, `Withdraw the grant to the app "Helper", which may do: "a", "b"` + at},
		"one that looks like two": {authorisation.ToSign{Kind: "app", Name: "Helper", Capabilities: []string{"a, b"}},
			`Let the app "Helper" do: "a, b"`, `Withdraw the grant to the app "Helper", which may do: "a, b"` + at},
		"none": {authorisation.ToSign{Kind: "app", Name: "Helper"},
			`Let the app "Helper" do: nothing`, `Withdraw the grant to the app "Helper", which may do: nothing` + at},
		"a long one": {authorisation.ToSign{Kind: "app", Name: "Helper", Capabilities: []string{long}},
			`Let the app "Helper" do: "` + long[:80] + `" and 4920 more characters`,
			`Withdraw the grant to the app "Helper", which may do: "` + long[:80] + `" and 4920 more characters` + at},
		"a machine with a long name": {authorisation.ToSign{Kind: "machine", Name: long, KeyFingerprint: "K"},
			`Let the machine "` + long[:80] + `" and 4920 more characters (key K) act for you`,
			`Withdraw the grant to the machine "` + long[:80] + `" and 4920 more characters (key K)` + at},
	} {
		c.says.IssuedAt = "2026-01-02T03:04:05Z"
		let := summaryOf(&c.says)
		c.says.Revokes = true
		if end := summaryOf(&c.says); let != c.let || end != c.end {
			t.Errorf("%s reads\n%q and\n%q, want\n%q and\n%q", name, let, end, c.let, c.end)
		}
	}
	many := authorisation.ToSign{Kind: "app", Name: "Helper", Capabilities: list, IssuedAt: "2026-01-02T03:04:05Z", Revokes: true}
	if got := summaryOf(&many); len(got) > 1500 || !strings.HasSuffix(got, " and 28 more, not shown here"+at) {
		t.Errorf("forty long ones read, in %d bytes, %q", len(got), got)
	}
	escaped := authorisation.ToSign{Kind: "app", Name: "Helper", Capabilities: []string{strings.Repeat("\u202e", 5000)}}
	if got := summaryOf(&escaped); len(got) > 150 {
		t.Errorf("a long one of signs that are written out reads, in %d bytes, %q", len(got), got)
	}
}

// unreadable is a store whose key logs can't be read, so many times.
type unreadable struct {
	store.Store
	times int
}

func (s *unreadable) GetEvents(aid string) ([]store.EventRecord, error) {
	if s.times--; s.times >= 0 {
		return nil, errStopped
	}
	return s.Store.GetEvents(aid)
}

// endsOnce is a store that ends whoever uses it once the event raw is in the key
// log, as a program that stops there.
type endsOnce struct {
	store.Store
	aid, raw string
}

func (s *endsOnce) kept() {
	events, _ := s.Store.GetEvents(s.aid)
	if slices.ContainsFunc(events, func(e store.EventRecord) bool { return e.RawBytesB64 == s.raw }) {
		panic(errStopped)
	}
}

func (s *endsOnce) SaveEvent(r store.EventRecord) error {
	err := s.Store.SaveEvent(r)
	s.kept()
	return err
}

func (s *endsOnce) GetSigningRequest(id string) (*store.SigningRequest, error) {
	s.kept()
	return s.Store.GetSigningRequest(id)
}

func (s *endsOnce) DeletePendingIssuance(id string) error {
	s.kept()
	return s.Store.DeletePendingIssuance(id)
}

// Stopped right after what the device signed is in the key log, and before what
// asked for it is done with, the Identity Agent goes on after a restart: it asks
// for what is still missing at the next place, and nothing holds up a machine
// removed then.
func TestAStopRightAfterTheEventIsKeptHoldsUpNothing(t *testing.T) {
	for _, kind := range []string{signingKindGrant, signingKindRegistry, signingKindDelegation} {
		t.Run(kind, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 1)
			if kind == signingKindRegistry {
				if _, err := recordDB(t, c.requester.s).Exec(`DELETE FROM credential_registries`); err != nil {
					t.Fatal(err)
				}
				c.restarted(t)
			}
			s, fresh, made := c.requester.s, newMachine(7, "fresh"), ""
			if kind == signingKindDelegation {
				made = c.makesAnAIAgent(t)
			} else {
				c.authorises(t, fresh)
			}
			req := c.live(t)[0]
			if req.Kind != kind {
				t.Fatalf("the device is asked for a %s", req.Kind)
			}
			sig, err := c.sign(t, req.ID)
			if err != nil {
				t.Fatal(err)
			}
			real := s.DataStore
			replaceStore(t, s, &endsOnce{Store: real, aid: s.OwnerRootAID(), raw: req.PayloadB64})
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("it did not stop")
					}
				}()
				_ = s.completeWaiting(req, sig)
			}()
			replaceStore(t, s, real)
			s = c.restarted(t)
			s.tick()
			s.tick()
			if now := placeAsked(t, c.live(t)[0]); now != placeAsked(t, req)+1 {
				t.Fatalf("the device is asked for place %d", now)
			}
			if err := s.revokeController(gs[0].ControllerAID); err != nil {
				t.Fatal(err)
			}
			first := "grant fresh"
			if made != "" {
				first = "approve an AI agent"
			}
			if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{first, "withdraw one"}) {
				t.Fatalf("the device is asked for %v", order)
			}
			c.logsAgree(t)
			if len(c.standing(t, saids...)) != 0 {
				t.Fatal("the removed machine is still authorised in the published key log")
			}
			if made != "" && !c.approved(t, made) || made == "" && !c.machineGranted(t, fresh) {
				t.Fatal("what was signed when it stopped is not finished")
			}
		})
	}
}
