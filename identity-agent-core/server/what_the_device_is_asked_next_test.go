package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// aQueue is two cores with something of every kind to ask the device for: two
// AI agents whose grants can be changed, and machines whose grants can end.
type aQueue struct {
	*twoCores
	agents []*asset.Asset
	gs     []ControllerGrant
	saids  []string
}

func newQueue(t *testing.T) *aQueue {
	t.Helper()
	device := newControllerWorld(t).s
	q := &aQueue{}
	for _, name := range []string{"Helper 0", "Helper 1"} {
		a, err := device.assetHandler.ProvisionAgentAsset(name, []string{"system.info.read"}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := device.issueCapabilityGrant(a, coretypes.Authority{}); err != nil {
			t.Fatal(err)
		}
		q.agents = append(q.agents, a)
	}
	q.twoCores = twoCoresOf(t, device)
	q.gs, q.saids = q.machines(t, 4)
	return q
}

// changesTheGrant has the owner give the AI agent i more, which needs a new grant.
func (q *aQueue) changesTheGrant(t *testing.T, i int) {
	t.Helper()
	more, by := theOwnerAsksForMore(t, q.device, *q.agents[i])
	if _, err := q.requester.s.issueCapabilityGrant(more, by); !errors.Is(err, errKeyElsewhere) {
		t.Fatal(err)
	}
	q.agents[i] = more
}

// keeps keeps the withdrawal said, without a mark, and asks for what is next.
func (q *aQueue) keeps(t *testing.T, g ControllerGrant, said string) {
	t.Helper()
	q.missed(t, g, said)
	s := q.requester.s
	if err := s.keepToAsk(pendingIssuance{Spec: grantSpec{Issuer: s.OwnerRootAID()}, Revokes: said}, ""); err != nil {
		t.Fatal(err)
	}
	s.askNext()
}

func anyoneIssues(t *testing.T) {
	still := GrantKind{StillWhatItGrants: func(*CoreServer, *authorisation.ToSign) error { return nil }}
	onlyAddons(t, Addon{Name: "test assets", GrantKinds: map[*schemas.AssetGrant]GrantKind{schemas.AIAgentGrant: still, schemas.AppGrant: still}})
}

// Every pair of kinds, this one and that one: which the device is asked for first,
// where this one is before the device and that one comes, and where both are kept
// behind something else; and both are asked for in the end, one at a time.
func TestWhichOfTwoTheDeviceIsAskedForFirst(t *testing.T) {
	anyoneIssues(t)
	kinds := []struct {
		name  string
		group int // the order the device is to be asked in
		comes func(t *testing.T, q *aQueue, i int) string
	}{
		{"a removal", 1, func(t *testing.T, q *aQueue, i int) string {
			q.removes(t, q.gs[i])
			return "withdraw " + q.gs[i].Label
		}},
		{"a removal that was missed", 1, func(t *testing.T, q *aQueue, i int) string {
			q.keeps(t, q.gs[i], q.saids[i])
			return "withdraw " + q.gs[i].Label
		}},
		{"a new machine", 2, func(t *testing.T, q *aQueue, i int) string {
			g := newMachine(byte(7+i), fmt.Sprintf("fresh %d", i))
			q.authorises(t, g)
			return "grant " + g.Label
		}},
		{"an approval", 3, func(t *testing.T, q *aQueue, i int) string {
			if _, err := q.requester.s.assetHandler.ProvisionAgentAsset(fmt.Sprint("Researcher ", i), []string{"agent.message.send"}, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			return "approve an AI agent"
		}},
		{"an AI agent's grant", 3, func(t *testing.T, q *aQueue, i int) string {
			q.changesTheGrant(t, i)
			return fmt.Sprintf("grant Helper %d", i)
		}},
		{"a grant a machine ends", 3, func(t *testing.T, q *aQueue, i int) string {
			q.endsAGrant(t, q.gs[3], 23, q.saids[i])
			return "withdraw " + q.gs[i].Label
		}},
	}
	for _, this := range kinds {
		for _, that := range kinds {
			for _, how := range []string{"this one before the device", "both kept"} {
				t.Run(this.name+", then "+that.name+", "+how, func(t *testing.T) {
					q := newQueue(t)
					want := []string{}
					if how == "both kept" {
						q.removes(t, q.gs[2])
						want = append(want, "withdraw three") // before the device already, and stays
					}
					first := this.comes(t, q, 0)
					if how != "both kept" {
						q.isAsked(t, first)
					}
					second := that.comes(t, q, 1)
					if how == "both kept" && that.group < this.group {
						first, second = second, first
					}
					order := q.signsWhatIsAsked(t)
					// An AI agent's grant that was replaced is withdrawn as well.
					order = slices.DeleteFunc(order, func(w string) bool { return strings.HasPrefix(w, "withdraw Helper") })
					if want = append(want, first, second); !slices.Equal(order, want) {
						t.Fatalf("the device is asked for %v, want %v", order, want)
					}
					q.logsAgree(t)
					if n := len(q.requester.s.waitingRows()); n != 0 {
						t.Fatalf("%d are still kept", n)
					}
				})
			}
		}
	}
}

// aMachineAsks is the machine g, whose key is made from n, asking for something.
func (c *twoCores) aMachineAsks(t *testing.T, g ControllerGrant, n byte, path, body string) int {
	t.Helper()
	resetSeenSignatures(t)
	s := c.requester.s
	s.level.found.Store(true)
	target, err := s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = n + byte(i)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, asThatMachineTo(t, target, g.ControllerAID, "POST", path, body, seed, "", time.Time{}))
	return rec.Code
}

// aMachineMakesAnAIAgent is a machine in force making one, which nobody signs for.
func (c *twoCores) aMachineMakesAnAIAgent(t *testing.T, g ControllerGrant, n byte, i int) {
	t.Helper()
	if code := c.aMachineAsks(t, g, n, "/api/assets/", fmt.Sprintf(`{"display_name":"made %d","origin":"agent://made%d","asset_type":"ai_agent","delegation_model":"delegated"}`, i, i)); code != http.StatusCreated {
		t.Fatalf("making an AI agent: %d", code)
	}
}

// A removal whose time went by, or that was refused and asked for again, gives way
// to none of the AI agents that a machine in force goes on making.
func TestAMachineMakingAIAgentsCannotKeepARemovalAway(t *testing.T) {
	for _, removal := range []string{"its time over", "refused"} {
		{
			t.Run("the removal "+removal, func(t *testing.T) {
				c := newTwoCores(t)
				gs, saids := c.machines(t, 2)
				s := c.requester.s
				if err := s.revokeController(gs[1].ControllerAID); err != nil {
					t.Fatal(err)
				}
				c.isAsked(t, "withdraw two")
				if removal == "refused" {
					httptestRefuse(t, s, c.live(t)[0].ID)
					if code := askAgain(t, s, saids[1]); code != http.StatusOK {
						t.Fatalf("asking again: %d", code)
					}
				} else {
					c.unanswered(t)
				}
				c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
				c.aMachineMakesAnAIAgent(t, gs[0], 20, 1)
				c.isAsked(t, "withdraw two")
				c.signsOne(t)
				if left := c.standing(t, saids[1]); len(left) != 0 {
					t.Fatal("the removed machine is still authorised in the published key log")
				}
			})
		}
	}
}

// Nothing new goes before the device past a removal kept behind: not a grant that
// takes the place of the one before the device, and not an AI agent made when the
// time of what is before the device has just gone by.
func TestNothingNewPassesAKeptRemoval(t *testing.T) {
	t.Run("a grant changed again", func(t *testing.T) {
		anyoneIssues(t)
		q := newQueue(t)
		q.changesTheGrant(t, 0)
		q.isAsked(t, "grant Helper 0")
		if err := q.requester.s.revokeController(q.gs[1].ControllerAID); err != nil {
			t.Fatal(err)
		}
		q.isAsked(t, "grant Helper 0")
		for range 4 {
			q.changesTheGrant(t, 0)
			q.isAsked(t, "withdraw two")
		}
		q.signsOne(t)
		q.isAsked(t, "grant Helper 0")
	})
	t.Run("an AI agent made at the end", func(t *testing.T) {
		c := newTwoCores(t)
		gs, _ := c.machines(t, 2)
		c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
		if err := c.requester.s.revokeController(gs[1].ControllerAID); err != nil {
			t.Fatal(err)
		}
		c.isAsked(t, "approve an AI agent")
		c.timeIsOver(t)
		c.aMachineMakesAnAIAgent(t, gs[0], 20, 1)
		c.isAsked(t, "withdraw two")
	})
}

// The owner removes a machine whose grant a machine in force had ended: the
// withdrawal is the owner's from then on, wherever it stands.
func TestARemovalOfWhatAMachineEndedIsTheOwners(t *testing.T) {
	for _, where := range []string{"before the device", "kept behind"} {
		t.Run(where, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 4)
			ends := []int{1, 2}
			if where == "kept behind" {
				ends = []int{2, 1}
			}
			for _, i := range ends {
				if code := c.aMachineAsks(t, gs[0], 20, "/api/credentials/"+saids[i]+"/revoke", ""); code != http.StatusOK {
					t.Fatalf("ending a grant: %d", code)
				}
			}
			if err := c.requester.s.revokeController(gs[1].ControllerAID); err != nil {
				t.Fatal(err)
			}
			c.authorises(t, newMachine(7, "fresh"))
			c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
			if where == "kept behind" {
				c.signsInOrder(t, "withdraw three", "withdraw two", "grant fresh", "approve an AI agent")
			} else {
				c.signsInOrder(t, "withdraw two", "grant fresh", "withdraw three", "approve an AI agent")
			}
		})
	}
	// The owner ending a grant by the same route is the owner asking.
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.missed(t, gs[0], saids[0])
	c.requester.s.tick()
	rec := httptest.NewRecorder()
	c.requester.s.router.ServeHTTP(rec, local("POST", "/api/credentials/"+saids[1]+"/revoke", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("ending it: %d", rec.Code)
	}
	c.authorises(t, newMachine(7, "fresh"))
	c.signsInOrder(t, "withdraw one", "withdraw two", "grant fresh")
}

// What was kept by an earlier version, and with the mark as it was first written,
// is read as what it is.
func TestKeptRowsAreReadAsTheyWereWritten(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 3)
	for i, mark := range []string{"", `,"now":true`, `,"now":false`} {
		c.missed(t, gs[i], saids[i])
		if err := c.requester.s.DataStore.SavePendingIssuance(fmt.Sprintf("behind-%020d", time.Now().UnixNano()),
			`{"kind":"behind","spec":{"schema":"","issuer":"`+c.requester.s.OwnerRootAID()+`","claims":null,"holder":""},"revokes":"`+saids[i]+`"`+mark+`}`); err != nil {
			t.Fatal(err)
		}
	}
	c.restarted(t).tick()
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw one", "withdraw two", "withdraw three"}) {
		t.Fatalf("the device is asked for %v", order)
	}
}

// theListSays reads the list of requests as the owner's device does.
func (c *twoCores) theListSays(t *testing.T) (id, summary string) {
	t.Helper()
	resetSeenSignatures(t)
	rec := httptest.NewRecorder()
	c.requester.s.router.ServeHTTP(rec, signedFor(t, c.requester.s.thisIdentityAgentsIdentifier(), "GET", "/api/signing-requests", "", testOwnerSeed(), time.Now()))
	var out struct {
		Requests []store.SigningRequest `json:"requests"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || len(out.Requests) != 1 {
		t.Fatalf("the list: %d %s", rec.Code, rec.Body.String())
	}
	return out.Requests[0].ID, out.Requests[0].Summary
}

// The owner sits with their device in hand and authorises a machine while removals
// wait. The list shows one, and the very next reading after the answer, yes or no,
// the next, and then the machine: no tick, no restart, nothing asked twice. The no
// may be given at the Identity Agent as well, for a device that can't show a
// withdrawal.
func TestInOneSittingAnAnswerBringsTheNext(t *testing.T) {
	for _, answer := range []string{"yes", "no", "no, at the Identity Agent"} {
		t.Run(answer, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 2)
			for i, g := range gs {
				c.missed(t, g, saids[i])
			}
			s := c.requester.s
			s.tick()
			shows := func(want string) string {
				t.Helper()
				id, summary := c.theListSays(t)
				if !strings.HasPrefix(summary, want) {
					t.Fatalf("the list shows %q, want %q", summary, want)
				}
				return id
			}
			signs := func(id string) {
				t.Helper()
				sig, err := c.sign(t, id)
				if err != nil {
					t.Fatal(err)
				}
				if rec := fulfilWith(t, s, id, sig); rec.Code != http.StatusOK {
					t.Fatalf("signing: %d %s", rec.Code, rec.Body.String())
				}
			}
			removal := shows(`Withdraw the grant to the machine "one"`)
			fresh := newMachine(41, "fresh")
			c.authorises(t, fresh)
			if shows(`Withdraw the grant to the machine "one"`) != removal {
				t.Fatal("the removal is another request now")
			}
			for i, old := range []string{"one", "two"} {
				removal = shows(fmt.Sprintf(`Withdraw the grant to the machine %q`, old))
				if state := s.waitingStateOf(fresh.ControllerAID); state != SigningStatusPending {
					t.Fatalf("the machine that waits reads %q", state)
				}
				switch answer {
				case "yes":
					signs(removal)
					continue
				case "no":
					c.refuses(t)
				default:
					rec := httptest.NewRecorder()
					s.router.ServeHTTP(rec, local("POST", "/api/signing-requests/"+removal+"/refuse", ""))
					if rec.Code != http.StatusOK {
						t.Fatalf("refusing: %d", rec.Code)
					}
				}
				withdrawingListed(t, s, gs[i].ControllerAID, "refused")
			}
			signs(shows(`Let the machine "fresh"`))
			if !c.machineGranted(t, fresh) {
				t.Fatal("the machine is not granted")
			}
			c.isAsked(t, "nothing")
			c.logsAgree(t)
		})
	}
}

// A stop while what waited at a filled place is kept again, at any write, loses
// nothing: the new machine is granted, once.
func TestAStopWhileAPlaceIsSettledLosesNothing(t *testing.T) {
	for n := 0; ; n++ {
		whole := false
		t.Run(fmt.Sprintf("stopped after %d", n), func(t *testing.T) {
			c := newTwoCores(t)
			c.noWitnesses = true
			c.machines(t, 1)
			s := c.requester.s
			gone, fresh := newMachine(6, "gone"), newMachine(7, "fresh")
			c.authorises(t, gone)
			old := c.live(t)[0]
			parts := s.queuedParts(old.ID)
			if err := s.revokeController(gone.ControllerAID); err != nil {
				t.Fatal(err)
			}
			c.authorises(t, fresh)
			// The device fills the place with the one withdrawn.
			if _, err := c.device.signForAnother(old.PayloadB64, parts); err != nil {
				t.Fatal(err)
			}
			c.noWitnesses = false
			real := s.DataStore
			stop := &stopsAt{Store: real, left: n}
			replaceStore(t, s, stop)
			s.tick()
			whole = stop.left >= 0
			replaceStore(t, s, real)
			c.restarted(t).tick()
			order := c.signsWhatIsAsked(t)
			slices.Sort(order)
			if !slices.Equal(order, []string{"grant fresh", "withdraw gone"}) {
				t.Fatalf("after the restart the device is asked for %v", order)
			}
			c.logsAgree(t)
			if !c.machineGranted(t, fresh) {
				t.Fatal("the machine is not granted")
			}
		})
		if whole || t.Failed() {
			if n < 5 && !t.Failed() {
				t.Fatalf("only %d writes were stopped at", n)
			}
			return
		}
	}
}

// What can't be asked for just now is not lost, and is still what it was: a
// removal by the owner comes before a new machine once the engine answers again.
func TestAFailureToAskKeepsTheRemovalAsItWas(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.missed(t, gs[0], saids[0])
	s := c.requester.s
	real := s.DataStore
	replaceStore(t, s, &stopsAt{Store: real, left: 1}) // kept, and nothing after it
	if err := s.revokeController(gs[1].ControllerAID); err != nil {
		t.Fatal(err)
	}
	replaceStore(t, s, real)
	c.authorises(t, newMachine(7, "fresh"))
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw two", "withdraw one", "grant fresh"}) &&
		!slices.Equal(order, []string{"withdraw two", "grant fresh", "withdraw one"}) {
		t.Fatalf("the device is asked for %v", order)
	}
}

// While the key log here holds an event the device never signed, nothing is asked
// for: it would be built on a log the device does not have. What is kept stays.
func TestNothingIsAskedOnAKeyLogTheDeviceDoesNotHave(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 1)
	c.missed(t, gs[0], saids[0])
	s := c.requester.s
	if err := s.keepToAsk(pendingIssuance{Spec: grantSpec{Issuer: s.OwnerRootAID()}, Revokes: saids[0]}, ""); err != nil {
		t.Fatal(err)
	}
	db, aid := recordDB(t, s), s.OwnerRootAID()
	db.Exec(`CREATE TABLE kept_kel AS SELECT * FROM kel`)
	db.Exec(`UPDATE kel SET cesr_signature = '', signatures = '' WHERE aid = ? AND seq_num > 1`, aid)
	if len(s.unsignedOwnEvents()) == 0 {
		t.Fatal("the fixture left nothing unsigned")
	}
	s.askNext()
	c.isAsked(t, "nothing")
	db.Exec(`DELETE FROM kel`)
	db.Exec(`INSERT INTO kel SELECT * FROM kept_kel`)
	s.askNext()
	c.isAsked(t, "withdraw one")
}

// slowToAsk is a store that takes its time to save a request.
type slowToAsk struct{ store.Store }

func (s slowToAsk) SaveSigningRequest(r store.SigningRequest) error {
	time.Sleep(100 * time.Millisecond)
	return s.Store.SaveSigningRequest(r)
}

// However many ask at once, the device is asked for one thing, once.
func TestAskedAtOnceTheDeviceGetsOneRequest(t *testing.T) {
	c := newTwoCores(t)
	gs, _ := c.machines(t, 1)
	s := c.requester.s
	if err := s.revokeController(gs[0].ControllerAID); err != nil {
		t.Fatal(err)
	}
	c.authorises(t, newMachine(7, "fresh"))
	c.timeIsOver(t)
	real := s.DataStore
	replaceStore(t, s, slowToAsk{real}) // so that all would be asking before one has
	start, done := make(chan struct{}), make(chan struct{})
	for range 8 {
		go func() {
			<-start
			s.askNext()
			done <- struct{}{}
		}()
	}
	close(start)
	for range 8 {
		<-done
	}
	replaceStore(t, s, real)
	c.signsInOrder(t, "withdraw one", "grant fresh")
}

// What the engine can't build just now stays kept, each in its turn, and the owner
// reads of the removal that it is asked for later.
func TestWhatCannotBeBuiltNowStaysKept(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	s := c.requester.s
	for i, g := range gs {
		if i == 1 {
			c.authorises(t, newMachine(7, "fresh"))
		}
		if err := s.revokeController(g.ControllerAID); err != nil {
			t.Fatal(err)
		}
	}
	c.isAsked(t, "withdraw one")
	engine := s.KeriDriver
	s.KeriDriver = struct{ drivers.KeriEngine }{engine} // one that prepares nothing
	httptestRefuse(t, s, c.live(t)[0].ID)
	c.isAsked(t, "nothing")
	if rows := askingRows(t, s, saids[1]); len(rows) != 1 || rows[0].ResultStatus != "error" || !strings.Contains(rows[0].Reason, "is asked later") {
		t.Fatalf("the Activity list says %+v", rows)
	}
	s.KeriDriver = engine
	s.askNext()
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw two", "grant fresh"}) {
		t.Fatalf("the device is asked for %v", order)
	}
}

// Kept again in place of a row where the same is kept already, it is there once.
func TestKeptInPlaceOfARowItIsThereOnce(t *testing.T) {
	c := newTwoCores(t)
	_, saids := c.machines(t, 1)
	s := c.requester.s
	p := pendingIssuance{Kind: waitingBehind, Spec: grantSpec{Issuer: s.OwnerRootAID()}, Revokes: saids[0]}
	for _, id := range []string{"behind-1", "behind-2"} {
		if err := s.keepRow(id, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.keepToAsk(p, "behind-2"); !errors.Is(err, errAlreadyAsked) {
		t.Fatal(err)
	}
	if rows := s.waitingRows(); len(rows) != 1 || rows[0].ID != "behind-1" {
		t.Fatalf("kept: %+v", rows)
	}
}

// failsToClose is a store that can't close a request the first time.
type failsToClose struct {
	store.Store
	failed bool
}

func (s *failsToClose) SaveSigningRequest(r store.SigningRequest) error {
	if !s.failed && r.Status == SigningStatusRefused {
		s.failed = true
		return errStopped
	}
	return s.Store.SaveSigningRequest(r)
}

// The request of a machine removed before its grant was signed, which could not be
// closed then, is closed the next time, so the device is not left with two.
func TestARequestNoLongerWantedIsClosedInTheEnd(t *testing.T) {
	for range 8 { // whichever of the rows is read first
		c := newTwoCores(t)
		c.machines(t, 1)
		s := c.requester.s
		gone := newMachine(6, "gone")
		c.authorises(t, gone)
		real := s.DataStore
		fails := &failsToClose{Store: real}
		replaceStore(t, s, fails)
		c.removes(t, gone)
		replaceStore(t, s, real)
		if !fails.failed {
			t.Fatal("nothing was closed")
		}
		c.authorises(t, newMachine(7, "fresh"))
		c.signsInOrder(t, "grant fresh")
	}
}

// What there is nothing to ask for any more goes, and holds up nothing.
func TestWhatIsDoneWithIsNotKept(t *testing.T) {
	q := newQueue(t)
	s := q.requester.s
	if err := s.revokeController(q.gs[0].ControllerAID); err != nil {
		t.Fatal(err)
	}
	q.signsOne(t)
	owner := grantSpec{Issuer: s.OwnerRootAID()}
	for i, p := range []pendingIssuance{
		{Spec: owner, Revokes: q.saids[0]},
		{Spec: owner, Revokes: "Enone"},
		{Spec: owner, AssetID: q.agents[0].ID},
		{Spec: owner, AssetID: "none"},
		{Spec: grantSpec{Issuer: owner.Issuer, Schema: "Enone", Holder: "Esomebody"}},
	} {
		p.Kind = waitingBehind
		if err := s.keepRow(fmt.Sprint("behind-", i), p); err != nil {
			t.Fatal(err)
		}
	}
	q.keeps(t, q.gs[1], q.saids[1])
	q.isAsked(t, "withdraw "+q.gs[1].Label)
	s.askNext()
	q.signsOne(t)
	s.askNext()
	if rows := s.waitingRows(); len(rows) != 0 {
		t.Fatalf("still kept: %+v", rows)
	}
}

// An AI agent's grant waits for the approval of its identity: once the request for
// that is over, unanswered, the grant is not asked for in its place, and is kept.
func TestAGrantIsNotAskedForBeforeTheApproval(t *testing.T) {
	e, a, by := delegationWorld(t)
	if _, err := e.s.issueCapabilityGrant(a, by); !errors.Is(err, errKeyElsewhere) {
		t.Fatal(err)
	}
	expireTheApprovalRequest(t, e)
	e.s.askNext()
	if reqs := waiting(t, e.s); len(reqs) != 0 {
		t.Fatalf("asked for: %q", reqs[0].Summary)
	}
	if !slices.ContainsFunc(e.s.waitingRows(), func(r waitingRow) bool {
		return r.Pending.Kind == waitingBehind && r.Pending.Spec.Holder == a.PairwiseAID
	}) {
		t.Fatal("the grant is not kept")
	}
}

// Asked for twice while something else is before the device, an approval is kept once.
func TestAnApprovalIsKeptOnce(t *testing.T) {
	c := newTwoCores(t)
	gs, _ := c.machines(t, 1)
	s := c.requester.s
	if err := s.revokeController(gs[0].ControllerAID); err != nil {
		t.Fatal(err)
	}
	a, err := s.assetHandler.ProvisionAgentAsset("Researcher", []string{"agent.message.send"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.askApprovalAgain(a.ID); !errors.Is(err, errAlreadyAsked) {
		t.Fatalf("asked for again: %v", err)
	}
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw one", "approve an AI agent"}) {
		t.Fatalf("the device is asked for %v", order)
	}
}

// A withdrawal refused and asked for again reads as queued while it waits its turn.
func TestARefusalIsDoneWithOnceItIsAskedForAgain(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	s := c.requester.s
	if err := s.revokeController(gs[0].ControllerAID); err != nil {
		t.Fatal(err)
	}
	httptestRefuse(t, s, c.live(t)[0].ID)
	withdrawingListed(t, s, gs[0].ControllerAID, "refused")
	if err := s.revokeController(gs[1].ControllerAID); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local("POST", "/api/grants/withdrawing/"+saids[0]+"/ask", ""))
	c.isAsked(t, "withdraw two")
	withdrawingListed(t, s, gs[0].ControllerAID, "queued")
}

// A machine removed before its grant was signed, which the device signs all the
// same: the owner removed it now, so its withdrawal goes before a new machine.
func TestTheWithdrawalOfAGrantTakenUpUnwantedIsAskedForNow(t *testing.T) {
	c := newTwoCores(t)
	c.noWitnesses = true
	c.machines(t, 1)
	s := c.requester.s
	gone := newMachine(6, "gone")
	c.authorises(t, gone)
	old := c.live(t)[0]
	parts := s.queuedParts(old.ID)
	if err := s.revokeController(gone.ControllerAID); err != nil {
		t.Fatal(err)
	}
	c.authorises(t, newMachine(7, "fresh"))
	if _, err := c.device.signForAnother(old.PayloadB64, parts); err != nil {
		t.Fatal(err)
	}
	c.noWitnesses = false
	s.tick()
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, []string{"withdraw gone", "grant fresh"}) {
		t.Fatalf("the device is asked for %v", order)
	}
}

// Reading the list ends a request whose time is over, and brings the next.
func TestReadingTheListBringsTheNextAfterOneThatRanOut(t *testing.T) {
	c := newTwoCores(t)
	gs, _ := c.machines(t, 2)
	s := c.requester.s
	for _, g := range gs {
		c.removes(t, g)
	}
	c.isAsked(t, "withdraw one")
	recordDB(t, s).Exec(`UPDATE signing_requests SET expires_at = ? WHERE status = 'pending'`, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
	s.router.ServeHTTP(httptest.NewRecorder(), local("GET", "/api/signing-requests", ""))
	if _, summary := c.theListSays(t); !strings.HasPrefix(summary, `Withdraw the grant to the machine "two"`) {
		t.Fatalf("the list shows %q", summary)
	}
}

// The withdrawal of a grant that a new one replaced is not the owner's: a machine in force
// can replace it too, so it does not go before a new machine.
func TestAReplacedGrantIsWithdrawnAfterANewMachine(t *testing.T) {
	anyoneIssues(t)
	q := newQueue(t)
	q.changesTheGrant(t, 0)
	q.isAsked(t, "grant Helper 0")
	q.authorises(t, newMachine(7, "fresh"))
	order := q.signsWhatIsAsked(t)
	if len(order) != 3 || order[1] != "grant fresh" || !strings.HasPrefix(order[2], "withdraw") {
		t.Fatalf("the device is asked for %v", order)
	}
}

// Only a grant that is not wanted here is asked to be withdrawn, and one the key
// log withdraws already is recorded so, whoever finds it, and not asked for again.
func TestWhatTheKeyLogWithdrawsIsRecordedAndNotAsked(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	s := c.requester.s
	if err := s.askToWithdraw(saids[1], true); !errors.Is(err, errAlreadyAsked) {
		t.Fatalf("a grant in force was to be withdrawn: %v", err)
	}
	c.isAsked(t, "nothing")
	if err := s.revokeController(gs[0].ControllerAID); err != nil {
		t.Fatal(err)
	}
	c.signsOne(t)
	for name, finds := range map[string]func(){
		"asked for": func() {
			if err := s.askToWithdraw(saids[0], true); !errors.Is(err, errAlreadyAsked) {
				t.Fatal(err)
			}
		},
		"on the tick": s.askAgainForWithdrawals,
	} {
		if _, err := recordDB(t, s).Exec(`UPDATE credentials SET status = ? WHERE said = ?`, credentialStatusWithdrawing, saids[0]); err != nil {
			t.Fatal(err)
		}
		finds()
		if rec, _ := s.DataStore.GetCredential(saids[0]); rec.Status != "revoked" {
			t.Fatalf("%s: it reads %q", name, rec.Status)
		}
		c.isAsked(t, "nothing")
	}
}
