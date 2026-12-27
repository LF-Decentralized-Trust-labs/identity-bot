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

	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
)

// The device that holds the key is asked for one thing at a time: first what only
// the owner asks for, removals and then new machines, after that everything else,
// and within each of these first come, first served.

// removes is the owner removing the machine g.
func (c *twoCores) removes(t *testing.T, g ControllerGrant) {
	t.Helper()
	if err := c.requester.s.revokeController(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
}

// refuses is the owner saying no to the one thing the device is asked for.
func (c *twoCores) refuses(t *testing.T) {
	t.Helper()
	if code := httptestRefuse(t, c.requester.s, c.live(t)[0].ID); code != http.StatusOK {
		t.Fatalf("refusing: %d", code)
	}
}

// endsAGrant is the machine g, whose key is made from n, ending the grant said.
func (c *twoCores) endsAGrant(t *testing.T, g ControllerGrant, n byte, said string) {
	t.Helper()
	if code := c.aMachineAsks(t, g, n, "/api/credentials/"+said+"/revoke", ""); code != http.StatusOK {
		t.Fatalf("ending a grant: %d", code)
	}
}

func (c *twoCores) signsInOrder(t *testing.T, want ...string) {
	t.Helper()
	if order := c.signsWhatIsAsked(t); !slices.Equal(order, want) {
		t.Fatalf("the device is asked for %v, want %v", order, want)
	}
	c.logsAgree(t)
}

// aWorldWithABody is two cores with an AI agent whose grant and body credential
// were issued while the key was still here: the device can't be asked to withdraw
// the credential of a body.
func aWorldWithABody(t *testing.T) (c *twoCores, grant, body string) {
	t.Helper()
	anyoneIssues(t)
	device := newControllerWorld(t).s
	a, err := device.assetHandler.ProvisionAgentAsset("Helper", []string{"system.info.read"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if grant, err = device.issueCapabilityGrant(a, coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	if body, err = device.issueAssetCredential(schemas.AIAgentBody, a.PairwiseAID, a.DelegatorAID, map[string]interface{}{
		"name": "Helper", "host": "EHost", "verkey": "DKey", "keys_digest": "EDigest", "grade": "software"}, "", coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	return twoCoresOf(t, device), grant, body
}

// A thief has one of Ann's computers, which goes on making AI agents and ending
// grants. Ann removes it, or another: the device is asked for that next, after at
// most the one thing before it already, however the thief goes on, and whether the
// device answers, refuses or stays silent.
func TestAThiefsMachineCannotKeepTheOwnersRemovalAway(t *testing.T) {
	for _, before := range []string{"nothing", "the thief's AI agent"} {
		for _, answer := range []string{"yes", "no", "none"} {
			for _, first := range []string{"new", "its time over once"} {
				t.Run(fmt.Sprintf("before the device: %s, answered %s, the removal %s", before, answer, first), func(t *testing.T) {
					c, grant, body := aWorldWithABody(t)
					gs, saids := c.machines(t, 4)
					s, n := c.requester.s, 0
					makes := func() { c.aMachineMakesAnAIAgent(t, gs[0], 20, n); n++ }
					if before != "nothing" {
						makes()
						makes()
						c.isAsked(t, "approve an AI agent")
					}
					c.removes(t, gs[3])
					// The credential of a body can't be withdrawn by the device; its grant can.
					c.aMachineAsks(t, gs[0], 20, "/api/credentials/"+body+"/revoke", "")
					c.endsAGrant(t, gs[0], 20, grant)
					c.endsAGrant(t, gs[0], 20, saids[1])
					makes()
					if before != "nothing" {
						c.isAsked(t, "approve an AI agent") // the one thing before it
						c.answers(t, answer)
						makes()
					}
					c.isAsked(t, "withdraw four")
					if first != "new" {
						for range 3 {
							c.timeIsOver(t)
							makes()
							s.tick()
							c.isAsked(t, "withdraw four")
						}
					}
					c.signsOne(t)
					if left := c.standing(t, saids[3]); len(left) != 0 {
						t.Fatal("the removed machine is still authorised in the published key log")
					}
				})
			}
		}
	}
}

// answers is the owner's answer to the one thing asked: yes, no, or none in time.
func (c *twoCores) answers(t *testing.T, how string) {
	t.Helper()
	switch how {
	case "yes":
		c.signsOne(t)
	case "no":
		c.refuses(t)
	default:
		c.unanswered(t)
	}
}

// A machine that a thief's machine ended the grants of is not thereby removed by
// the owner: what is ended so waits behind the owner's removal and behind a new
// machine, whichever was first, and also where the mark of who asked is not there.
func TestWhatAMachineEndsIsNotTheOwners(t *testing.T) {
	for _, kept := range []string{"as it is kept", "as an earlier version kept it", "missed"} {
		t.Run(kept, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 4)
			s := c.requester.s
			c.endsAGrant(t, gs[0], 20, saids[1]) // before the device now, and stays there
			c.isAsked(t, "withdraw two")
			switch kept {
			case "as it is kept":
				c.endsAGrant(t, gs[0], 20, saids[2])
			case "missed":
				if err := s.DataStore.UpdateCredentialStatus(saids[2], credentialStatusWithdrawing); err != nil {
					t.Fatal(err)
				}
				s.tick()
			default:
				if err := s.DataStore.UpdateCredentialStatus(saids[2], credentialStatusWithdrawing); err != nil {
					t.Fatal(err)
				}
				c.keptByMain(t, saids[2])
			}
			c.authorises(t, newMachine(7, "fresh"))
			c.removes(t, gs[3])
			c.signsInOrder(t, "withdraw two", "withdraw four", "grant fresh", "withdraw three")
		})
	}
}

// A removal unanswered for 14 days is asked for again, still as the owner's: ahead
// of everything a machine can ask for too. So the removal of a machine, of an AI
// agent, and of one left by an earlier version.
func TestARemovalUnansweredFor14DaysStaysTheOwners(t *testing.T) {
	anyoneIssues(t)
	for _, what := range []string{"a machine", "an AI agent", "a machine, left by an earlier version"} {
		t.Run(what, func(t *testing.T) {
			q := newQueue(t)
			s, want := q.requester.s, "withdraw "+q.gs[1].Label
			switch what {
			case "a machine":
				q.removes(t, q.gs[1])
			case "an AI agent":
				want = "withdraw Helper 0"
				rec := httptest.NewRecorder()
				s.router.ServeHTTP(rec, local("POST", "/api/credentials/"+withdrawingSAID(t, s, q.agents[0].PairwiseAID)+"/revoke", ""))
				if rec.Code != http.StatusOK {
					t.Fatalf("ending it: %d %s", rec.Code, rec.Body.String())
				}
			default:
				q.leftByMain(t, q.gs[1], q.saids[1])
				s.tick()
			}
			q.isAsked(t, want)
			q.aMachineMakesAnAIAgent(t, q.gs[0], 20, 0)
			q.endsAGrant(t, q.gs[0], 20, q.saids[2])
			for i := range 3 {
				q.timeIsOver(t)
				q.aMachineMakesAnAIAgent(t, q.gs[0], 20, i+1)
				q.isAsked(t, want)
			}
			q.signsInOrder(t, want, "approve an AI agent", "withdraw "+q.gs[2].Label, "approve an AI agent", "approve an AI agent", "approve an AI agent")
		})
	}
}

// An AI agent's grant that a machine ended, and then the owner as well, is the
// owner's: it goes before a new machine.
func TestTheOwnerEndingWhatAMachineEndedMakesItTheirs(t *testing.T) {
	c, grant, _ := aWorldWithABody(t)
	gs, _ := c.machines(t, 1)
	c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
	c.endsAGrant(t, gs[0], 20, grant)
	c.authorises(t, newMachine(7, "fresh"))
	rec := httptest.NewRecorder()
	c.requester.s.router.ServeHTTP(rec, local("POST", "/api/credentials/"+grant+"/revoke", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("ending it: %d %s", rec.Code, rec.Body.String())
	}
	c.signsInOrder(t, "approve an AI agent", "withdraw Helper", "grant fresh")
}

// A machine authorised anew while an earlier version ran left its first grant to be
// withdrawn, with no mark: that is the owner's too, though the machine is here.
func TestTheFirstGrantOfAMachineAuthorisedAnewIsTheOwners(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.aMachineMakesAnAIAgent(t, gs[1], 21, 0)
	gs[0].Label = "one again"
	c.authorises(t, gs[0])
	c.authorises(t, newMachine(7, "fresh"))
	if _, err := recordDB(t, c.requester.s).Exec(`UPDATE pending_issuances SET body = replace(body, ',"now":true', '')`); err != nil {
		t.Fatal(err)
	}
	if rows := c.requester.s.waitingRows(); !slices.ContainsFunc(rows, func(r waitingRow) bool { return r.Pending.Revokes == saids[0] && !r.Pending.Now }) {
		t.Fatalf("kept: %+v", rows)
	}
	c.signsInOrder(t, "approve an AI agent", "withdraw one", "grant one again", "grant fresh")
}

// One removal the owner does not answer does not hold back their other removals:
// asked for again after its time, it comes after those that waited.
func TestARemovalThatRanOutComesAfterTheOwnersOthers(t *testing.T) {
	c := newTwoCores(t)
	gs, _ := c.machines(t, 3)
	for _, g := range gs {
		c.removes(t, g)
	}
	for _, want := range []string{"withdraw one", "withdraw two", "withdraw three", "withdraw one"} {
		c.isAsked(t, want)
		c.unanswered(t)
	}
	c.isAsked(t, "withdraw two")
	// So too where the key changes when its time is over.
	c.timeIsOver(t)
	c.theKeyChanges(t)
	c.requester.s.tick()
	c.signsInOrder(t, "withdraw three", "withdraw one", "withdraw two")
}

// A removal the owner said no to is not asked for again by itself, and what waits
// comes at once. The owner asking again makes it theirs again; a machine asking
// again does not, and once that has run out too it is left to the owner.
func TestARefusedRemovalComesBackOnlyAsWhoeverAsks(t *testing.T) {
	for _, who := range []string{"the owner", "a machine", "a machine, and the device signs", "a machine, and then the owner"} {
		t.Run(who, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 2)
			s := c.requester.s
			c.removes(t, gs[1])
			c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
			c.aMachineMakesAnAIAgent(t, gs[0], 20, 1)
			c.isAsked(t, "withdraw two")
			c.refuses(t)
			c.isAsked(t, "approve an AI agent")
			for range 2 {
				s.tick()
				withdrawingListed(t, s, gs[1].ControllerAID, "refused")
			}
			if strings.HasPrefix(who, "a machine") {
				if code := c.aMachineAsks(t, gs[0], 20, "/api/grants/withdrawing/"+saids[1]+"/ask", ""); code != http.StatusOK {
					t.Fatalf("a machine asking again: %d", code)
				}
			}
			owners := who == "the owner" || who == "a machine, and then the owner"
			if owners {
				askAgain(t, s, saids[1])
			}
			withdrawingListed(t, s, gs[1].ControllerAID, "queued")
			c.authorises(t, newMachine(7, "fresh"))
			if owners {
				c.signsOne(t)
				for range 3 { // theirs again, so it is asked for until they answer
					c.isAsked(t, "withdraw two")
					c.unanswered(t)
				}
				c.signsInOrder(t, "withdraw two", "grant fresh", "approve an AI agent")
				return
			}
			for _, want := range []string{"approve an AI agent", "grant fresh", "approve an AI agent"} {
				c.isAsked(t, want)
				c.signsOne(t)
			}
			c.isAsked(t, "withdraw two")
			withdrawingListed(t, s, gs[1].ControllerAID, "waiting")
			if who == "a machine" {
				c.unanswered(t)
				c.isAsked(t, "nothing")
				withdrawingListed(t, s, gs[1].ControllerAID, "refused")
				askAgain(t, s, saids[1])
			}
			c.signsInOrder(t, "withdraw two")
			if rows := s.waitingRows(); len(rows) != 0 {
				t.Fatalf("still kept: %+v", rows)
			}
		})
	}
}

// Two removals the owner said no to, which a machine asks for again after every no:
// a new machine still comes next.
func TestAskingAgainForTheRefusedDoesNotKeepANewMachineAway(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 3)
	for _, g := range gs[1:] {
		c.removes(t, g)
	}
	asks := func() {
		for _, said := range saids[1:] {
			c.aMachineAsks(t, gs[0], 20, "/api/grants/withdrawing/"+said+"/ask", "")
		}
	}
	c.refuses(t)
	c.refuses(t)
	asks()
	c.authorises(t, newMachine(7, "fresh"))
	c.refuses(t)
	asks()
	c.isAsked(t, "grant fresh")
}

// A machine asking for the removal the owner asked for, at any time but after a no,
// does not take it from them.
func TestAMachineAskingForTheOwnersRemovalLeavesItTheirs(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 2)
	c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
	c.aMachineMakesAnAIAgent(t, gs[0], 20, 1)
	c.removes(t, gs[1])
	path := "/api/grants/withdrawing/" + saids[1] + "/ask"
	c.aMachineAsks(t, gs[0], 20, path, "")
	c.timeIsOver(t)
	c.aMachineAsks(t, gs[0], 20, path, "")
	c.isAsked(t, "withdraw two")
	c.timeIsOver(t)
	c.aMachineAsks(t, gs[0], 20, path, "")
	c.isAsked(t, "withdraw two")
}

// What the device can't be asked for is passed over: the next is asked for, it
// stays kept, the Activity list says it once, and it holds back nothing. So where
// it can never be built, and where it can't be built now and can later.
func TestWhatCannotBeBuiltHoldsNothingBack(t *testing.T) {
	t.Run("never", func(t *testing.T) {
		c, _, body := aWorldWithABody(t)
		gs, _ := c.machines(t, 2)
		s := c.requester.s
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, local("POST", "/api/credentials/"+body+"/revoke", "")) // the owner's: it is first
		c.isAsked(t, "nothing")
		c.authorises(t, newMachine(7, "fresh"))
		c.isAsked(t, "grant fresh")
		c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
		c.removes(t, gs[1])
		for range 3 {
			s.tick()
		}
		c.signsInOrder(t, "grant fresh", "withdraw two", "approve an AI agent")
		s.tick()
		rows := s.waitingRows()
		if len(rows) != 1 || rows[0].Pending.Revokes != body {
			t.Fatalf("kept: %+v", rows)
		}
		if said := askingRows(t, s, body); len(said) != 1 || said[0].ResultStatus != "error" {
			t.Fatalf("the Activity list says %+v", said)
		}
	})
	t.Run("now", func(t *testing.T) {
		c := newTwoCores(t)
		gs, saids := c.machines(t, 2)
		s := c.requester.s
		c.removes(t, gs[0])
		c.isAsked(t, "withdraw one")
		c.removes(t, gs[1])
		c.authorises(t, newMachine(7, "fresh"))
		real := s.KeriDriver
		s.KeriDriver = cannotRevoke{real.(preparesAll), saids[1]}
		c.signsOne(t)
		c.isAsked(t, "grant fresh")
		for range 3 {
			s.tick()
		}
		withdrawingListed(t, s, gs[1].ControllerAID, "queued")
		if said := askingRows(t, s, saids[1]); len(said) != 1 || said[0].ResultStatus != "error" || !strings.Contains(said[0].Reason, "is asked later") {
			t.Fatalf("the Activity list says %+v", said)
		}
		s.KeriDriver = real
		c.signsInOrder(t, "grant fresh", "withdraw two")
	})
}

type preparesAll interface {
	drivers.KeriEngine
	drivers.PreparedIssuer
	drivers.PreparedRevoker
	drivers.PreparedDelegator
}

// cannotRevoke is an engine that can't prepare the revocation of one credential.
type cannotRevoke struct {
	preparesAll
	said string
}

func (e cannotRevoke) PrepareRevocation(aid, said, registry, iss string) (*drivers.PreparedRevocation, error) {
	if said == e.said {
		return nil, errStopped
	}
	return e.preparesAll.PrepareRevocation(aid, said, registry, iss)
}

// The owner makes an AI agent and says what it may do while a removal is before the
// device: its approval and its grant are both kept, and asked for in that order.
// While the approval can't be built, the grant is not asked for without it.
func TestAnAIAgentMadeWhileARemovalWaitsGetsItsGrant(t *testing.T) {
	anyoneIssues(t)
	for _, built := range []string{"at once", "later"} {
		t.Run(built, func(t *testing.T) {
			c := newTwoCores(t)
			gs, _ := c.machines(t, 1)
			s := c.requester.s
			c.removes(t, gs[0])
			made, _, err := s.assetHandler.Store.GetAsset(c.makesAnAIAgent(t))
			if err != nil {
				t.Fatal(err)
			}
			more, by := theOwnerAsksForMore(t, c.device, made)
			if _, err := s.issueCapabilityGrant(more, by); !errors.Is(err, errKeyElsewhere) {
				t.Fatalf("its grant is refused: %v", err)
			}
			if built == "later" {
				delegator := made.DelegatorAID
				says := func(who string) {
					if err := s.assetHandler.ChangeAsset(made.ID, func(a *asset.Asset) { a.DelegatorAID = who }); err != nil {
						t.Fatal(err)
					}
				}
				says("") // so its approval can't be built
				c.signsOne(t)
				s.tick()
				c.isAsked(t, "nothing")
				says(delegator)
				s.askNext()
				c.signsInOrder(t, "approve an AI agent", "grant Researcher")
				return
			}
			c.signsInOrder(t, "withdraw one", "approve an AI agent", "grant Researcher")
		})
	}
}

// The owner's phone was away for weeks: requests ran out, and removals, a new
// machine and an AI agent are kept. With the phone in hand again all of it is shown
// and answered in one sitting, one after another, in the order of the rule.
func TestAPhoneThatComesBackIsAskedForEverythingInOneSitting(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 4)
	s := c.requester.s
	c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
	c.endsAGrant(t, gs[0], 20, saids[1])
	fresh := newMachine(7, "fresh")
	c.authorises(t, fresh)
	c.removes(t, gs[2])
	c.removes(t, gs[3])
	c.unanswered(t) // the AI agent's approval, which was before the phone, ran out
	for _, want := range []string{"three", "four", "three"} {
		c.isAsked(t, "withdraw "+want)
		c.unanswered(t)
	}
	for _, want := range []string{`Withdraw the grant to the machine "four"`, `Withdraw the grant to the machine "three"`,
		`Let the machine "fresh"`, `Withdraw the grant to the machine "two"`} {
		id, summary := c.theListSays(t)
		if !strings.HasPrefix(summary, want) {
			t.Fatalf("the list shows %q, want %q", summary, want)
		}
		sig, err := c.sign(t, id)
		if err != nil {
			t.Fatal(err)
		}
		if rec := fulfilWith(t, s, id, sig); rec.Code != http.StatusOK {
			t.Fatalf("signing: %d %s", rec.Code, rec.Body.String())
		}
	}
	c.isAsked(t, "nothing")
	c.logsAgree(t)
	if !c.machineGranted(t, fresh) || !slices.Equal(c.standing(t, saids...), saids[:1]) {
		t.Fatal("what was answered is not what the published key log says")
	}
}

// The phone is lost while a removal waits on it, and recovered on a new one, which
// changes the identity's key. The new phone is asked for the removal and then for
// the machine its owner authorises, and both are answered in one sitting.
func TestARemovalWaitsWhileThePhoneIsReplaced(t *testing.T) {
	for _, removal := range []string{"asked for by the owner", "missed", "its 14 days over"} {
		for _, ticks := range []bool{false, true} {
			for _, answer := range []string{"yes", "no"} {
				t.Run(fmt.Sprintf("%s, a tick after the change %v, answered %s", removal, ticks, answer), func(t *testing.T) {
					c := newTwoCores(t)
					s := c.requester.s
					gs, saids := c.machines(t, 1)
					if removal == "missed" {
						c.missed(t, gs[0], saids[0])
						s.tick()
					} else {
						c.removes(t, gs[0])
					}
					c.isAsked(t, "withdraw one")
					old := c.live(t)[0]
					if removal == "its 14 days over" {
						c.timeIsOver(t)
					}
					c.theKeyChanges(t)
					if ticks {
						s.tick()
					}
					fresh := newMachine(40, "fresh")
					c.authorises(t, fresh)
					if now := c.live(t)[0]; now.ID == old.ID || placeAsked(t, now) != placeAsked(t, old)+1 {
						t.Fatal("the new phone is asked for what was built on the key log as it was")
					}
					c.isAsked(t, "withdraw one")
					c.answers(t, answer)
					c.isAsked(t, "grant fresh")
					c.signsOne(t)
					c.isAsked(t, "nothing")
					c.logsAgree(t)
					if !c.machineGranted(t, fresh) || (answer == "yes") != (len(c.standing(t, saids...)) == 0) {
						t.Fatal("what was answered is not what the published key log says")
					}
				})
			}
		}
	}
}

// theKeyChanges is the device going on to its next key, and this Identity Agent
// taking that event up, as after a recovery.
func (c *twoCores) theKeyChanges(t *testing.T) {
	t.Helper()
	keys, err := c.device.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := c.device.DataStore.GetIdentity()
	rotated, err := c.device.rotateCarryingTheCommitment(owner.AID, keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.device.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(commitEventRequest{RawB64: rotated.RawBytesB64, Sigs: rotated.Signatures})
	rec := httptest.NewRecorder()
	c.requester.s.router.ServeHTTP(rec, local("POST", "/api/events/commit", string(body)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("the key change: %d %s", rec.Code, rec.Body.String())
	}
}

// What is built again keeps its place: the first of two new machines, which has to
// wait for the registry first, and a removal built on a key log that has moved on.
func TestWhatIsBuiltAgainKeepsItsPlace(t *testing.T) {
	t.Run("the registry first", func(t *testing.T) {
		c := newTwoCores(t)
		c.machines(t, 1)
		if _, err := recordDB(t, c.requester.s).Exec(`DELETE FROM credential_registries`); err != nil {
			t.Fatal(err)
		}
		c.restarted(t)
		c.authorises(t, newMachine(7, "first"))
		c.authorises(t, newMachine(8, "second"))
		if kind := c.live(t)[0].Kind; kind != signingKindRegistry {
			t.Fatalf("the device is asked for a %s", kind)
		}
		c.signsOne(t)
		c.signsInOrder(t, "grant first", "grant second")
	})
	t.Run("the key changed", func(t *testing.T) {
		c := newTwoCores(t)
		gs, _ := c.machines(t, 2)
		for _, g := range gs {
			c.removes(t, g)
		}
		c.isAsked(t, "withdraw one")
		c.theKeyChanges(t)
		c.requester.s.tick()
		c.signsInOrder(t, "withdraw one", "withdraw two")
	})
}

// Where the owner reads that a new machine waits, a removal before the device is
// named, with what to do; and only while that is what is before the device.
func TestTheOwnerReadsWhichRemovalANewMachineWaitsFor(t *testing.T) {
	const plain = "the device that holds the identity's key"
	const held = plain + `. Say yes or no to the removal of "the laptop in the study" first.`
	const refused = plain + " refused it: ask again"
	c := newTwoCores(t)
	s := c.requester.s
	gs, _ := c.machines(t, 1)
	study, fresh := newMachine(5, "the laptop in the study"), newMachine(7, "fresh")
	c.grantedOnBoth(t, study)
	reads := func(want string) {
		t.Helper()
		for path, list := range map[string]string{"/api/grants/awaiting-approval": "machines", "/api/controllers": "controllers"} {
			rec := httptest.NewRecorder()
			s.router.ServeHTTP(rec, local("GET", path, ""))
			var out map[string]json.RawMessage
			var rows []map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &out) != nil || json.Unmarshal(out[list], &rows) != nil {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
			}
			i := slices.IndexFunc(rows, func(m map[string]any) bool { return m["controller_aid"] == fresh.ControllerAID })
			if i < 0 {
				t.Fatalf("%s does not list the new machine: %v", path, rows)
			}
			// How to ask again may be said after a refusal.
			if says, _ := rows[i]["awaiting"].(string); says != want && !(want == refused && strings.HasPrefix(says, want)) {
				t.Fatalf("%s says %v, want %q", path, rows, want)
			}
			for _, m := range rows {
				if _, says := m["awaiting"]; says && m["controller_aid"] != fresh.ControllerAID {
					t.Fatalf("%s says of a machine that is granted what it waits for: %v", path, m)
				}
			}
		}
	}
	c.aMachineMakesAnAIAgent(t, gs[0], 20, 0)
	c.removes(t, study)
	c.authorises(t, fresh)
	reads(plain) // an AI agent's approval is before the device
	c.signsOne(t)
	reads(held)
	c.timeIsOver(t)
	reads(plain)
	s.tick()
	reads(held)
	// The answer to authorising it says so too.
	resetSeenSignatures(t)
	rec := c.requester.pairMachine(t, fresh)
	var out struct {
		Grant map[string]any `json:"grant"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Grant["awaiting"] != held {
		t.Fatalf("authorising it answers %s", rec.Body.String())
	}
	c.refuses(t)
	reads(plain)
	c.refuses(t)
	reads(refused)
}
