package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/asset"
	"identity-agent-core/authorisation"
	"identity-agent-core/devicekind"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// An Identity Agent run as a process of its own, ended and started again over
// the same data, with the identity's key on another device and the identity
// witnessed: what a machine's removal leaves in the published key log is read
// from the witness, as anybody else reads it.

const theRestartedCoreEnv = "IA_TEST_RESTARTED_CORE_DIR"

// TestTheRestartedCoreProcess is the process, not a test: it makes and starts
// a core as a program does (New, then Start), and serves until it is ended.
func TestTheRestartedCoreProcess(t *testing.T) {
	dir := os.Getenv(theRestartedCoreEnv)
	if dir == "" {
		t.Skip("only run as the process the tests in this file start")
	}
	s, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Minute) // ended long before this
}

// thisCore is that process.
func thisCore(dir string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheRestartedCoreProcess$", "-test.timeout=15m")
	cmd.Env = append(os.Environ(), theRestartedCoreEnv+"="+dir)
	return cmd
}

// aRestartableCore is an Identity Agent running as a process over a copy of the
// record of the device that holds the identity's key.
type aRestartableCore struct {
	*twoCores
	aid  string
	peer *peerAgent
	base string
	cmd  *exec.Cmd
	log  string
}

func aWitnessedCoreToRun(t *testing.T, before ...func(device *CoreServer)) *aRestartableCore {
	t.Helper()
	peer := startPeer(t, "witness")
	device := agentWithDerivedIdentity(t)
	aid, _ := foundOrganisation(t, device, []string{peer.witnessKey}, 1)
	if err := device.initAssetHandler(); err != nil {
		t.Fatal(err)
	}
	device.logForTest(t, device.DataDir)
	sealTestOwner(t, device)
	device.router = device.buildRouter()
	// Where the witness is reached is in the record, so the copy has it.
	device.DataStore.SaveContact(store.ContactRecord{AID: "EWitnessPeer", OobiURL: peer.base, Status: "accepted"})
	witness.NewSQLiteStore(device.DataStore.(*store.SQLiteStore).DB()).SaveContactMeta(
		witness.ContactMeta{ContactAID: "EWitnessPeer", WitnessKey: peer.witnessKey})
	peer.willWitnessFor(t, aid)
	for _, f := range before {
		f(device)
	}
	c := twoCoresOf(t, device)
	c.requester.s.DataStore.Close()
	return &aRestartableCore{twoCores: c, aid: aid, peer: peer, log: filepath.Join(t.TempDir(), "core.log")}
}

// start runs program over the data, and waits until it serves.
func (c *aRestartableCore) start(t *testing.T, program func(dir string) *exec.Cmd) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	out, err := os.OpenFile(c.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	c.cmd = program(c.dir)
	if c.cmd.Env == nil {
		c.cmd.Env = os.Environ()
	}
	c.cmd.Env = append(c.cmd.Env, "AGENT_DATA_DIR="+c.dir, fmt.Sprintf("PORT=%d", port), LocalOwnerSecretEnv+"="+testOwnerSecret,
		devicekind.EnvVar+"="+string(devicekind.Machine), "RECORD_ANCHOR_INTERVAL=1s", "TUNNEL_PROVIDER=none",
		"RELAY_BASE_URL=", "PUBLIC_RELAY_BASE_URL=", "IDENTITY_AGENT_ENTITY_TYPE=individual")
	c.cmd.Stdout, c.cmd.Stderr = out, out
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.end() })
	c.base = fmt.Sprintf("http://127.0.0.1:%d", port)
	for i := 0; i < 600; i++ {
		req, _ := http.NewRequest("GET", c.base+"/api/controllers", nil)
		req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the core did not serve:\n%s", c.said())
}

// end ends the process as the operating system does, with nothing said to it.
func (c *aRestartableCore) end() {
	if c.cmd != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
		c.cmd = nil
	}
}

// said is what the process logged.
func (c *aRestartableCore) said() string { b, _ := os.ReadFile(c.log); return string(b) }

func (c *aRestartableCore) ask(t *testing.T, method, path, body string, into any) int {
	t.Helper()
	req, _ := http.NewRequest(method, c.base+path, strings.NewReader(body))
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	return c.send(t, req, into)
}

func (c *aRestartableCore) send(t *testing.T, req *http.Request, into any) int {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", req.Method, req.URL.Path, err, c.said())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if into != nil {
		if err := json.Unmarshal(b, into); err != nil {
			t.Fatalf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, b)
		}
	} else if resp.StatusCode != http.StatusOK {
		t.Logf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, b)
	}
	return resp.StatusCode
}

// authorises has the owner authorise a machine.
func (c *aRestartableCore) authorises(t *testing.T, g ControllerGrant) {
	t.Helper()
	body := `{"controller_aid":"` + g.ControllerAID + `","public_key":"` + g.PublicKey + `","label":"` + g.Label + `","grade":"` + string(g.Grade) + `","approval_note":"locked","agent_aid":"` + c.aid + `"}`
	signed := signedFor(t, c.aid, "POST", "/api/controllers", body, testOwnerSeed(), time.Now())
	req, _ := http.NewRequest("POST", c.base+"/api/controllers", strings.NewReader(body))
	req.Header = signed.Header
	if code := c.send(t, req, nil); code != http.StatusOK {
		t.Fatalf("authorising a machine: %d\n%s", code, c.said())
	}
}

// removes has the owner remove a machine, and says where that is said to stand.
func (c *aRestartableCore) removes(t *testing.T, g ControllerGrant) machineRemoval {
	t.Helper()
	var out struct {
		Removal machineRemoval `json:"removal"`
	}
	if code := c.ask(t, "DELETE", "/api/controllers/"+g.ControllerAID, "", &out); code != http.StatusOK {
		t.Fatalf("removing a machine: %d\n%s", code, c.said())
	}
	return out.Removal
}

// asked is what the device that holds the key finds when it asks what waits.
func (c *aRestartableCore) asked(t *testing.T) []map[string]any {
	t.Helper()
	var out struct {
		Requests []map[string]any `json:"requests"`
	}
	if code := c.ask(t, "GET", "/api/signing-requests", "", &out); code != http.StatusOK {
		t.Fatalf("asking what waits: %d", code)
	}
	return out.Requests
}

// deviceSigns has the device sign whatever waits until nothing does, and
// returns what kinds it was asked for.
func (c *aRestartableCore) deviceSigns(t *testing.T) []string {
	t.Helper()
	var kinds []string
	for i := 0; i < 8; i++ {
		kind := c.deviceSignsOne(t)
		if kind == "" {
			return kinds
		}
		kinds = append(kinds, kind)
	}
	t.Fatal("something still waits after eight signatures")
	return nil
}

// deviceSignsOne has the device sign what waits, and returns its kind, or
// nothing where nothing waits.
func (c *aRestartableCore) deviceSignsOne(t *testing.T) string {
	t.Helper()
	waits := c.asked(t)
	if len(waits) == 0 {
		return ""
	}
	parts := map[string]string{}
	for k, v := range waits[0] {
		if s, ok := v.(string); ok && strings.HasSuffix(k, "_b64") && k != "payload_b64" {
			parts[k] = s
		}
	}
	sig, err := c.device.signForAnother(waits[0]["payload_b64"].(string), parts)
	if err != nil {
		t.Fatalf("the device would not sign: %v", err)
	}
	if code := c.ask(t, "POST", "/api/signing-requests/"+waits[0]["id"].(string)+"/fulfil", `{"signature":"`+sig+`"}`, nil); code != http.StatusOK {
		t.Fatalf("handing over the signature: %d\n%s", code, c.said())
	}
	return waits[0]["kind"].(string)
}

// stands is whether the grant said is one that stands for whoever reads the
// identity's published key log at its witness: issued there and not revoked.
func (c *aRestartableCore) stands(t *testing.T, said string) bool {
	t.Helper()
	events, err := c.peer.svc.Store.GetKelEvents(c.aid)
	if err != nil {
		t.Fatal(err)
	}
	issued, revoked := false, false
	for _, ev := range events {
		var body struct {
			A []struct{ I, S string } `json:"a"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) != nil {
			t.Fatalf("the witness holds an event that can't be read")
		}
		for _, a := range body.A {
			if a.I == said {
				issued = issued || a.S == "0"
				revoked = revoked || a.S == "1"
			}
		}
	}
	return issued && !revoked
}

// grantOf is the credential a machine that is authorised holds, other than not.
func (c *aRestartableCore) grantOf(t *testing.T, g ControllerGrant, not ...string) string {
	t.Helper()
	ds, err := store.NewSQLiteStore(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	all, _ := ds.GetCredentials()
	for _, r := range all {
		if r.HolderAID == g.ControllerAID && r.Status == "issued" && !slices.Contains(not, r.SAID) {
			return r.SAID
		}
	}
	t.Fatalf("the machine has no grant in force\n%s", c.said())
	return ""
}

// asGranted has the owner authorise a machine and the device sign what that
// asks for, until whoever reads the published key log finds the grant.
func (c *aRestartableCore) asGranted(t *testing.T, g ControllerGrant) string {
	t.Helper()
	c.authorises(t, g)
	c.deviceSigns(t)
	said := c.grantOf(t, g)
	afterAPass(t, "the witness holds the grant", func() bool { return c.stands(t, said) })
	return said
}

// revocationsAsked is the grants the device is asked to withdraw, as the
// requests waiting for it say them.
func (c *aRestartableCore) revocationsAsked(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, r := range c.asked(t) {
		if r["kind"] != signingKindRevocation {
			t.Fatalf("the device is asked for a %v", r["kind"])
		}
		payload, _ := base64.StdEncoding.DecodeString(r["payload_b64"].(string))
		var body struct {
			A []struct{ I, S string } `json:"a"`
		}
		if json.Unmarshal(payload, &body) != nil || len(body.A) != 1 || body.A[0].S != "1" {
			t.Fatalf("a withdrawal asks to sign %s", payload)
		}
		out = append(out, body.A[0].I)
	}
	return out
}

// activityAbout is the statuses of the rows of the Activity list about asking
// for the withdrawal of said, read once the process has ended.
func activityAbout(t *testing.T, dir, said string) []string {
	t.Helper()
	l, err := activitylog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rows, err := l.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: withdrawalAsked, CorrelationID: said})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.ResultStatus)
	}
	return out
}

// A machine authorised, the Identity Agent ended and started again, and the
// machine removed: the device that holds the key is asked to withdraw its
// grant, the owner is told so, and once it signs nobody who reads the published
// key log finds the grant standing.
func TestAMachineRemovedAfterARestartHasItsGrantWithdrawn(t *testing.T) {
	c := aWitnessedCoreToRun(t)
	c.start(t, thisCore)
	g := grantFor(5, GradeEnrolled)
	said := c.asGranted(t, g)
	c.end()
	c.start(t, thisCore)

	if r := c.removes(t, g); r.State != removalWaitsForTheDevice || r.Withdrawal != "waiting" || r.Credential != said {
		t.Fatalf("the owner is told %+v", r)
	}
	if got := c.revocationsAsked(t); !slices.Equal(got, []string{said}) {
		t.Fatalf("the device is asked to withdraw %v, not %s\n%s", got, said, c.said())
	}
	c.deviceSigns(t)
	afterAPass(t, "the published key log withdraws the grant", func() bool { return !c.stands(t, said) })
	c.end()
	if got := activityAbout(t, c.dir, said); !slices.Equal(got, []string{"ok"}) {
		t.Fatalf("the Activity list says %v of the asking, want it once", got)
	}
}

// leftUnasked makes the grant said, in the data of a core that is ended, what an
// earlier version left of a removal it could not ask for: withdrawing, and kept
// behind nothing.
func (c *aRestartableCore) leftUnasked(t *testing.T, said string) {
	t.Helper()
	ds, err := store.NewSQLiteStore(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	s := &CoreServer{DataDir: c.dir, DataStore: ds}
	if err := ds.UpdateCredentialStatus(said, credentialStatusWithdrawing); err != nil {
		t.Fatal(err)
	}
	if err := s.keepToAsk(pendingIssuance{Spec: grantSpec{Issuer: c.aid}, Revokes: said}, ""); err != nil {
		t.Fatal(err)
	}
}

// forgotten takes a machine off the list in the data of a core that is ended,
// and leaves its grant as it was.
func (c *aRestartableCore) forgotten(t *testing.T, g ControllerGrant, said string) {
	t.Helper()
	s := &CoreServer{DataDir: c.dir}
	if err := s.controllers().Revoke(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	if err := s.controllers().ForgetRemoval(said); err != nil {
		t.Fatal(err)
	}
}

// Two removals an earlier version left with nothing asked of the device, one
// of a machine authorised again since. The Identity Agent asks for each by
// itself, one after another and never twice, says so once for each in the
// Activity list, and leaves the later grant alone.
func TestRemovalsLeftUnaskedAreAskedForByThemselves(t *testing.T) {
	c := aWitnessedCoreToRun(t)
	c.start(t, thisCore)
	gone, back := grantFor(5, GradeEnrolled), grantFor(6, GradeEnrolled)
	left := []string{c.asGranted(t, gone), c.asGranted(t, back)}
	c.end()
	c.forgotten(t, gone, left[0])
	c.forgotten(t, back, left[1])
	c.start(t, thisCore)
	back.Label = "the laptop, again" // a request of its own, however fast this runs
	c.authorises(t, back)
	c.deviceSigns(t)
	stands := c.grantOf(t, back, left...)
	c.end()
	c.leftUnasked(t, left[0])
	c.leftUnasked(t, left[1])
	c.start(t, thisCore)

	var asked []string
	for range left {
		afterAPass(t, "the device is asked by itself", func() bool { return len(c.asked(t)) > 0 })
		time.Sleep(2500 * time.Millisecond) // two ticks more, which ask for nothing twice
		got := c.revocationsAsked(t)
		if len(got) != 1 {
			t.Fatalf("the device is asked for %v at once", got)
		}
		asked = append(asked, got...)
		c.deviceSignsOne(t)
	}
	slices.Sort(asked)
	slices.Sort(left)
	if !slices.Equal(asked, left) {
		t.Fatalf("the device was asked to withdraw %v, want %v", asked, left)
	}
	time.Sleep(2500 * time.Millisecond)
	if got := c.asked(t); len(got) != 0 {
		t.Fatalf("more is asked of the device: %v", got)
	}
	afterAPass(t, "the published key log withdraws both, and not the later grant", func() bool {
		return !c.stands(t, left[0]) && !c.stands(t, left[1]) && c.stands(t, stands)
	})
	c.end()
	for _, said := range left {
		if got := activityAbout(t, c.dir, said); !slices.Equal(got, []string{"ok"}) {
			t.Fatalf("the Activity list says %v of asking for %s, want it once", got, said)
		}
	}
	if got := activityAbout(t, c.dir, stands); len(got) != 0 {
		t.Fatalf("the Activity list says %v of the grant that stands", got)
	}
}

// restarted is the requester's core started again over its data.
func (c *twoCores) restarted(t *testing.T) *CoreServer {
	t.Helper()
	c.requester.s.DataStore.Close()
	c.requester.s = c.openRequester(t)
	return c.requester.s
}

func askingRows(t *testing.T, s *CoreServer, said string) []activitylog.InvocationEvent {
	t.Helper()
	rows, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: withdrawalAsked, CorrelationID: said})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// theOwnerAsksForMore is asset with one capability more, and the owner's signed
// request for it.
func theOwnerAsksForMore(t *testing.T, device *CoreServer, a asset.Asset) (*asset.Asset, coretypes.Authority) {
	t.Helper()
	a.Capabilities = append(slices.Clone(a.Capabilities), "infra.zone.list")
	body, _ := json.Marshal(map[string]any{"capabilities": a.Capabilities})
	path := "/api/mcp/agents/" + a.ID + "/capabilities"
	if a.AssetType == "app" {
		path = "/api/hosted-apps/" + a.ID + "/capabilities"
	}
	owner := device.OwnerRootAID()
	signed := canonicalOwnerRequest(owner, "PUT", path, time.Now().UTC().Format(time.RFC3339), body)
	sig, err := login.SignString(signed, testOwnerSeed())
	if err != nil {
		t.Fatal(err)
	}
	return &a, coretypes.Authority{About: a.ID, Request: &coretypes.SignedRequest{
		Kind: "owner", Signer: owner, Signed: signed, Signature: sig, Body: string(body)}}
}

// The grant of an AI agent, or of an app, issued before the Identity Agent was
// started again: replaced by one that gives more, or ended with what holds it,
// it is withdrawn in the published key log, and the grant replacing it stands.
// One an earlier version marked superseded, with nothing asked of the device,
// is asked for as well, once, and one the key log withdraws already is not.
func TestACapabilityGrantIsWithdrawnAfterARestart(t *testing.T) {
	still := GrantKind{StillWhatItGrants: func(*CoreServer, *authorisation.ToSign) error { return nil }}
	for _, kind := range []string{"ai_agent", "app"} {
		for _, how := range []string{"replaced", "ended", "left superseded"} {
			t.Run(kind+" "+how, func(t *testing.T) {
				onlyAddons(t, Addon{Name: "test assets", GrantKinds: map[*schemas.AssetGrant]GrantKind{
					schemas.AIAgentGrant: still, schemas.AppGrant: still}})
				device := newControllerWorld(t).s
				var a *asset.Asset
				var err error
				if kind == "app" {
					a, err = device.assetHandler.ProvisionAppAsset("Helper", []string{"system.info.read"}, nil, nil, nil)
				} else {
					a, err = device.assetHandler.ProvisionAgentAsset("Helper", []string{"system.info.read"}, nil, nil, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				old, err := device.issueCapabilityGrant(a, coretypes.Authority{})
				if err != nil {
					t.Fatal(err)
				}
				c := twoCoresOf(t, device)
				s := c.requester.s // started over the record, with the grant made before
				switch how {
				case "replaced":
					more, by := theOwnerAsksForMore(t, device, *a)
					if _, err := s.issueCapabilityGrant(more, by); !errors.Is(err, errKeyElsewhere) {
						t.Fatalf("the changed grant: %v", err)
					}
				case "ended":
					rec, _ := s.DataStore.GetCredential(old)
					if _, status, err := s.withdrawCredential(rec); err != nil || status != credentialStatusWithdrawing {
						t.Fatalf("ending it: %q, %v", status, err)
					}
				case "left superseded":
					s.DataStore.UpdateCredentialStatus(old, credentialStatusSuperseded)
					s.tick()
					s.tick()
					if reqs := waiting(t, s); len(reqs) != 1 || reqs[0].Kind != signingKindRevocation {
						t.Fatalf("the device is asked for %+v", reqs)
					}
					noun := map[string]string{"ai_agent": "AI agent", "app": "app"}[kind]
					if !strings.HasPrefix(waiting(t, s)[0].Summary, "Withdraw the grant to the "+noun+` "Helper", which may do: "system.info.read", issued on `) {
						t.Fatalf("the device reads %q", waiting(t, s)[0].Summary)
					}
				}
				c.signAll(t)
				c.logsAgree(t)
				events, _ := device.DataStore.GetEvents(s.OwnerRootAID())
				if !anchorsSealOf(events, old, "1") {
					rec, _ := s.DataStore.GetCredential(old)
					t.Fatalf("the published key log does not withdraw the grant, which reads %q here", rec.Status)
				}
				if rows := askingRows(t, s, old); len(rows) != 1 || rows[0].ResultStatus != "ok" {
					t.Fatalf("the Activity list says %+v of the asking, want it once", rows)
				}
				stand := s.grantsHeldBy(a.PairwiseAID, true)
				if want := map[bool]int{true: 1, false: 0}[how == "replaced"]; len(stand) != want {
					t.Fatalf("%d grants stand here, want %d", len(stand), want)
				}
				for _, g := range stand {
					if g.SAID == old || anchorsSealOf(events, g.SAID, "1") {
						t.Fatalf("the grant that replaced it does not stand: %s", g.SAID)
					}
				}
				s.DataStore.UpdateCredentialStatus(old, credentialStatusSuperseded)
				s.tick()
				if reqs := waiting(t, s); len(reqs) != 0 {
					t.Fatalf("a grant the key log withdraws is asked for again: %+v", reqs)
				}
				if rec, _ := s.DataStore.GetCredential(old); rec.Status != "revoked" {
					t.Fatalf("a grant the key log withdraws reads %q", rec.Status)
				}
			})
		}
	}
}

// A grant whose record names its registry and not its issuance is withdrawn
// all the same: the key log says which event issued it.
func TestAGrantWhoseRecordDoesNotNameItsIssuanceIsWithdrawn(t *testing.T) {
	c := newTwoCores(t)
	a := grantFor(5, GradeEnrolled)
	said := c.grantedOnBoth(t, a)
	recordDB(t, c.requester.s).Exec(`UPDATE credentials SET iss_said = '' WHERE said = ?`, said)
	s := c.restarted(t)
	if err := s.revokeController(a.ControllerAID); err != nil {
		t.Fatal(err)
	}
	c.signAll(t)
	c.logsAgree(t)
	if events, _ := c.device.DataStore.GetEvents(s.OwnerRootAID()); !anchorsSealOf(events, said, "1") {
		t.Fatal("the published key log does not withdraw it")
	}
}

// The Activity list says the device was asked only once it was: the withdrawal
// of a second machine, which waits behind the first, is not said to be asked.
func TestAWithdrawalKeptBehindIsNotSaidToBeAsked(t *testing.T) {
	c := newTwoCores(t)
	first, second := grantFor(5, GradeEnrolled), grantFor(6, GradeEnrolled)
	one, two := c.grantedOnBoth(t, first), c.grantedOnBoth(t, second)
	s := c.restarted(t)
	for _, g := range []ControllerGrant{first, second} {
		if err := s.revokeController(g.ControllerAID); err != nil {
			t.Fatal(err)
		}
	}
	if a, b := askingRows(t, s, one), askingRows(t, s, two); len(a) != 1 || len(b) != 0 {
		t.Fatalf("with the first asked for, the Activity list says %+v of it and %+v of the second", a, b)
	}
	withdrawingListed(t, s, second.ControllerAID, "queued")
	c.signAll(t)
	c.logsAgree(t)
	if b := askingRows(t, s, two); len(b) != 1 || b[0].ResultStatus != "ok" {
		t.Fatalf("once the second is asked for, the Activity list says %+v", b)
	}
}

// A withdrawal that can't be asked for is said to the owner as that, where the
// removals are listed and once in the Activity list, and never as queued.
func TestAWithdrawalThatCannotBeAskedForIsSaid(t *testing.T) {
	c := newTwoCores(t)
	a := grantFor(5, GradeEnrolled)
	said := c.grantedOnBoth(t, a)
	s := c.requester.s
	rec, _ := s.DataStore.GetCredential(said)
	never := *rec
	never.SAID, never.HolderAID, never.Status = "Enever-issued", "Bmachine", "issued"
	if err := s.DataStore.SaveCredential(never); err != nil {
		t.Fatal(err)
	}
	replaced := never
	replaced.SAID, replaced.HolderAID, replaced.Status = "Enever-issued-either", "Bother", credentialStatusSuperseded
	if err := s.DataStore.SaveCredential(replaced); err != nil {
		t.Fatal(err)
	}
	s.withdrawOrSay(never.SAID)
	withdrawingListed(t, s, never.HolderAID, "not_asked")
	for range 3 {
		s.tick()
	}
	if reqs := waiting(t, s); len(reqs) != 0 {
		t.Fatalf("the device is asked for what it would refuse: %+v", reqs)
	}
	withdrawingListed(t, s, never.HolderAID, "not_asked")
	if rows := askingRows(t, s, never.SAID); len(rows) != 1 || rows[0].ResultStatus != "error" || !strings.Contains(rows[0].Reason, "ever issued") {
		t.Fatalf("the Activity list says %+v", rows)
	}
	if got, _ := s.DataStore.GetCredential(replaced.SAID); got.Status != credentialStatusSuperseded {
		t.Fatalf("a replaced grant the key log never issued reads %q, with nothing to withdraw", got.Status)
	}
}
