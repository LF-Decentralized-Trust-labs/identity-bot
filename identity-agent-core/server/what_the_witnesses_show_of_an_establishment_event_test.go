package server

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/witness"
)

// noLaterEstablishmentWitnessed, asked directly, of one witness that must
// receipt (n-t+1 is one), each case failing with the check it names switched
// off:
//   - a copy that never reaches the establishment event shows nothing, so
//     abandoning is refused as too few (fails where any copy counts);
//   - interactions after the event count for nothing against it, so a copy
//     holding the event and an interaction after it shows that no later
//     establishment event is in force (fails where any event after it refuses);
//   - a copy holding an establishment event after it refuses outright.
func TestWhatTheWitnessesShowOfAnEstablishmentEvent(t *testing.T) {
	type world struct {
		s       *CoreServer
		org     *rotatingController
		w       *peerAgent
		records []map[string]interface{}
		icp     *keri.Event
	}
	aWorld := func(t *testing.T) *world {
		w := startPeer(t, "w")
		org := newRotatingControllerWitnessedByToad(t, "subject", 1, w.witnessKey)
		w.willWitnessFor(t, org.aid)
		if err := w.takes(t, org.aid, org.icpRaw, org.icpSig); err != nil {
			t.Fatalf("the witness would not take the inception: %v", err)
		}
		withThePool(t, witness.BootstrapWitness{AID: "EA", WitnessKey: w.witnessKey, URL: servedThroughTheRealRouter(t, w), Operator: "tests"})
		icp, err := keri.ParseEvent(org.icpRaw)
		if err != nil {
			t.Fatal(err)
		}
		return &world{s: &CoreServer{}, org: org, w: w, icp: icp,
			records: []map[string]interface{}{{"raw_bytes_b64": base64.StdEncoding.EncodeToString(org.icpRaw), "cesr_signatures": []string{org.icpSig}}}}
	}
	rotation := func(t *testing.T, x *world) ([]byte, string) {
		p1, _ := x.org.signers[1].PublicKey()
		p2, _ := x.org.signers[2].PublicKey()
		rot, err := x.org.eng.Rotate(drivers.RotationRequest{Name: x.org.name, NewPublicKey: p1, NewNextPublicKey: p2})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(rot.RawBytesB64)
		return raw, sign(t, x.org.signers[1], raw)
	}

	t.Run("a copy that never reaches the event", func(t *testing.T) {
		x := aWorld(t)
		raw, sig := rotation(t, x)
		rot, _ := keri.ParseEvent(raw)
		// The organisation shows the rotation; the witness holds only the
		// inception.
		records := append(x.records, map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signatures": []string{sig}})
		why, code := x.s.noLaterEstablishmentWitnessed(x.org.aid, records, establishmentOf(rot))
		if !strings.Contains(why, "too few") || code != http.StatusServiceUnavailable {
			t.Fatalf("a copy that never reaches the rotation was answered %q (%d), want too few", why, code)
		}
	})

	t.Run("an interaction after it", func(t *testing.T) {
		x := aWorld(t)
		ixn, err := x.org.eng.Interact(x.org.name, []interface{}{map[string]interface{}{"i": x.org.aid, "s": "0", "d": x.org.icpSAID}})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(ixn.RawBytesB64)
		if err := x.w.takes(t, x.org.aid, raw, sign(t, x.org.signers[0], raw)); err != nil {
			t.Fatalf("the witness would not take the interaction: %v", err)
		}
		if why, _ := x.s.noLaterEstablishmentWitnessed(x.org.aid, x.records, establishmentOf(x.icp)); why != "" {
			t.Fatalf("a copy holding the inception and an interaction after it was answered %q, want shown", why)
		}
	})

	t.Run("an establishment event after it", func(t *testing.T) {
		x := aWorld(t)
		raw, sig := rotation(t, x)
		if err := x.w.takes(t, x.org.aid, raw, sig); err != nil {
			t.Fatalf("the witness would not take the rotation: %v", err)
		}
		why, code := x.s.noLaterEstablishmentWitnessed(x.org.aid, x.records, establishmentOf(x.icp))
		if !strings.Contains(why, "establishment event after") || code != http.StatusConflict {
			t.Fatalf("a copy holding a rotation after the inception was answered %q (%d), want refused", why, code)
		}
	})
}
