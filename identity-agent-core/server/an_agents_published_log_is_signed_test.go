package server

import (
	"encoding/base64"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
)

// An AI agent whose key this Identity Agent derived publishes its log with its
// own signature over each event, so the log verifies to somebody holding only
// what was served.
func TestAnAgentsPublishedLogCarriesItsOwnSignature(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	pub, nextPub, err := asset.DeriveAssetKeypair(s.DataDir, asset.Asset{ID: "a9e47000000000000000000000000007", KeyScheme: asset.KeySchemeOfTheContract})
	if err != nil {
		t.Fatal(err)
	}
	e := keriengine.New()
	rootPub, rootNext, _ := asset.DeriveAssetKeypair(s.DataDir, asset.Asset{ID: "0a4e7000000000000000000000000099", KeyScheme: asset.KeySchemeOfTheContract})
	rootSeed, _ := asset.AssetSigningSeed(s.DataDir, asset.Asset{ID: "0a4e7000000000000000000000000099", KeyScheme: asset.KeySchemeOfTheContract})
	signsWithSeeds(e, rootSeed)
	if _, err := e.CreateInceptionNamed(iacrypto.VerkeyQB64(rootPub), iacrypto.VerkeyQB64(rootNext), "owner"); err != nil {
		t.Fatal(err)
	}
	dip, err := e.CreateDelegatedInception(iacrypto.VerkeyQB64(pub), iacrypto.VerkeyQB64(nextPub), "Research assistant", "owner", asset.FoundingSigner(s.DataDir, asset.Asset{ID: "a9e47000000000000000000000000007", KeyScheme: asset.KeySchemeOfTheContract}))
	if err != nil {
		t.Fatal(err)
	}
	a := asset.Asset{ID: "a9e47000000000000000000000000007", PairwiseAID: dip.AID, KeyScheme: asset.KeySchemeOfTheContract, DisplayName: "Research assistant"}

	rawEvents, sigs := asset.PublishedLog(s.DataDir, a, []string{dip.RawBytesB64})
	if sigs[0] == "" {
		t.Fatal("the agent's inception is served unsigned")
	}
	raw, _ := base64.StdEncoding.DecodeString(rawEvents[0])
	got, err := drivers.ValidateKELFromBytes(drivers.ValidateKELInput{
		AID: dip.AID, RawEvents: [][]byte{raw}, Signatures: drivers.OneSignatureEach(sigs),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.KelVerified || got.EventsUnsigned != 0 {
		t.Fatalf("the served log did not verify against the agent's own key: %+v", got)
	}

	// A machine-enrolled asset's key is on its own machine: nothing is invented.
	_, none := asset.PublishedLog(s.DataDir, asset.Asset{PairwiseAID: dip.AID}, []string{dip.RawBytesB64})
	if none[0] != "" {
		t.Fatal("a signature was produced for an asset whose key this agent does not hold")
	}
}
