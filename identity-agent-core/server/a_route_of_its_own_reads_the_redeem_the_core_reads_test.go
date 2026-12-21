package server_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"identity-agent-core/server"
)

// A project that keeps a roster of its own mounts its own redeem route. It
// reads the redeem as the core's SignerRedeemRequest, with what only it keeps
// beside it, and hands the core Acceptance. Every field the core reads then
// reaches the core, with no list of them kept outside this package.

type aRosterOfItsOwnRedeem struct {
	server.SignerRedeemRequest
	Photo string `json:"photo"`
}

func TestARouteOfItsOwnPassesOnEveryFieldTheCoreReads(t *testing.T) {
	// A redeem as a device sends it: every field the core's request names,
	// found by its JSON name, plus the photo.
	sent := map[string]any{"photo": "a picture"}
	var name func(reflect.Type)
	name = func(ty reflect.Type) {
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			if f.Anonymous {
				name(f.Type)
				continue
			}
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			switch f.Type.Kind() {
			case reflect.String:
				sent[tag] = "value of " + tag
			case reflect.Slice:
				sent[tag] = []map[string]any{{"t": "icp"}}
			default:
				t.Fatalf("%s is a %s, which this test does not send: extend it", tag, f.Type.Kind())
			}
		}
	}
	name(reflect.TypeOf(server.SignerRedeemRequest{}))
	body, _ := json.Marshal(sent)

	var got aRosterOfItsOwnRedeem
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Photo != "a picture" {
		t.Fatalf("the route's own field was not read: %q", got.Photo)
	}
	if err := got.Missing(); err != nil {
		t.Fatalf("a whole redeem is refused as missing a field: %v", err)
	}
	var unset []string
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		for i := 0; i < v.NumField(); i++ {
			f, n := v.Field(i), path+v.Type().Field(i).Name
			if f.Kind() == reflect.Struct {
				walk(f, n+".")
				continue
			}
			if f.IsZero() {
				unset = append(unset, n)
			}
		}
	}
	walk(reflect.ValueOf(got.Acceptance("the invitation's code")), "")
	if len(unset) != 0 {
		t.Fatalf("the core reads fields of a redeem that did not reach it: %v", unset)
	}
}

func TestARedeemWithoutWhatEveryRedeemNeedsIsMissingIt(t *testing.T) {
	whole := server.SignerRedeemRequest{PairwiseAID: "EOwner", VouchSig: "a vouch", PublicKey: "a key"}
	if err := whole.Missing(); err != nil {
		t.Fatalf("a redeem with all three is refused: %v", err)
	}
	for field, without := range map[string]func(server.SignerRedeemRequest) server.SignerRedeemRequest{
		"pairwise_aid": func(b server.SignerRedeemRequest) server.SignerRedeemRequest { b.PairwiseAID = ""; return b },
		"vouch_sig":    func(b server.SignerRedeemRequest) server.SignerRedeemRequest { b.VouchSig = ""; return b },
		"public_key":   func(b server.SignerRedeemRequest) server.SignerRedeemRequest { b.PublicKey = ""; return b },
	} {
		if err := without(whole).Missing(); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("a redeem without %s: %v, want a refusal naming it", field, err)
		}
	}
}
