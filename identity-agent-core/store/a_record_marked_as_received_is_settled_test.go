package store

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/schemas"
)

// aMarkedRecord is an issuer's record, with its anchor, that has the status of a
// received credential. One in a registry has it in its contents alone,
// and its record names none.
func aMarkedRecord(t *testing.T, says, status, registry string) CredentialRecord {
	t.Helper()
	return aMarkedRecordOf(t, "Eschema", says, status, registry)
}

// aMarkedRecordOf is aMarkedRecord of a credential of one schema.
func aMarkedRecordOf(t *testing.T, schema, says, status, registry string) CredentialRecord {
	t.Helper()
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: schema, Issuer: "Eown", Recipient: "Eholder of " + says,
		Registry: registry, Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","says":"` + says + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return CredentialRecord{SAID: cred.SAID, IssuerAID: "Eown", HolderAID: cred.Recipient, SchemaSAID: schema,
		AcdcJson: base64.StdEncoding.EncodeToString(raw), IxnSAID: "Eixn", IssuedAt: "2026-01-01T00:00:00Z", Status: status, Format: "acdc"}
}

type settler interface {
	credentialKeeper
	SettleCredentials() (SettledCredentials, error)
	EndCredentialsNotKnown(saids []string) error
}

// settle settles, and returns those nothing shows to stand.
func settle(t *testing.T, s credentialKeeper) (notKnown []string) {
	t.Helper()
	did, err := s.(settler).SettleCredentials()
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range did.NotKnown {
		if now := kept(t, s, rec.SAID); now != rec {
			t.Errorf("one left to be ended is given as %+v, and kept as %+v", rec, now)
		}
		notKnown = append(notKnown, rec.SAID)
	}
	return notKnown
}

func end(t *testing.T, s credentialKeeper, saids ...string) {
	t.Helper()
	if err := s.(settler).EndCredentialsNotKnown(saids); err != nil {
		t.Fatal(err)
	}
}

func issuing(said string) string {
	return `{"i":"` + said + `","s":"0","d":"` + said + `"}`
}

func revocation(said string) string {
	return `{"i":"` + said + `","s":"1","d":"Erevocation"}`
}

// itsRegistryLogHolds adds events to a credential's log in the registry Eregistry.
func itsRegistryLogHolds(t *testing.T, s *SQLiteStore, said string, kinds ...string) {
	t.Helper()
	for seq, kind := range kinds {
		if _, err := s.db.Exec(`INSERT INTO credential_tel_events (registry_said, acdc_said, seq, said, kind, raw_b64)
			VALUES ('Eregistry', ?, ?, ?, ?, '')`, said, seq, "E"+kind+" of "+said, kind); err != nil {
			t.Fatal(err)
		}
	}
}

// What the key log does not show is left as it is, until it does. One issued
// outside a registry is left too and named, and is recorded as revoked only when
// that is asked for.
func TestARecordMarkedAsReceivedIsSettledByTheKeyLog(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		for _, status := range []string{CredentialPendingInbound, CredentialReceived, CredentialUnchecked} {
			outside, revoked := aMarkedRecord(t, status+" outside", status, ""), aMarkedRecord(t, status+" revoked", status, "Eregistry")
			notInTheLog, noRegistryLog := aMarkedRecord(t, status+" not in the log", status, ""), aMarkedRecord(t, status+" no registry log", status, "Eregistry")
			elsewhere, unnamed := aMarkedRecord(t, status+" elsewhere", status, ""), aMarkedRecord(t, status+" unnamed", status, "")
			elsewhere.IssuerAID = "Esomebody"
			unnamed.AcdcJson = "x"
			for _, rec := range []CredentialRecord{outside, revoked, notInTheLog, noRegistryLog, elsewhere, unnamed} {
				asItStood(t, s, rec)
			}
			for _, rec := range []CredentialRecord{outside, revoked, noRegistryLog, unnamed} {
				itsLogSeals(t, s, "Eown", issuing(rec.SAID))
			}
			itsLogSeals(t, s, "Eown", revocation(revoked.SAID))
			// Settled twice: the second time finds what the first left. Ending
			// one is of no other, and none whose log may still show it is ended.
			revoked.Status = "revoked"
			for i := range 4 {
				switch none := settle(t, s); {
				case i < 2 && !slices.Equal(none, []string{outside.SAID}):
					t.Errorf("not known: %v", none)
				case i == 1:
					end(t, s, noRegistryLog.SAID, notInTheLog.SAID)
				case i == 2:
					end(t, s, outside.SAID)
					outside.Status = "revoked"
				case i == 3 && len(none) != 0:
					t.Errorf("once ended, not known: %v", none)
				}
				for _, want := range []CredentialRecord{outside, revoked, notInTheLog, noRegistryLog, elsewhere, unnamed} {
					if now := kept(t, s, want.SAID); now != want {
						t.Errorf("want %+v\ngot  %+v", want, now)
					}
				}
			}
			itsLogSeals(t, s, "Eown", issuing(notInTheLog.SAID))
			if none := settle(t, s); !slices.Equal(none, []string{notInTheLog.SAID}) {
				t.Errorf("once the log holds it, not known: %v", none)
			}
			end(t, s, notInTheLog.SAID)
			if err := s.DeleteCredential(outside.SAID); !errors.Is(err, ErrCredentialRecordStays) {
				t.Errorf("deleting it: %v", err)
			}
		}
	})
}

// One issued in a registry whose log is kept is settled by that log, and its
// record names its registry again.
func TestARecordMarkedAsReceivedIsSettledByItsRegistry(t *testing.T) {
	_, s := openStore(t)
	issuerKeptHere(t, s, "Eown")
	const notKnown = "not known"
	want := map[string]string{}
	addOf := func(schema, says, status string, kinds ...string) CredentialRecord {
		rec := aMarkedRecordOf(t, schema, says, CredentialPendingInbound, "Eregistry")
		asItStood(t, s, rec)
		itsLogSeals(t, s, "Eown", issuing(rec.SAID))
		itsRegistryLogHolds(t, s, rec.SAID, kinds...)
		want[rec.SAID] = status
		return rec
	}
	add := func(says, status string, kinds ...string) CredentialRecord {
		return addOf("Eschema", says, status, kinds...)
	}
	// That no log holds a withdrawal does not show that it stands.
	add("no withdrawal in a log", notKnown, "iss")
	add("revoked in the registry alone", "revoked", "iss", "rev")
	asked := add("its withdrawal is asked for", "withdrawing", "iss")
	named := add("another names it", notKnown, "iss")
	for id, body := range map[string]string{"1": `{"kind":"grant-revocation","revokes":"` + asked.SAID + `"}`,
		"2": `{"kind":"grant","spec":{"edge":"` + named.SAID + `"}}`, "3": `not JSON ` + named.SAID} {
		if err := s.SavePendingIssuance(id, body); err != nil {
			t.Fatal(err)
		}
	}
	// Its holder was given another grant of its kind, in any version of it. One
	// of another kind takes nobody's place.
	grant, first, app := schemas.AIAgentGrant.Schema.SAID, schemas.AIAgentGrantV1.Schema.SAID, schemas.AppGrant.Schema.SAID
	for says, c := range map[string]struct{ schema, other, status string }{
		"another version":  {first, grant, "superseded"},
		"the same version": {app, app, "superseded"},
		"a machine again":  {schemas.ControllerGrantV11.Schema.SAID, schemas.ControllerGrant.Schema.SAID, "superseded"},
		"an app's grant":   {grant, app, notKnown},
		"a body":           {grant, schemas.AIAgentBody.Schema.SAID, notKnown},
		"another body":     {schemas.AppBody.Schema.SAID, schemas.AppBody.Schema.SAID, notKnown},
		"a guardianship":   {schemas.EmployeeAuthorization.SAID, schemas.Guardianship.SAID, notKnown},
		"employment again": {schemas.EmployeeAuthorization.SAID, schemas.EmployeeAuthorization.SAID, notKnown},
		"something else":   {"Eschema", "Eschema", notKnown},
	} {
		rec := addOf(c.schema, "given "+says, c.status, "iss")
		other := aMarkedRecordOf(t, c.other, "the other: "+says, "issued", "Eregistry")
		other.HolderAID, other.IssuedAt = rec.HolderAID, "2026-01-01T00:00:00.5Z"
		asItStood(t, s, other)
		itsLogSeals(t, s, "Eown", issuing(other.SAID))
		want[other.SAID] = "issued"
	}
	for _, said := range settle(t, s) {
		if want[said] != notKnown {
			t.Errorf("%s: not known, and not %s", kept(t, s, said).HolderAID, want[said])
		}
		end(t, s, said)
		want[said] = "revoked"
	}
	for said, status := range want {
		now := kept(t, s, said)
		if now.Status != status {
			t.Errorf("%s: it is %s, not %s", now.HolderAID, now.Status, status)
		}
		if now.IssuedAt == "2026-01-01T00:00:00Z" && (now.RegistrySAID != "Eregistry" || now.IssSAID != "Eiss of "+said) {
			t.Errorf("%s: its registry is %q, its issuing %q", now.HolderAID, now.RegistrySAID, now.IssSAID)
		}
	}
}

// A record revoked while it named no registry names the one it was issued in
// again, once, and nothing else of it changes. Any other revoked record stays as
// it is.
func TestARevokedRecordNamesItsRegistryAgain(t *testing.T) {
	_, s := openStore(t)
	issuerKeptHere(t, s, "Eown")
	was, want := map[string]CredentialRecord{}, map[string]CredentialRecord{}
	add := func(says, registry string, putBack bool, change func(*CredentialRecord), kinds ...string) {
		rec := aMarkedRecord(t, says, "revoked", registry)
		if change != nil {
			change(&rec)
		}
		asItStood(t, s, rec)
		if says != "not in the key log" {
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
		}
		itsRegistryLogHolds(t, s, rec.SAID, kinds...)
		was[says] = rec
		if putBack {
			rec.RegistrySAID, rec.IssSAID = "Eregistry", "Eiss of "+rec.SAID
		}
		want[says] = rec
	}
	add("in its record alone", "Eregistry", true, nil, "iss")
	add("in its registry too", "Eregistry", true, nil, "iss", "rev")
	add("no registry log", "Eregistry", false, nil)
	add("a log without its issuing", "Eregistry", false, nil, "rev")
	add("its contents name no registry", "", false, nil, "iss")
	add("not in the key log", "Eregistry", false, nil, "iss")
	add("its contents cannot be read", "Eregistry", false, func(r *CredentialRecord) { r.AcdcJson = "x" }, "iss")
	add("somebody else's", "Eregistry", false, func(r *CredentialRecord) { r.IssuerAID = "Esomebody" }, "iss")
	add("its registry on record", "Eregistry", false, func(r *CredentialRecord) { r.RegistrySAID, r.IssSAID = "Eanother", "Eits issuing" }, "iss")
	for i, settled := range []int{2, 0} {
		did, err := s.SettleCredentials()
		if err != nil || did.To["revoked"] != settled || len(did.NotKnown) != 0 {
			t.Errorf("time %d: %+v (%v)", i+1, did, err)
		}
		for says := range was {
			if now := kept(t, s, was[says].SAID); now != want[says] {
				t.Errorf("%s: want %+v\ngot  %+v", says, want[says], now)
			}
		}
	}
}

// A record that stands and names no registry names the one it was issued in again,
// once, and nothing else of it changes. It does so only where the credential's own
// contents and that registry's log both show it, and never where a log holds its
// withdrawal or another stands in its place. One whose withdrawal is asked for is
// recorded as withdrawing.
func TestARecordThatStandsNamesItsRegistryAgain(t *testing.T) {
	_, s := openStore(t)
	issuerKeptHere(t, s, "Eown")
	want := map[string]CredentialRecord{}
	putBack := 0
	grant := schemas.AIAgentGrant.Schema.SAID
	add := func(says, status, registry string, again bool, change func(*CredentialRecord), kinds ...string) CredentialRecord {
		rec := aMarkedRecordOf(t, grant, says, status, registry)
		if change != nil {
			change(&rec)
		}
		asItStood(t, s, rec)
		if says != "not in the key log" {
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
		}
		itsRegistryLogHolds(t, s, rec.SAID, kinds...)
		if again {
			putBack++
			rec.RegistrySAID, rec.IssSAID = "Eregistry", "Eiss of "+rec.SAID
		}
		want[says] = rec
		return rec
	}
	for _, status := range []string{"issued", "valid", "active", ""} {
		add("it stands as "+status, status, "Eregistry", true, nil, "iss")
	}
	add("a made-up registry", "issued", "Emade-up", false, nil, "iss")
	add("no registry log", "issued", "Eregistry", false, nil)
	add("a log without its issuing", "issued", "Eregistry", false, nil, "rev")
	add("its contents name no registry", "issued", "", false, nil, "iss")
	add("its contents cannot be read", "issued", "Eregistry", false, func(r *CredentialRecord) { r.AcdcJson = "x" }, "iss")
	add("not in the key log", "issued", "Eregistry", false, nil, "iss")
	add("somebody else's", "issued", "Eregistry", false, func(r *CredentialRecord) { r.IssuerAID = "Esomebody" }, "iss")
	add("the registry holds its withdrawal", "issued", "Eregistry", false, nil, "iss", "rev")
	keyLogRevokes := add("the key log holds its withdrawal", "issued", "Eregistry", false, nil, "iss")
	itsLogSeals(t, s, "Eown", revocation(keyLogRevokes.SAID))
	// That one is recorded as revoked, the first time.
	keyLogRevokes.Status, keyLogRevokes.RegistrySAID, keyLogRevokes.IssSAID = "revoked", "Eregistry", "Eiss of "+keyLogRevokes.SAID
	want["the key log holds its withdrawal"] = keyLogRevokes
	for _, status := range []string{"withdrawing", "superseded", "discarded", "a status nobody knows"} {
		add("it is "+status, status, "Eregistry", false, nil, "iss")
	}
	asked := add("its withdrawal is asked for", "issued", "Eregistry", false, nil, "iss")
	if err := s.SavePendingIssuance("1", `{"kind":"grant-revocation","revokes":"`+asked.SAID+`"}`); err != nil {
		t.Fatal(err)
	}
	// That one is recorded as withdrawing, the first time.
	asked.Status, asked.RegistrySAID, asked.IssSAID = "withdrawing", "Eregistry", "Eiss of "+asked.SAID
	want["its withdrawal is asked for"] = asked
	add("replaced", "issued", "Eregistry", false, func(r *CredentialRecord) { r.HolderAID = "Ean AI agent" }, "iss")
	add("what replaced it", "issued", "Eregistry", true, func(r *CredentialRecord) { r.HolderAID = "Ean AI agent" }, "iss")
	// Once replaced it stays so, whatever became of what replaced it.
	var askedOfTheOwner string
	for _, became := range []string{"revoked", "withdrawing", "superseded", "discarded", CredentialReceived} {
		holder := func(r *CredentialRecord) { r.HolderAID = "Ean AI agent whose newer grant is " + became }
		add("replaced by one now "+became, "issued", "Eregistry", false, holder, "iss")
		newer := aMarkedRecordOf(t, grant, "the newer, "+became, became, "Eregistry")
		holder(&newer)
		newer.RegistrySAID, newer.IssSAID = "Eregistry", "Eiss of "+newer.SAID
		asItStood(t, s, newer)
		itsLogSeals(t, s, "Eown", issuing(newer.SAID))
		itsRegistryLogHolds(t, s, newer.SAID, "iss")
		if became == "revoked" {
			itsLogSeals(t, s, "Eown", revocation(newer.SAID))
		}
		if became == CredentialReceived {
			askedOfTheOwner = newer.SAID // nothing shows that it stands
		}
	}
	for i, named := range []int{putBack, 0} {
		did, err := s.SettleCredentials()
		if err != nil || did.NamedAgain != named || len(did.To) != 2-2*i || did.Ended != 2-2*i || did.To["revoked"] != 1-i || did.To["withdrawing"] != 1-i || len(did.NotKnown) != 1 || did.NotKnown[0].SAID != askedOfTheOwner {
			t.Errorf("time %d: %+v (%v), want %d named again and %d revoked", i+1, did, err, named, 1-i)
		}
		for says, rec := range want {
			if now := kept(t, s, rec.SAID); now != rec {
				t.Errorf("%s: want %+v\ngot  %+v", says, rec, now)
			}
		}
	}
}

// The files hold no registry's log, so nothing there shows which registry a
// record that names none was issued in, and it stays as it is.
func TestTheFilesGiveNoRecordItsRegistryAgain(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		rec := aMarkedRecord(t, "stands", "issued", "Eregistry")
		asItStood(t, s, rec)
		itsLogSeals(t, s, "Eown", issuing(rec.SAID))
		if none := settle(t, s); len(none) != 0 {
			t.Errorf("not known: %v", none)
		}
		if now := kept(t, s, rec.SAID); now != rec {
			t.Errorf("it became %+v", now)
		}
	})
}

// Of two grants of one kind and one second, the one the key log anchors later
// takes the other's place, while it stands. One that is withdrawn, or is not
// known to stand itself, takes nobody's.
func TestAGrantIsReplacedByALaterOneThatStands(t *testing.T) {
	grant := schemas.ControllerGrant.Schema.SAID
	const waiting, notKnown = CredentialReceived, "not known"
	for _, c := range []struct {
		name, first, second   string // the two records, as the log anchors them
		revoked               string // the one the key log revokes
		wantFirst, wantSecond string
	}{
		{"the later one stands", waiting, "issued", "", "superseded", "issued"},
		{"the earlier one stands", "issued", waiting, "", "issued", notKnown},
		{"the later one is revoked", waiting, "revoked", "", notKnown, "revoked"},
		{"the later one was discarded", waiting, "discarded", "", notKnown, "discarded"},
		{"the later one is being withdrawn", waiting, "withdrawing", "", notKnown, "withdrawing"},
		{"the later one was replaced", waiting, "superseded", "", notKnown, "superseded"},
		{"the key log revokes the later one", waiting, "issued", "second", notKnown, "revoked"},
		{"both to be settled", waiting, waiting, "", notKnown, notKnown},
		{"both to be settled, the later one revoked", waiting, waiting, "second", notKnown, "revoked"},
	} {
		// Kept in either order, only the log's order counts.
		for _, turned := range []bool{false, true} {
			_, s := openStore(t)
			issuerKeptHere(t, s, "Eown")
			first, second := aMarkedRecordOf(t, grant, "first", c.first, "Eregistry"), aMarkedRecordOf(t, grant, "second", c.second, "Eregistry")
			second.HolderAID = first.HolderAID
			recs := []CredentialRecord{first, second}
			for _, rec := range recs {
				itsLogSeals(t, s, "Eown", issuing(rec.SAID))
				itsRegistryLogHolds(t, s, rec.SAID, "iss")
			}
			if turned {
				slices.Reverse(recs)
			}
			for _, rec := range recs {
				asItStood(t, s, rec)
			}
			said := map[string]string{"first": first.SAID, "second": second.SAID}
			if c.revoked != "" {
				itsLogSeals(t, s, "Eown", revocation(said[c.revoked]))
			}
			none := settle(t, s)
			for rec, want := range map[CredentialRecord]string{first: c.wantFirst, second: c.wantSecond} {
				got := kept(t, s, rec.SAID).Status
				if slices.Contains(none, rec.SAID) {
					got = notKnown
				}
				if got != want {
					t.Errorf("%s (turned %v): %s is %s, not %s", c.name, turned, rec.HolderAID, got, want)
				}
			}
		}
	}
}

// An event of the key log that names it and cannot be read decides nothing.
func TestAnUnreadableKeyLogSettlesNothing(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		rec := aMarkedRecord(t, "waits", CredentialPendingInbound, "")
		issuerKeptHere(t, s, "Eown", rec.SAID)
		asItStood(t, s, rec)
		itsLogSeals(t, s, "Eown", `{"i":"`+rec.SAID+`",`)
		if none := settle(t, s); len(none) != 0 {
			t.Errorf("not known: %v", none)
		}
		end(t, s, rec.SAID)
		if now := kept(t, s, rec.SAID); now != rec {
			t.Errorf("it became %+v", now)
		}
	})
}

// A settling that stops part way has changed nothing, and the next does all of it.
// One with nothing to settle writes nothing.
func TestSettlingIsOneStep(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		first, second := aMarkedRecord(t, "first", CredentialReceived, ""), aMarkedRecord(t, "second", CredentialReceived, "")
		issuerKeptHere(t, s, "Eown")
		for _, rec := range []CredentialRecord{first, second} {
			asItStood(t, s, rec)
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
			itsLogSeals(t, s, "Eown", revocation(rec.SAID))
		}
		stopsAt := func(said string) (goesOn func()) {
			switch s := s.(type) {
			case *SQLiteStore:
				if _, err := s.db.Exec(`CREATE TRIGGER stops BEFORE UPDATE ON credentials WHEN OLD.said = '` + said + `' OR '` + said + `' = ''
					BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
					t.Fatal(err)
				}
				return func() {
					if _, err := s.db.Exec(`DROP TRIGGER stops`); err != nil {
						t.Fatal(err)
					}
				}
			case *FileStore:
				if err := os.Chmod(s.credentialsFile(), 0o400); err != nil {
					t.Fatal(err)
				}
				return func() {
					if err := os.Chmod(s.credentialsFile(), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			return nil
		}
		goesOn := stopsAt(second.SAID)
		if _, err := s.(settler).SettleCredentials(); err == nil {
			t.Error("it was not stopped")
		}
		for _, rec := range []CredentialRecord{first, second} {
			if now := kept(t, s, rec.SAID); now != rec {
				t.Errorf("stopped part way, it became %+v", now)
			}
		}
		goesOn()
		settle(t, s)
		for _, rec := range []CredentialRecord{first, second} {
			if now := kept(t, s, rec.SAID); now.Status != "revoked" {
				t.Errorf("done again, it is %s", now.Status)
			}
		}
		// Those not known are ended in one step too.
		third, fourth := aMarkedRecord(t, "third", CredentialReceived, ""), aMarkedRecord(t, "fourth", CredentialReceived, "")
		for _, rec := range []CredentialRecord{third, fourth} {
			asItStood(t, s, rec)
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
		}
		goesOn = stopsAt(third.SAID) // the later one is written first
		if err := s.(settler).EndCredentialsNotKnown([]string{third.SAID, fourth.SAID}); err == nil {
			t.Error("ending them was not stopped")
		}
		if now := kept(t, s, fourth.SAID); now != fourth {
			t.Errorf("stopped part way, it became %+v", now)
		}
		goesOn()
		end(t, s, third.SAID, fourth.SAID)
		for _, rec := range []CredentialRecord{third, fourth} {
			if now := kept(t, s, rec.SAID); now.Status != "revoked" {
				t.Errorf("ended, it is %s", now.Status)
			}
		}
		defer stopsAt("")() // any write fails
		settle(t, s)
	})
}

// A merge leaves the records a backup brings as they were, and they are settled
// once all of them are in.
func TestTheRecordsAMergeBringsAreSettledAfterwards(t *testing.T) {
	_, from := openStore(t)
	issuerKeptHere(t, from, "Eown")
	app := schemas.AppGrant.Schema.SAID
	outside, inside := aMarkedRecord(t, "outside", CredentialPendingInbound, ""), aMarkedRecord(t, "in a registry", CredentialReceived, "Eregistry")
	replaced, later := aMarkedRecordOf(t, app, "replaced", CredentialReceived, "Eregistry"), aMarkedRecordOf(t, app, "later", "issued", "Eregistry")
	later.HolderAID = replaced.HolderAID
	for _, rec := range []CredentialRecord{outside, inside, replaced, later} {
		asItStood(t, from, rec)
		itsLogSeals(t, from, "Eown", issuing(rec.SAID))
		if rec != outside {
			itsRegistryLogHolds(t, from, rec.SAID, "iss")
		}
	}
	_, into := openStore(t)
	if err := into.ImportSnapshot(snapshotOf(t, from)); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []CredentialRecord{outside, inside, replaced, later} {
		if now := kept(t, into, rec.SAID); now.Status != rec.Status {
			t.Errorf("%s: brought in, it is %s, not %s", rec.HolderAID, now.Status, rec.Status)
		}
	}
	if none := settle(t, into); !slices.Equal(none, []string{outside.SAID, inside.SAID}) {
		t.Errorf("not known: %v", none)
	}
	for rec, want := range map[CredentialRecord]string{outside: CredentialPendingInbound, inside: CredentialReceived, replaced: "superseded", later: "issued"} {
		if now := kept(t, into, rec.SAID); now.Status != want {
			t.Errorf("%s: it is %s, not %s", rec.HolderAID, now.Status, want)
		}
	}
}

// A credential somebody else issued that is marked as revoked is removed on
// request, and received again as one not held. It is not in force by itself.
func TestAReceivedCredentialMarkedRevokedIsRemovedOrReceivedAgain(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		marked := aCredentialRecord(t, "Etheirs", "theirs", "revoked")
		again := func(status string) CredentialRecord {
			rec := marked
			rec.Status = status
			return rec
		}
		asItStood(t, s, marked)
		settle(t, s)
		if _, err := s.RestoreCredential(again(CredentialReceived)); err != nil || kept(t, s, marked.SAID) != marked {
			t.Errorf("a restore of the received one: %v", err)
		}
		if err := s.AcceptCredential(marked.SAID); !errors.Is(err, ErrCredentialNotWaiting) {
			t.Errorf("accepting it: %v", err)
		}
		if err := s.DeleteCredential(marked.SAID); err != nil {
			t.Errorf("removing it: %v", err)
		}
		for _, status := range []string{CredentialPendingInbound, CredentialReceived} {
			asItStood(t, s, marked)
			if written, err := s.ReceiveCredential(again(status)); err != nil || !written || kept(t, s, marked.SAID) != again(status) {
				t.Errorf("received again as %s: written %v, %v", status, written, err)
			}
		}
		// One that names an anchor or a registry, or whose issuer is kept here,
		// was issued here, whether or not its issuer is known any more.
		issuerKeptHere(t, s, "Eown")
		anchored, inARegistry, own := aCredentialRecord(t, "Egone", "anchored", "revoked"), aCredentialRecord(t, "Egone", "in a registry", "revoked"),
			aCredentialRecord(t, "Eown", "own", "revoked")
		anchored.IxnSAID, inARegistry.RegistrySAID = "Eixn", "Eregistry"
		for _, rec := range []CredentialRecord{anchored, inARegistry, own} {
			asItStood(t, s, rec)
			in := rec
			in.Status = CredentialReceived
			if written, err := s.ReceiveCredential(in); err != nil || written {
				t.Errorf("%s received again: written %v, %v", rec.IssuerAID, written, err)
			}
			if err := s.DeleteCredential(rec.SAID); !errors.Is(err, ErrCredentialRecordStays) {
				t.Errorf("%s removed: %v", rec.IssuerAID, err)
			}
			if now := kept(t, s, rec.SAID); now != rec {
				t.Errorf("it became %+v", now)
			}
		}
	})
}

// A record in force whose issuer's key log came to hold the revocation is
// recorded as revoked when records are settled, whether or not another event of
// that log can be read. One the log does not revoke is left as it is.
func TestARecordInForceIsSettledByTheRevocationInTheKeyLog(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		var revoked, stand []CredentialRecord
		for _, status := range []string{"issued", "", "valid", "active"} {
			for _, isRevoked := range []bool{true, false} {
				rec := aCredentialRecord(t, "Eown", status, status)
				if isRevoked {
					rec = aCredentialRecord(t, "Eown", "revoked, "+status, status)
				}
				rec.IxnSAID, rec.RegistrySAID, rec.IssSAID = "Eixn", "Eregistry", "Eiss"
				asItStood(t, s, rec)
				itsLogSeals(t, s, "Eown", issuing(rec.SAID))
				if isRevoked {
					itsLogSeals(t, s, "Eown", revocation(rec.SAID))
					revoked = append(revoked, rec)
				} else {
					itsLogSeals(t, s, "Eother", revocation(rec.SAID))
					stand = append(stand, rec)
				}
			}
		}
		itsLogSeals(t, s, "Eown", `{"i":"`+revoked[0].SAID+`",`)
		for _, ended := range []int{len(revoked), 0} {
			did, err := s.(settler).SettleCredentials()
			if err != nil || did.Ended != ended || did.To["revoked"] != ended || len(did.NotKnown) != 0 {
				t.Errorf("want %d ended: %+v, %v", ended, did, err)
			}
			for _, rec := range revoked {
				rec.Status = "revoked"
				if now := kept(t, s, rec.SAID); now != rec {
					t.Errorf("want %+v\ngot  %+v", rec, now)
				}
			}
			for _, rec := range stand {
				if now := kept(t, s, rec.SAID); now != rec {
					t.Errorf("one that stands became %+v", now)
				}
			}
		}
	})
}
