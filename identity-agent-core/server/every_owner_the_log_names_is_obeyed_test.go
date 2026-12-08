package server

import (
	"errors"
	"reflect"
	"testing"

	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/store"
)

// An organisation whose owners changed by a rotation: the founder, then the
// founder and a second owner.
func aLogWithTwoOwners() []map[string]interface{} {
	seal := func(aid string) map[string]interface{} { return map[string]interface{}{"i": aid, "s": "0", "d": aid} }
	return []map[string]interface{}{
		{"t": "icp", "s": "0", "i": "EORG", "k": []interface{}{"DMACHINE", "DFOUNDER0"},
			"n": []interface{}{"EF1", "EF1PQ"}, "a": []interface{}{seal("EFOUNDER")}},
		{"t": "rot", "s": "1", "i": "EORG", "k": []interface{}{"DMACHINE2", "DFOUNDER1", "DSECOND0"},
			"n": []interface{}{"EF2", "EF2PQ", "ES1", "ES1PQ"}, "a": []interface{}{seal("EFOUNDER"), seal("ESECOND")}},
	}
}

func serverWithTwoOwners(t *testing.T) *CoreServer {
	t.Helper()
	s := serverWithIdentity(t, "EORG")
	kel := aLogWithTwoOwners()
	s.KeriDriver = &driverfake.Engine{
		GetKelFunc: func(string) (*drivers.DriverKelResponse, error) {
			return &drivers.DriverKelResponse{AID: "EORG", KEL: kel}, nil
		},
	}
	for aid, key := range map[string]string{
		"EFOUNDER": "DAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4",
		"ESECOND":  "DO1JKMYo0cLG6ukDOJBZlWEpWSc6XGP5NjbBRhSshzfR",
	} {
		if err := s.DataStore.SaveContact(store.ContactRecord{AID: aid, Status: "accepted", PublicKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// An owner added by a rotation is obeyed exactly as the founder is.
func TestAnOwnerAddedByARotationIsObeyed(t *testing.T) {
	s := serverWithTwoOwners(t)
	for _, aid := range []string{"EFOUNDER", "ESECOND"} {
		oa, err := s.ownerAuthorityFor(aid)
		if err != nil || oa.AID != aid {
			t.Fatalf("owner %s was not obeyed: %+v, %v", aid, oa, err)
		}
	}
}

// Nobody the log does not name is obeyed, and with several owners a request
// must say which of them signed it.
func TestOnlyTheOwnersTheLogNamesAreObeyed(t *testing.T) {
	s := serverWithTwoOwners(t)
	if oa, err := s.ownerAuthorityFor("EANOTHERPARTY"); !errors.Is(err, errNotAnOwner) {
		t.Fatalf("an identity the log does not name was obeyed: %+v, %v", oa, err)
	}
	if oa, err := s.ownerAuthorityFor(""); err == nil {
		t.Fatalf("with two owners a request that names neither was given %+v", oa)
	}
}

// The Identity Agent, an offline verifier and the two-log ownership check read
// one owner set from one log.
func TestEveryReaderOfTheOwnersAgrees(t *testing.T) {
	kel := aLogWithTwoOwners()
	machine, err := ownersFromKEL(kel)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authorisation.OwnersFromKEL(kel)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := drivers.OwnerSetsByEvent(kel)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(machine, verifier) || !reflect.DeepEqual(machine, sets[len(sets)-1]) {
		t.Fatalf("the readers differ: machine %v, verifier %v, two-log check %v", machine, verifier, sets[len(sets)-1])
	}
}
