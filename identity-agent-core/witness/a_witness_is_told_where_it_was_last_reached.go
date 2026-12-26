package witness

import (
	"encoding/json"
	"log"
	"slices"
)

// A witness a rotation cuts is told of that rotation at the address it is
// known at here (TellWitnessesCut). That address can be gone by then: the
// owner removed the contact before rotating the witness out, or the registry
// of witness operators no longer lists it. So while a log names a witness, two
// addresses of it are kept with that log's identity: the one it last answered
// from under its own key, and the one it was last known at here where that is
// another. An address known here is only somebody's word until the witness
// answers there, and one it answered from may be one it has since left, so
// neither takes the other's place. Both are kept until the witness has been
// told of the rotation that cut it, and then what is kept is only that it was
// told.
//
// No address is kept of a witness that may only be found (FindableWitnesses). Who
// may find it is said by the list alone, and it is told at the address listed
// there. An address left in the data folder would have another build, whose list
// does not name it, call it all the same. That it was told is kept as of any other.
//
// They are used for that one thing. A witness the log still names, whose
// address is no longer known, is not sent anything there: whether it is reached
// is for the owner's contacts and the registry to say.

// keptAddress is one address a witness of an identity had.
type keptAddress struct {
	AID        string `json:"aid,omitempty"`
	URL        string `json:"url,omitempty"`
	Commercial bool   `json:"commercial,omitempty"`
}

// keptAddresses is where a witness of one identity may be reached, or, once it
// was told of the rotation that cut it, that rotation's digest.
type keptAddresses struct {
	Answered *keptAddress `json:"answered,omitempty"`
	Known    *keptAddress `json:"known,omitempty"`
	Told     string       `json:"told,omitempty"`
}

func keptAddressesKey(aid, witnessKey string) string {
	return "witness_address:" + aid + "|" + witnessKey
}

// addressesKept is what is kept of a witness of aid, empty where nothing is.
func (s *Service) addressesKept(aid, witnessKey string) (keptAddresses, error) {
	var k keptAddresses
	raw, err := s.Store.GetConfig(keptAddressesKey(aid, witnessKey))
	if err != nil || raw == "" {
		return k, err
	}
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		// Nothing can be had from it, so it is as if nothing were kept.
		log.Printf("[witness] what is kept of where %s is reached for %s does not parse, and is written afresh: %v", witnessKey, aid, err)
		return keptAddresses{}, nil
	}
	return k, nil
}

// changeAddresses changes what is kept of a witness of aid. What cannot be read
// is left as it is, never written over with less. One send of a log runs at a
// time, and each witness's address is changed only by what is done with that
// witness, so nothing else changes it meanwhile.
func (s *Service) changeAddresses(aid, witnessKey string, change func(keptAddresses) keptAddresses) {
	was, err := s.addressesKept(aid, witnessKey)
	if err == nil {
		next := change(was)
		if mayOnlyBeFound(witnessKey) {
			next.Answered, next.Known = nil, nil
		}
		now, _ := json.Marshal(next)
		if before, _ := json.Marshal(was); string(before) == string(now) {
			return
		}
		err = s.Store.SetConfig(keptAddressesKey(aid, witnessKey), string(now))
	}
	if err != nil {
		log.Printf("[witness] where %s is reached for %s could not be kept: %v", witnessKey, aid, err)
	}
}

// keepAddressesOf keeps the address known now of each witness aid's log names.
// Its log also goes to the witnesses of its record identity (witnessRecord),
// and one of those that the log has cut is not among them.
func (s *Service) keepAddressesOf(aid string, events []SignedEvent, designated []string, known map[string]witnessTarget) {
	cut := witnessesCut(aid, events)
	for _, key := range designated {
		w, ok := known[key]
		if _, isCut := cut[key]; isCut || !ok || w.URL == "" {
			continue
		}
		s.changeAddresses(aid, key, func(k keptAddresses) keptAddresses {
			at := addressOf(w)
			if k.Answered != nil && *k.Answered == *at {
				at = nil
			}
			return keptAddresses{Answered: k.Answered, Known: at}
		})
	}
}

// answeredFrom keeps the address a witness has just answered from under its own
// key. Of one already told it was cut, nothing is kept.
func (s *Service) answeredFrom(aid, witnessKey string, w witnessTarget) {
	s.changeAddresses(aid, witnessKey, func(k keptAddresses) keptAddresses {
		if k.Told != "" {
			return k
		}
		at := addressOf(w)
		if k.Known != nil && *k.Known == *at {
			k.Known = nil
		}
		return keptAddresses{Answered: at, Known: k.Known}
	})
}

func addressOf(w witnessTarget) *keptAddress {
	return &keptAddress{AID: w.AID, URL: w.URL, Commercial: w.Commercial}
}

// whereToTell is every address at which a witness may be told it was cut: the
// one known now, then those kept, each once. Two are one where the witness's
// routes are at the same place: an operator's and a contact's are not, even at
// one URL.
func (k keptAddresses) whereToTell(witnessKey string, now witnessTarget) []witnessTarget {
	var out []witnessTarget
	add := func(w witnessTarget) {
		if w.URL != "" && !slices.ContainsFunc(out, func(o witnessTarget) bool { return witnessRoot(o) == witnessRoot(w) }) {
			out = append(out, w)
		}
	}
	add(now)
	for _, a := range []*keptAddress{k.Known, k.Answered} {
		if a != nil {
			add(witnessTarget{AID: a.AID, URL: a.URL, WitnessKey: witnessKey, Commercial: a.Commercial})
		}
	}
	return out
}
