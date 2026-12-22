package witness

import (
	"encoding/base64"

	"identity-agent-core/drivers"
)

// EventHolders is who a key log names to witness one of its events, and which
// of them are known to hold it.
type EventHolders struct {
	// Named is the witnesses in force at the event's own place in the log, and
	// Threshold how many of them the log asks for there. A rotation since may
	// have changed both: a copy of the log from before that rotation still
	// asks these.
	Named     []string
	Threshold int
	// Holding is those of Named known to hold the log through the event.
	Holding []string
}

// HoldersOf is who holds each of the events at places of aid's kept log, by
// place. A place the log does not reach, or whose witnesses cannot be read
// from it, is left out: who holds it is not known.
//
// A witness holds an event where it was last shown to hold the log at that
// place or past it (its signed tip, or its receipt for a later event of the
// log). What it was last shown to hold stands until it shows otherwise,
// however long ago that was, and a witness last shown to hold less, or another
// event, does not hold it, whatever it receipted before. Of a witness that has
// shown nothing since this Identity Agent started, its verified receipt for
// the event itself is taken.
func (s *Service) HoldersOf(aid string, events []SignedEvent, places []int) map[int]EventHolders {
	kept, _ := keptPlaces(events)
	in := drivers.ValidateKELInput{AID: aid}
	for _, e := range events {
		raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil {
			break // the places before it can still be read
		}
		in.RawEvents = append(in.RawEvents, raw)
	}
	var saids []string
	for _, at := range places {
		if said := kept[at]; said != "" {
			saids = append(saids, said)
		}
	}
	in.Receipts = s.heldReceipts(saids)
	rows := drivers.WitnessingByEvent(in)
	out := map[int]EventHolders{}
	for _, at := range places {
		row, ok := rows[kept[at]]
		if kept[at] == "" || !ok || !row.Known {
			continue
		}
		h := EventHolders{Named: row.Designated, Threshold: row.Threshold}
		for _, key := range row.Designated {
			if s.holdsThePlace(aid, key, kept, at, row.Counted) {
				h.Holding = append(h.Holding, key)
			}
		}
		out[at] = h
	}
	return out
}

// holdsThePlace is HoldersOf for one witness: receipted is the witnesses whose
// verified receipt for the event at the place is kept.
func (s *Service) holdsThePlace(aid, key string, kept map[int]string, at int, receipted []string) bool {
	if v, ok := s.confirmed.Load(aid + "|" + key); ok {
		c := v.(confirmation)
		return c.sn >= at && c.said != "" && kept[c.sn] == c.said
	}
	return drivers.Designates(receipted, key)
}
