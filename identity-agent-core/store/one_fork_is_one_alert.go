package store

import "strings"

// ForkKeySQL is the SQL expression that names the fork a duplicity alert is
// about, from the row's own columns, each read through prefix ("d." or "").
//
// A fork is two signed events at one place of a key log, so where the alert's
// evidence names both, its key is the place and the two events, in one order
// whichever of them the alert calls held. One fork met from either of its two
// logs, or from a log one event longer, is then one fork. An alert whose
// evidence names no events, raised before evidence did, is keyed by the place
// and the two digests it was raised on, in one order too.
//
// The open-fork index (migration 74) is on this same expression, which a
// migration has to write out for itself; a test holds the two together.
func ForkKeySQL(prefix string) string {
	const key = `CASE WHEN CASE WHEN json_valid(@evidence_json)
          THEN COALESCE(json_extract(@evidence_json, '$.events[0].said'), '') <> ''
           AND COALESCE(json_extract(@evidence_json, '$.events[1].said'), '') <> ''
          ELSE 0 END
     THEN 'events ' || COALESCE(json_extract(@evidence_json, '$.sequence_number'), @sequence_num) || ' ' ||
          MIN(json_extract(@evidence_json, '$.events[0].said'), json_extract(@evidence_json, '$.events[1].said')) || ' ' ||
          MAX(json_extract(@evidence_json, '$.events[0].said'), json_extract(@evidence_json, '$.events[1].said'))
     ELSE 'digests ' || @sequence_num || ' ' || MIN(@our_digest, @their_digest) || ' ' || MAX(@our_digest, @their_digest)
     END`
	return strings.ReplaceAll(key, "@", prefix)
}
