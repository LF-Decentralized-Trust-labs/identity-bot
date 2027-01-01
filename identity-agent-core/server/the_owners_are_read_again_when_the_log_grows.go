package server

import (
	"slices"
	"sync/atomic"

	"identity-agent-core/drivers"
)

// Who owns this identity is asked of its key log each time something is sent
// or done on a connection that stays open. The answer is kept with the last
// event of the log it was read from, and the log is read again once it ends in
// another, or was restored. Only what was read from a log the engine checked is
// kept: there the last event names every one before it by digest, so a log that
// ends in it is the log that was read.

// ownersAsRead is the owners the key log named, and where that log ended.
type ownersAsRead struct {
	last atomic.Pointer[ownersAtATip]
}

type ownersAtATip struct {
	tip    drivers.LogTip
	owners []string
}

// at is the owners of the log e holds under aid, where that is the log they
// were last read from.
func (o *ownersAsRead) at(e drivers.KeriEngine, aid string) ([]string, bool) {
	was := o.last.Load()
	if was == nil {
		return nil, false
	}
	if tip, ok := checkedTipOf(e, aid); !ok || tip != was.tip {
		return nil, false
	}
	return slices.Clone(was.owners), true
}

// checkedTipOf is where the log e holds under aid ends, where e checked that log.
func checkedTipOf(e drivers.KeriEngine, aid string) (drivers.LogTip, bool) {
	says, ok := e.(drivers.KELTip)
	if !ok {
		return drivers.LogTip{}, false
	}
	return says.TipOf(aid)
}

// keep keeps owners, read from kel, where kel ends at tip. The engine gave tip
// both before and after it gave kel.
func (o *ownersAsRead) keep(tip drivers.LogTip, kel *drivers.DriverKelResponse, owners []string) {
	n := len(kel.KEL)
	if n == 0 || n != tip.Events || kel.AID != tip.AID || kel.KEL[n-1]["d"] != tip.LastSAID {
		return
	}
	o.last.Store(&ownersAtATip{tip: tip, owners: slices.Clone(owners)})
}
