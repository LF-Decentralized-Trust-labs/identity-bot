package backup

// WhatARestoreLeftOut is written by a restore onto this machine, so status can
// say what the restored Identity Agent has to be given again.
//
// Where a machine backs up to, whether and when it does, and who holds a share
// of its recovery are kept with the machine and not carried (NotRestored): the
// sign-ins to destinations are sealed to the old machine's hardware. So a
// restored machine starts without them, and says so rather than appearing
// merely unconfigured.
type WhatARestoreLeftOut struct {
	// At is when the restore was made.
	At string `json:"at"`
	// WasSplit is that the restored archive needed holders' shares to open,
	// so this identity had chosen to split its recovery.
	WasSplit bool `json:"was_split,omitempty"`
}

// The things a restored machine is asked to be given again, as status says them.
const (
	SetAgainDestinations = "where this Identity Agent backs up to"
	SetAgainSchedule     = "that it backs up, and when"
	SetAgainSplit        = "who holds a share of its recovery"
)

// SetAgainAfterRestore is what a restore left out that this machine still
// lacks, or nothing where it was not restored or has been given everything.
func SetAgainAfterRestore(cfg Config) []string {
	if cfg.Restored == nil {
		return nil
	}
	var out []string
	sends := false
	for _, d := range cfg.Destinations {
		if d.Enabled {
			sends = true
		}
	}
	if !sends {
		out = append(out, SetAgainDestinations)
	}
	if !cfg.Enabled {
		out = append(out, SetAgainSchedule)
	}
	if cfg.Restored.WasSplit && len(cfg.Split.Holders) == 0 {
		out = append(out, SetAgainSplit)
	}
	return out
}
