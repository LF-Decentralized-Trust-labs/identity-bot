package storage

import (
	"context"
	"path/filepath"
	"time"
)

// Every is how often the reserve is looked at once it is kept.
var Every = 2 * time.Second

// Keep makes and keeps the reserve in dataDir until ctx ends: once now, then
// every Every. Call it only where the data directory is a volume of its own
// (a black box's sealed volume); on a disk shared with the rest of the device
// a file holding room would only take it from everything else, and Keep is
// not called there.
//
// A look that fails is said and tried again at the next one, the first look
// too: a reserve left from the last boot must still be given back when the
// volume fills.
func Keep(ctx context.Context, dataDir string, logf func(string, ...interface{})) {
	s, err := LoadSettings(dataDir)
	if err != nil {
		logf("[storage] %v", err)
	}
	k := &keeper{path: filepath.Join(dataDir, ReserveFile), dir: dataDir, s: s, logf: logf}
	if err := k.once(); err != nil {
		logf("[storage] %v", err)
	}
	go func() {
		t := time.NewTicker(Every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := k.once(); err != nil {
					logf("[storage] %v", err)
				}
			}
		}
	}()
}

type keeper struct {
	path, dir string
	s         Settings
	logf      func(string, ...interface{})
	last      int64
}

// once looks at the volume and the reserve and makes the one change Step asks
// for.
func (k *keeper) once() error {
	sp, err := space(k.dir)
	if err != nil {
		return err
	}
	held, err := allocated(k.path)
	if err != nil {
		return err
	}
	want := k.s.Step(held, sp)
	if want == held {
		return nil
	}
	if err := resizeReserve(k.path, held, want); err != nil {
		return err
	}
	if want < held && sp.Free < k.s.ReleaseStep {
		k.logf("[storage] the data volume is full (%d bytes free): %d bytes of the reserve given back, %d left", sp.Free, held-want, want)
	} else if want != k.last {
		k.logf("[storage] the reserve holds %d bytes of a %d-byte volume", want, sp.Total)
	}
	k.last = want
	return nil
}
