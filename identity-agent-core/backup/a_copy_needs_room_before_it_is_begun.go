package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/diskspace"
	"identity-agent-core/keysetfiles"
)

// A COPY NEEDS ROOM BEFORE IT IS BEGUN.
//
// A copy made through a file needs room on the volume the data directory is
// on: for the archive itself, which is the data and a third again (its
// payload is base64), and, while a database is being read, for the snapshot
// it is read from. A copy begun without that room fills the volume part way,
// and a full volume stops everything that writes, the identity's own key
// events included.
//
// So the room is asked for before anything is written:
//
//   - what a copy needs is worked out from the data directory as it stands:
//     the files a copy carries, a third again and a little, once for each
//     file the archive is written to on its way (one for a copy to carry,
//     two for the copy kept on this device, whose header and body are joined
//     in a second file), and the largest database once;
//   - roomKeptForOtherWriting stays free beyond that, for whatever else the
//     Identity Agent writes while the copy is made;
//   - where there is not that much, nothing is written and nothing is removed
//     to make room: the copies already kept stay as they are, and the answer
//     is ErrNoRoomForACopy, which says how much is needed and how much is
//     free;
//   - a volume that runs out part way all the same (something else filled it)
//     ends the copy with the same answer, and what it wrote is removed.
//
// The figure is an estimate made a moment before: it is no promise, which is
// why the second case is handled too.

// roomKeptForOtherWriting is the room left free beyond what a copy needs.
const roomKeptForOtherWriting = 64 << 20

// ErrNoRoomForACopy is that the volume the data directory is on has not the
// room a copy needs. Nothing was written, and the newest ExportsKept
// copies kept on the device are as they were.
type ErrNoRoomForACopy struct {
	NeededBytes int64
	FreeBytes   int64
	// Removed names the older copies kept on this device that were removed
	// before room was asked for, where the device held more than are kept.
	Removed []string
}

func (e *ErrNoRoomForACopy) Error() string {
	said := fmt.Sprintf("there is not enough room to make this backup: it needs %s free and there is %s. Nothing was written. ",
		human(e.NeededBytes), human(e.FreeBytes))
	if len(e.Removed) == 0 {
		return said + "Nothing was removed; the backups already kept are as they were"
	}
	return said + fmt.Sprintf("This device held more backups than the %d it keeps, so before room was asked for "+
		"the older ones were removed (%s); the newest %d are as they were",
		ExportsKept, strings.Join(e.Removed, ", "), ExportsKept)
}

// freeBytes is the free room on the volume dir is on; a test stands in for
// the volume.
var freeBytes = diskspace.FreeBytes

// whatACopyCarries is how many bytes of the data directory a copy carries,
// and the size of the largest database among them. It reads no file: sizes
// only, by the rules the collection itself goes by (skipReason).
func (c *Collector) whatACopyCarries() (data, largestDatabase int64, err error) {
	if c.DataDir == "" {
		return 0, 0, nil
	}
	_, lerr := os.Lstat(filepath.Join(c.DataDir, activitylog.FileName))
	logIsHere := lerr == nil
	err = filepath.WalkDir(c.DataDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if os.IsNotExist(werr) {
				return nil
			}
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(c.DataDir, path)
		if rerr != nil {
			return rerr
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}
		slashed := strings.ToLower(filepath.ToSlash(rel))
		// The identity's own database is carried under a section of its own,
		// and a database's write-ahead log is in the snapshot that is read.
		carried := skipReason(rel) == "" || (isTheLegacyLog(rel) && !logIsHere) ||
			strings.HasPrefix(slashed, keysetfiles.Dir+"/") || slashed == "identity.db" || strings.HasSuffix(slashed, "-wal")
		if !carried {
			return nil
		}
		data += info.Size()
		if strings.HasSuffix(slashed, "-wal") {
			return nil
		}
		if slashed == "identity.db" || LooksLikeADatabase(path) {
			size := info.Size()
			if wal, werr := os.Stat(path + "-wal"); werr == nil {
				size += wal.Size()
			}
			if size > largestDatabase {
				largestDatabase = size
			}
		}
		return nil
	})
	return data, largestDatabase, err
}

// roomACopyNeeds is the free room a copy of this much data needs, written
// through files files on its way.
func roomACopyNeeds(data, largestDatabase int64, files int) int64 {
	// Base64 makes three bytes four; the names, the framing and the header
	// are the little more.
	archive := data/3*4 + data/50 + 1<<20
	return int64(files)*archive + largestDatabase + roomKeptForOtherWriting
}

// thereIsRoomForACopy refuses with ErrNoRoomForACopy where the volume has
// not the room a copy written through files files needs. A volume that
// cannot be asked is not refused: the copy then finds out for itself.
func (s *Service) thereIsRoomForACopy(files int) error {
	data, largest, err := s.Collector().whatACopyCarries()
	if err != nil {
		return nil
	}
	free, err := freeBytes(s.DataDir)
	if err != nil {
		return nil
	}
	if needed := roomACopyNeeds(data, largest, files); free < needed {
		return &ErrNoRoomForACopy{NeededBytes: needed, FreeBytes: free}
	}
	return nil
}

// thereIsRoomToReadWhatChanged is the room the first pass of an archive of
// what changed needs: a snapshot of the largest database, read for its
// digest and removed.
func (s *Service) thereIsRoomToReadWhatChanged() error {
	return s.thereIsRoomFor(-1, 0)
}

// thereIsRoomFor is thereIsRoomForACopy for an archive that carries data
// bytes of what the device holds, and not all of it.
func (s *Service) thereIsRoomFor(data int64, files int) error {
	_, largest, err := s.Collector().whatACopyCarries()
	if err != nil {
		return nil
	}
	free, err := freeBytes(s.DataDir)
	if err != nil {
		return nil
	}
	needed := largest + roomKeptForOtherWriting
	if data >= 0 {
		needed = roomACopyNeeds(data, largest, files)
	}
	if free < needed {
		return &ErrNoRoomForACopy{NeededBytes: needed, FreeBytes: free}
	}
	return nil
}

// noteThatNoDestinationWasSent records, for every destination that is on,
// why an archive it was owed was not made.
func (s *Service) noteThatNoDestinationWasSent(why error) {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return
	}
	for _, d := range cfg.Destinations {
		if d.Enabled {
			s.noteDestinationResult(d.ID, why, 0, false)
		}
	}
}

// ranOutOfRoom turns a failure that is the volume filling into
// ErrNoRoomForACopy, and leaves any other as it is.
func (s *Service) ranOutOfRoom(err error, files int) error {
	var already *ErrNoRoomForACopy
	if err == nil || errors.As(err, &already) || !isOutOfRoom(err) {
		return err
	}
	out := &ErrNoRoomForACopy{}
	if data, largest, werr := s.Collector().whatACopyCarries(); werr == nil {
		out.NeededBytes = roomACopyNeeds(data, largest, files)
	}
	if free, ferr := freeBytes(s.DataDir); ferr == nil {
		out.FreeBytes = free
	}
	return out
}

// isOutOfRoom is whether err is a volume with no room left: the operating
// system's own error (volumeIsFull), or SQLite's when a snapshot could not
// be written (SQLITE_FULL).
func isOutOfRoom(err error) bool {
	if err == nil {
		return false
	}
	if volumeIsFull(err) {
		return true
	}
	var coded interface{ Code() int }
	if errors.As(err, &coded) && coded.Code()&0xff == 13 {
		return true
	}
	// A snapshot's error is wrapped as text by what reports it.
	return strings.Contains(err.Error(), "database or disk is full")
}

// noteWhetherTheCopyHereHadRoom keeps, for status, that the copy kept on this
// device could not be made again for want of room, until one is made.
func (s *Service) noteWhetherTheCopyHereHadRoom(reason string, err error) {
	if reason != ReasonAskedFor || s.DataDir == "" {
		return
	}
	var noRoom *ErrNoRoomForACopy
	switch {
	case errors.As(err, &noRoom):
		s.changeWhatIsRecorded(func(w *whatIsUnderWay) {
			w.NoRoom = &NoRoomForACopy{At: time.Now().UTC().Format(time.RFC3339),
				NeededBytes: noRoom.NeededBytes, FreeBytes: noRoom.FreeBytes}
		})
	case err == nil:
		if s.howBackupsStand().NoRoom != nil {
			s.changeWhatIsRecorded(func(w *whatIsUnderWay) { w.NoRoom = nil })
		}
	}
}
