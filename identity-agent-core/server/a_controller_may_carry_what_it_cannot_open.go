package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/internal/boundedread"
)

// The owner's copy of a backup, for a device of the owner's own.
//
// An Identity Agent on a machine its owner rents is driven from the owner's
// desktop, a controller of it (ADR-050). Exporting and pulling archives are
// closed to a controller, because an archive is the identity to anyone who can
// open it. This route hands over only an archive nobody but an owner can open:
// every way in is sealed to an owner's key, which only that owner's recovery
// phrase reaches (ADR-029). Carrying it gives the controller nothing it can
// read, the same as a machine holding somebody's backup for them.
//
// It is open to a controller, so it is deliberately absent from
// controllerOwnerOnly; why is written beside the backup entries there.
//
//	POST /api/backup/owners-copy
//	     no body where a front end asks by itself, on a timer;
//	     {"asked":"by-a-person"} where a person pressed for it. It is in
//	     the body because the body is what a controller signs
//	200  application/octet-stream, the archive's bytes, with
//	     Content-Length, Content-Disposition (its name) and
//	     X-Archive-Digest (Blake3-256 of the bytes, qb64)
//	409  this backup can only be saved from the owner's own device
//	409  code no_room_for_a_copy: the Identity Agent's storage has not the
//	     room to make it; the details say how much is needed and is free
//	409  code a_backup_did_not_finish: the last one began and did not
//	     finish, and the next is not begun yet; the details
//	     say when. A person's asking is given one try before then
//	409  code the_owners_changed: the owners changed while it was made
//	500  the archive made was not complete, or could not be made
//	413  larger than any destination accepts
//	429  a copy is already being made
//
// The archive is made through a file and sent from it, never held whole
// (backup/a_copy_to_carry_leaves_through_a_file.go). Its length and digest
// are sent before its bytes, so nothing is sent until the file is whole and
// checked: the caller waits, with nothing arriving, for as long as making it
// takes.

// ArchiveDigestHeader carries the Blake3-256 digest of the archive's bytes, so
// whoever saves them can tell a whole copy from a cut-off one.
const ArchiveDigestHeader = "X-Archive-Digest"

// refusedOwnersCopy is what a person is told when the archive could be opened
// by something other than an owner's own recovery phrase.
const refusedOwnersCopy = "this backup can only be saved from the owner's own device"

// copiesUnderWay makes one owner's copy at a time for each data directory.
// Each one reads the whole data directory and writes it again, so a caller
// asking in a loop is refused rather than queued.
var copiesUnderWay = struct {
	sync.Mutex
	dirs map[string]bool
}{dirs: map[string]bool{}}

func oneOwnersCopyAtATime(dataDir string) (release func(), ok bool) {
	copiesUnderWay.Lock()
	defer copiesUnderWay.Unlock()
	if copiesUnderWay.dirs[dataDir] {
		return nil, false
	}
	copiesUnderWay.dirs[dataDir] = true
	return func() {
		copiesUnderWay.Lock()
		delete(copiesUnderWay.dirs, dataDir)
		copiesUnderWay.Unlock()
	}, true
}

// How long the answer may take. The server's own limit for a whole answer
// (httpServer) is too short for an archive of some size sent over a slow
// line, and it counts the making too. So this answer has its own: the time
// to make the copy, and then, for each piece sent, a time within which the
// next must go, and a time for the whole that grows with its size. A caller
// that stops reading is given up on, and so is one that reads slower than
// theSlowestLineAnOwnersCopyIsSentOver: while it is sent no other owner is
// given one, and its file keeps its room on the volume.
var (
	anOwnersCopyMayTakeToMake = 30 * time.Minute
	anOwnersCopyMayStallFor   = 2 * time.Minute
	// Bytes a second. A copy has ten minutes and the time its size takes at
	// this rate to be sent whole.
	theSlowestLineAnOwnersCopyIsSentOver int64 = 32 << 10
	anOwnersCopyMayBeSentIn                    = func(size int64) time.Duration {
		return 10*time.Minute + time.Duration(size/theSlowestLineAnOwnersCopyIsSentOver)*time.Second
	}
)

// aPieceOfAnOwnersCopy is how much is written under one deadline.
const aPieceOfAnOwnersCopy = 32 << 10

// whileItMoves writes to w a piece at a time, and before each piece puts the
// connection's deadline off by anOwnersCopyMayStallFor, never past by.
type whileItMoves struct {
	w  io.Writer
	rc *http.ResponseController
	by time.Time
}

func (m whileItMoves) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		piece := p
		if len(piece) > aPieceOfAnOwnersCopy {
			piece = piece[:aPieceOfAnOwnersCopy]
		}
		next := time.Now().Add(anOwnersCopyMayStallFor)
		if !m.by.IsZero() && next.After(m.by) {
			next = m.by
		}
		// A writer that has no deadline to set (a test's recorder) is
		// written to as it is.
		_ = m.rc.SetWriteDeadline(next)
		n, err := m.w.Write(piece)
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

// askedByAPerson is what the request's body says was asked where a person
// pressed for the copy.
const askedByAPerson = "by-a-person"

func (s *CoreServer) handleBackupOwnersCopy(w http.ResponseWriter, r *http.Request) {
	release, ok := oneOwnersCopyAtATime(s.DataDir)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "a copy of this backup is already being made",
			"wait for it to finish and ask again")
		return
	}
	defer release()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(anOwnersCopyMayTakeToMake))
	_ = rc.SetReadDeadline(time.Now().Add(anOwnersCopyMayTakeToMake))

	asked := backup.NobodyAsked
	var said struct {
		Asked string `json:"asked"`
	}
	if raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<10)); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	} else if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &said); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
			return
		}
	}
	if said.Asked == askedByAPerson {
		asked = backup.APersonAsked
	}
	svc := s.backupService()
	made, err := svc.ExportForTheOwnersDevice(asked)
	if err != nil {
		svc.TheOwnersCopyFailed(err)
	}
	var noRoom *backup.ErrNoRoomForACopy
	var didNotFinish *backup.ErrABackupDidNotFinish
	if errors.Is(err, backup.ErrBeingFounded) {
		writeError(w, http.StatusConflict, "This machine is being founded", err.Error())
		return
	}
	if errors.Is(err, backup.ErrNoOwnerToSealTo) || errors.Is(err, backup.ErrOpenableWithoutTheOwner) {
		writeRefused(w, http.StatusConflict, refusedOwnersCopy, err)
		return
	}
	if errors.As(err, &noRoom) {
		writeRefused(w, http.StatusConflict, "there is not enough room to make this backup", err)
		return
	}
	if errors.As(err, &didNotFinish) {
		writeRefused(w, http.StatusConflict, "this backup is not being tried again yet", err)
		return
	}
	if errors.Is(err, backup.ErrTheOwnersChangedMeanwhile) {
		writeRefused(w, http.StatusConflict, "the owners changed while this backup was being made", err)
		return
	}
	if errors.Is(err, backup.ErrNotComplete) {
		// The detail is about this machine's archive, so it goes to the log;
		// the caller is told only what happened.
		log.Printf("[backup] an owner's copy was not complete and was not sent: %v", err)
		writeError(w, http.StatusInternalServerError, "the backup could not be made complete",
			"the archive made was not a complete one, so nothing was sent")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the backup could not be made", err.Error())
		return
	}
	// The file is removed however this ends.
	defer made.Close()
	// The same bound as an archive this core accepts to store or fetches back,
	// so what is handed over here can be put anywhere a backup goes.
	if made.Size > boundedread.Archive {
		svc.TheOwnersCopyFailed(errors.New("the backup is larger than any destination accepts"))
		writeError(w, http.StatusRequestEntityTooLarge, "this backup is larger than any destination accepts",
			strconv.FormatInt(made.Size, 10)+" bytes")
		return
	}
	name := "backup-" + time.Now().UTC().Format("20060102-150405") + ".iab"

	// Sent from the header held and the file, never re-encoded.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(made.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set(ArchiveDigestHeader, made.Digest)
	w.WriteHeader(http.StatusOK)
	sent, err := made.WriteTo(whileItMoves{w: w, rc: rc, by: time.Now().Add(anOwnersCopyMayBeSentIn(made.Size))})
	if err != nil || sent != made.Size {
		// Whoever asked went away, or the line failed: what they hold is cut
		// short, and its length and digest tell them so.
		log.Printf("[backup] an owner's copy was not handed over whole: %d of %d bytes (%v)", sent, made.Size, err)
		svc.TheOwnersCopyFailed(fmt.Errorf("it was made and not handed over whole: %d of %d bytes were taken", sent, made.Size))
		return
	}
	svc.TheOwnersCopyWasHandedOver()
}
