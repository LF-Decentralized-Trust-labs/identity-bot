package server

import (
	"bytes"
	"errors"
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
//	POST /api/backup/owners-copy   (no body)
//	200  application/octet-stream, the archive's bytes, with
//	     Content-Length, Content-Disposition (its name) and
//	     X-Archive-Digest (Blake3-256 of the bytes, qb64)
//	409  this backup can only be saved from the owner's own device
//	500  the archive made was not complete, or could not be made
//	413  larger than any destination accepts
//	429  a copy is already being made

// ArchiveDigestHeader carries the Blake3-256 digest of the archive's bytes, so
// whoever saves them can tell a whole copy from a cut-off one.
const ArchiveDigestHeader = "X-Archive-Digest"

// refusedOwnersCopy is what a person is told when the archive could be opened
// by something other than an owner's own recovery phrase.
const refusedOwnersCopy = "this backup can only be saved from the owner's own device"

// copiesUnderWay makes one owner's copy at a time for each data directory.
// Each one collects the whole identity into memory, so a caller asking in a
// loop is refused rather than allowed to hold many at once.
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

func (s *CoreServer) handleBackupOwnersCopy(w http.ResponseWriter, r *http.Request) {
	release, ok := oneOwnersCopyAtATime(s.DataDir)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "a copy of this backup is already being made",
			"wait for it to finish and ask again")
		return
	}
	defer release()

	result, err := s.backupService().ExportForTheOwnersDevice()
	if errors.Is(err, backup.ErrBeingFounded) {
		writeError(w, http.StatusConflict, "This machine is being founded", err.Error())
		return
	}
	if errors.Is(err, backup.ErrNoOwnerToSealTo) || errors.Is(err, backup.ErrOpenableWithoutTheOwner) {
		writeError(w, http.StatusConflict, refusedOwnersCopy, err.Error())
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
	// The same bound as an archive this core accepts to store or fetches back,
	// so what is handed over here can be put anywhere a backup goes.
	if int64(len(result.Bytes)) > boundedread.Archive {
		writeError(w, http.StatusRequestEntityTooLarge, "this backup is larger than any destination accepts",
			strconv.Itoa(len(result.Bytes))+" bytes")
		return
	}
	digest, err := backup.DigestSection(result.Bytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the backup could not be made", err.Error())
		return
	}
	name := "backup-" + time.Now().UTC().Format("20060102-150405") + ".iab"

	// Written from the one copy already in memory, never re-encoded.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(result.Bytes)))
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set(ArchiveDigestHeader, digest)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, bytes.NewReader(result.Bytes))
}
