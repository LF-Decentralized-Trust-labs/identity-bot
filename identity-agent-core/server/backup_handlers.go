package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"identity-agent-core/internal/boundedread"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"identity-agent-core/internal/jsonreply"
)

func (s *CoreServer) mountBackupRoutes(r chi.Router) {
	r.Route("/backup", func(r chi.Router) {
		// A complete archive written to this device only, never to a destination.
		r.Post("/export", s.handleBackupExport)
		r.Get("/status", s.handleBackupStatus)
		r.Get("/config", s.handleBackupGetConfig)
		r.Put("/config", s.handleBackupPutConfig)
		r.Post("/destinations", s.handleBackupUpsertDestination)
		r.Delete("/destinations/{id}", s.handleBackupDeleteDestination)
		r.Post("/receive", s.handleBackupReceive)
		// What this machine holds for other people, and the offer that decides
		// whether it holds anything at all.
		r.Get("/held", s.handleBackupHeld)
		r.Get("/offer", s.handleBackupGetOffer)
		r.Put("/offer", s.handleBackupPutOffer)
		r.Delete("/held/{identityAID}", s.handleBackupStopHolding)
		r.Get("/receive/{identityAID}", s.handleBackupListReceived)
		r.Get("/receive/{identityAID}/download/{name}", s.handleBackupDownload)
		r.Post("/trigger", s.handleBackupTrigger)
		r.Post("/credentials", s.handleBackupSaveCredentials)
		r.Post("/pull/{destID}", s.handleBackupPull)
		// A complete archive only an owner can open, handed to the caller.
		r.Post("/owners-copy", s.handleBackupOwnersCopy)
		// Sign in to Google Drive. The app opens the browser and catches the
		// redirect; the core only issues the address and takes the code.
		r.Post("/google/start", s.handleBackupGoogleStart)
		r.Post("/google/complete", s.handleBackupGoogleComplete)
	})
}

type backupExportRequest struct {
	Mnemonic     string   `json:"mnemonic"`
	Passphrase   string   `json:"passphrase,omitempty"`
	DestPath     string   `json:"dest_path,omitempty"`
	Tiers        []string `json:"tiers,omitempty"`
	BIP39SeedB64 string   `json:"bip39_seed_b64,omitempty"`
}

func (s *CoreServer) backupService() *backup.Service {
	if s.BackupService == nil {
		s.BackupService = backup.NewService(s.DataDir, s.DataStore)
		// A record that is there and cannot be read counts as an owner, so
		// a read fault never lets this machine seal with its own seed.
		s.BackupService.Kind = s.deviceKind()
		s.BackupService.TheSeedMakesTheIdentitysKey = func() bool { return s.keyCanSign() == nil }
		s.BackupService.TheSeedIsATwentyFourWordPhrases = func() bool {
			return secureenclave.SeedIsKnownToComeFromTwentyFourWords(s.DataDir)
		}
		s.BackupService.HasAnOwner = func() bool {
			_, err := s.sealedOwnerAuthority()
			return !errors.Is(err, errNoOwnerSealed)
		}
		// What only its owners can open, it signs as its own identity.
		s.BackupService.ArchiveSigner = s.archiveSigner()
	}
	return s.BackupService
}

func (s *CoreServer) notifyBackupEvent(reason backup.EventReason) {
	s.backupService().NotifyEvent(reason)
}

// hasSealRecipients reports whether this agent has been given anyone to seal
// backup keys to.
func (s *CoreServer) hasSealRecipients() bool {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return false
	}
	return len(cfg.SealToPublicKeysB64) > 0
}

func (s *CoreServer) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	var req backupExportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	// A person's recovery words, and the seed they make, open only that person's
	// own archives, so an archive is sealed with them only on their own device.
	if (req.Mnemonic != "" || req.BIP39SeedB64 != "") &&
		s.refuseUnlessThisIs(w, devicekind.PersonsDevice, "sealing a backup with recovery words") {
		return
	}
	// Nobody has to send a phrase over the wire to take a backup.
	//
	// There are two ways an archive can end up openable, and the caller supplying
	// a secret is neither of them. A delegated device seals to recovery public
	// keys it was given at pairing. A ROOT device already holds its own seed —
	// wrapped, on disk, put there at onboarding — so asking its owner to type the
	// words again only creates a second copy in flight to protect. The seed it
	// would derive from is the same seed either way.
	//
	// On a person's device a mnemonic in the request is still honoured. It is
	// simply no longer the price of a backup.
	seed := req.BIP39SeedB64
	if req.Mnemonic == "" && seed == "" && !s.hasSealRecipients() {
		local, err := secureenclave.LoadRootSeed(s.DataDir)
		// A seed that exists and is refused is not "no seed": say the refusal,
		// in the one shape every root-seed refusal has. No seed at all is
		// said below, with what to do about it.
		if !isNoRootSeed(err) && refuseIfRootSeedRefused(w, err) {
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "no way to unlock the archive",
				"this agent holds no root seed and has no recovery keys, so an archive it wrote could never be opened — "+
					"pair it with an owner: "+err.Error())
			return
		}
		seed = base64.StdEncoding.EncodeToString(local)
	}
	// Where the archive is written is this agent's decision, not the caller's.
	//
	// dest_path was taken as given and passed to MkdirAll and WriteFile, so a
	// caller chose any path on the machine and the archive replaced whatever
	// was there — the identity store included. It also pointed the other way:
	// an archive written to a synced folder is this identity's sealed backup
	// leaving the machine on somebody else's instruction. That is the same hole
	// as reading an arbitrary file, with the arrow reversed.
	//
	// A caller may still choose the NAME, which is all any caller needed.
	name := "manual-" + time.Now().UTC().Format("20060102-150405") + ".iab"
	if req.DestPath != "" {
		chosen := filepath.Base(filepath.Clean(req.DestPath))
		if err := backup.AcceptableExportName(chosen); err != nil {
			writeError(w, http.StatusBadRequest, "Not a name for an archive", err.Error())
			return
		}
		name = chosen
	}
	req.DestPath = filepath.Join(s.DataDir, "exports", name)
	// Always a full archive, written every time, even when nothing changed: a
	// person may save this file somewhere else as their backup, and a delta
	// restores nothing on its own. So the path below is always a file that
	// exists and restores alone.
	//
	// Written to this device only. It goes to no destination and leaves the
	// schedule's chain alone, so the scheduler alone decides what destinations
	// receive, however often somebody asks.
	//
	// Written through the one way a copy is written on this device, which
	// keeps the newest few and records what this one holds.
	result, err := s.backupService().WriteACopyOnThisDevice(req.Mnemonic, seed, req.Passphrase, name, req.Tiers)
	if errors.Is(err, backup.ErrBeingFounded) {
		writeError(w, http.StatusConflict, "This machine is being founded", err.Error())
		return
	}
	if errors.Is(err, backup.ErrNothingElseCouldOpenIt) {
		// No archive is written that only the device writing it could open.
		why := s.backupService().WhyNoBackupIsWritten()
		jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: "No backup is written",
			Details: why.Reason, Code: why.Code})
		return
	}
	if errors.Is(err, backup.ErrCannotSignAsTheIdentity) {
		// No archive is written that is not signed by its identity: no
		// restore would take it.
		why := backup.WhyItCannotSign()
		jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: "No backup is written",
			Details: why.Reason, Code: why.Code})
		return
	}
	var noRoom *backup.ErrNoRoomForACopy
	if errors.As(err, &noRoom) {
		writeRefused(w, http.StatusConflict, "there is not enough room to make this backup", err)
		return
	}
	var didNotFinish *backup.ErrABackupDidNotFinish
	if errors.As(err, &didNotFinish) {
		writeRefused(w, http.StatusConflict, "this backup is not being tried again yet", err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Export failed", err.Error())
		return
	}
	reply := map[string]interface{}{
		"success":         true,
		"path":            req.DestPath,
		"size_bytes":      result.Size,
		"tiers":           result.Tiers,
		"snapshot_type":   result.SnapshotType,
		"self_sufficient": result.Manifest.SelfSufficient,
		"format_version":  result.Manifest.FormatVersion,
	}
	jsonreply.Write(w, http.StatusOK, reply)
}

func (s *CoreServer) handleBackupStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.backupService().Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Status failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, status)
}

func (s *CoreServer) handleBackupGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Load config failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, cfg)
}

// errThePutIsAnswered is that a configuration sent was refused and the refusal
// written, so nothing is changed.
var errThePutIsAnswered = errors.New("the configuration sent was refused")

func (s *CoreServer) handleBackupPutConfig(w http.ResponseWriter, r *http.Request) {
	// Decoded ONTO what is stored, not into a blank config.
	//
	// This decoded a whole Config and saved it verbatim, so every field the
	// sender left out was silently reset. The client does exactly that: it
	// sends six fields and omits the rest, so saving any backup setting from a
	// screen wiped the recipients able to open this identity's archives, and
	// wiped whether this machine had volunteered to hold archives for other
	// identities — turning a working destination somebody else relies on into
	// one that refuses everything, with nothing said.
	//
	// Decoding onto the stored value means an absent field keeps what it had,
	// and only what was actually sent can change. Guarding one field at a time
	// would leave the next one to be found the same way.
	body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRecoveryBody))
	if rerr != nil {
		writeError(w, http.StatusBadRequest, "Invalid config", rerr.Error())
		return
	}
	enabled := false
	// Read, checked and written with no other writer in between, so nothing
	// written meanwhile is undone: the owners' keys, who must help open a
	// backup, a destination's result.
	err := s.backupService().ChangeConfig(func(cfg *backup.Config) error {
		// What only the machine records of itself is never taken from a
		// request: when an owner's device opened one of its backups, which
		// status calls "verified by an owner", and which owners its encrypted
		// volume's recovery slot was made for.
		openedByAnOwnerWas, volumeSealedToWas := cfg.OpenedByAnOwnerAt, cfg.VolumeSealedTo
		// CLONED, not aliased. A slice header copy shares its backing array, and
		// json.Unmarshal decodes into that same array whenever the incoming list
		// fits the existing capacity — so "before" became the new value too, and
		// the comparison below was a slice against itself. The guard passed for
		// every agent that already had a recipient, which is every paired agent.
		before := slices.Clone(cfg.SealToPublicKeysB64)
		// The owner bytes beside each key go with it: they are written into every
		// archive header and into the sealed volume's recovery token, and are set
		// with the keys when a machine is paired, or from a checked archive on
		// restore.
		ownerBytesBefore := slices.Clone(cfg.SealToOwnerBytesB64)
		// Encoded, not kept, for the same reason: decoding writes into the slices
		// the stored value already has.
		wayInBefore, _ := json.Marshal(theWayIn(*cfg))

		// The same aliasing problem, one field deeper.
		//
		// Go decodes a JSON array onto an existing slice POSITIONALLY, reusing
		// each element in place, so a field the client omits keeps whatever the
		// destination at that INDEX had. Send a shorter or reordered list — which
		// is what removing a destination does — and the answer belonging to one
		// destination silently attaches to another.
		//
		// That is tolerable for a label. It is not tolerable for Elsewhere, which
		// is the owner's own statement that a destination is not in the same
		// building, and which decides whether the agent says a fire would take
		// everything. So the answers are taken from what was stored, by ID, after
		// the decode.
		elsewhereWas := map[string]bool{}
		for _, d := range cfg.Destinations {
			elsewhereWas[d.ID] = d.Elsewhere
		}

		if err := json.NewDecoder(bytes.NewReader(body)).Decode(cfg); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid config", err.Error())
			return errThePutIsAnswered
		}

		// Put each destination's own answer back, by identity rather than by
		// position. A client that genuinely means to change one sends it, and this
		// keeps the sent value; a client that omits it keeps what that destination
		// had rather than inheriting a neighbour's.
		var sent struct {
			Destinations []struct {
				ID        string `json:"id"`
				Elsewhere *bool  `json:"elsewhere"`
			} `json:"destinations"`
		}
		saidElsewhere := map[string]bool{}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &sent); err == nil {
				for _, d := range sent.Destinations {
					if d.Elsewhere != nil {
						saidElsewhere[d.ID] = *d.Elsewhere
					}
				}
			}
		}
		for i := range cfg.Destinations {
			id := cfg.Destinations[i].ID
			if answer, ok := saidElsewhere[id]; ok {
				cfg.Destinations[i].Elsewhere = answer
				continue
			}
			cfg.Destinations[i].Elsewhere = elsewhereWas[id]
		}

		// Recipients are not settable here.
		//
		// A seal recipient is a standing key to every archive this agent writes
		// from now on, openable by that recipient alone and by nobody else's
		// inspection: the archive deliberately carries no recipient names, so a
		// planted slot looks exactly like a legitimate one. There is already a path
		// that does this properly — it validates each key and runs only after the
		// claimant has proved control of the identity.
		if !slices.Equal(cfg.SealToPublicKeysB64, before) ||
			!slices.Equal(cfg.SealToOwnerBytesB64, ownerBytesBefore) {
			writeError(w, http.StatusConflict, "Recipients are not set here",
				"who can open this identity's archives is decided when a machine is paired, "+
					"not by writing configuration")
			return errThePutIsAnswered
		}

		// Who must help open a backup is the owner's to decide, as it is on
		// PUT /api/recovery/who-holds-this, which is closed to a controller. A
		// controller that could write it here would go around that: it could make
		// every archive, the owner's copy included, need shares from holders it
		// chose.
		//
		// What a controller may still change here cannot open anything or decide
		// who can: whether and when backups run, which tiers they carry, where
		// they go (ADR-050 has a controller manage destinations; on a machine with
		// owners, what reaches a destination is sealed to the owners alone), the
		// redundancy warning it has read, and what this machine offers to hold
		// for others, which PUT /api/backup/offer already opens to it. Switching
		// enabled off stops scheduled backups; status shows it.
		if _, isController := TheControllerThatAsked(r); isController {
			if wayInAfter, _ := json.Marshal(theWayIn(*cfg)); !bytes.Equal(wayInAfter, wayInBefore) {
				writeError(w, http.StatusConflict, "Who must help open a backup is not set here",
					"who holds a share of this identity's recovery is the owner's decision, made "+
						"from the device holding the key")
				return errThePutIsAnswered
			}
		}

		cfg.OpenedByAnOwnerAt, cfg.VolumeSealedTo = openedByAnOwnerWas, volumeSealedToWas
		enabled = cfg.Enabled
		return nil
	})
	if errors.Is(err, errThePutIsAnswered) {
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Save config failed", err.Error())
		return
	}
	if enabled {
		s.backupService().Scheduler.StartDaily()
	}
	jsonreply.Write(w, http.StatusOK, map[string]bool{"success": true})
}

// theWayIn is the part of the configuration that decides what it takes to
// open this identity's archives.
func theWayIn(cfg backup.Config) any {
	return struct {
		Split          backup.HowTheWayInIsSplit
		RecoveryPreset string
	}{cfg.Split, cfg.RecoveryPreset}
}

type backupDestinationRequest struct {
	Destination backup.Destination `json:"destination"`
}

func (s *CoreServer) handleBackupUpsertDestination(w http.ResponseWriter, r *http.Request) {
	var req backupDestinationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if req.Destination.ID == "" {
		req.Destination.ID = uuid.New().String()
	}
	if err := backup.ValidateDestination(req.Destination); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid destination", err.Error())
		return
	}
	if err := s.backupService().ChangeConfig(func(cfg *backup.Config) error {
		backup.UpsertDestination(cfg, req.Destination)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "Save failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, req.Destination)
}

func (s *CoreServer) handleBackupDeleteDestination(w http.ResponseWriter, r *http.Request) {
	// RemoveDestination, not a filter over the config: a Google Drive
	// destination's sign-in must be cancelled at Google and its credential file
	// deleted, or removing it here leaves the grant live.
	if _, err := s.backupService().RemoveDestination(chi.URLParam(r, "id")); err != nil {
		writeError(w, http.StatusInternalServerError, "Remove failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type backupReceiveRequest struct {
	ProtocolVersion int    `json:"protocol_version"`
	IdentityAID     string `json:"identity_aid"`
	ArchiveB64      string `json:"archive_b64"`
}

// maxArchiveUpload bounds what an unauthenticated caller can make this agent
// hold in memory.
//
// The offer decides whether an archive is KEPT, and it is consulted far too
// late to decide whether one is READ: by then the body has been decoded into a
// string and base64-decoded into bytes, so a machine accepting nothing for
// nobody was as exposed as one that had volunteered. Every other route in this
// package that takes a JSON body already limits it.
const maxArchiveUpload = boundedread.ArchiveUploadBase64 // 2 GiB of base64, 1.5 GiB of archive; the most boundedread.Archive lets be fetched back

func (s *CoreServer) handleBackupReceive(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxArchiveUpload)
	var req backupReceiveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	// Consent before allocation, as far as it can be taken.
	//
	// The size limit above bounds the damage; it does not stop a machine that
	// holds nothing for nobody from being made to allocate up to that limit.
	// The identifier is small and arrives in the same body, so the offer can be
	// consulted before the archive is decoded into a second copy. The
	// authoritative check still runs inside ReceiveArchive — this one exists to
	// refuse earlier, not instead.
	if refusal := s.mayHold(req.IdentityAID); refusal != nil {
		writeError(w, http.StatusConflict, "This machine will not hold that", refusal.Error())
		return
	}
	raw, err := backup.DecodeB64(req.ArchiveB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid archive", err.Error())
		return
	}
	// Backup-only device stores opaque ciphertext — never unwraps BEK.
	path, err := s.backupService().ReceiveArchive(req.IdentityAID, raw)
	if err != nil {
		// A refusal is not a failure, and the difference has to survive the
		// trip. The pushing agent shows this to somebody, and "this machine is
		// full" or "we are not taking on new identities" are things they can
		// act on, where a 500 is not. 409 because retrying changes nothing
		// until a person changes something.
		var refused *backup.RefusedToHold
		if errors.As(err, &refused) {
			writeError(w, http.StatusConflict, "This machine will not hold that",
				refused.Reason)
			return
		}
		writeError(w, http.StatusInternalServerError, "Store failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, backup.PushResponse{
		Received:   true,
		StoredPath: path,
		Message:    "opaque archive stored",
	})
}

func (s *CoreServer) handleBackupListReceived(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "identityAID")
	// See handleBackupDownload. "GET /api/backup/receive/.." listed this
	// agent's whole data directory to anybody who asked.
	if err := backup.AcceptableAID(aid); err != nil {
		writeError(w, http.StatusBadRequest, "Not an identifier", err.Error())
		return
	}
	paths, err := s.backupService().ListReceived(aid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "List failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"archives": paths})
}

func (s *CoreServer) handleBackupTrigger(w http.ResponseWriter, r *http.Request) {
	// Say whether it can actually happen, rather than reporting success for
	// something that will skip quietly minutes later. That is how backups went
	// un-taken for as long as they did: this route always answered
	// "scheduled", and the only trace of the truth was a log line.
	if s.backupService().BeingFounded() {
		writeError(w, http.StatusConflict, "This machine is being founded", backup.ErrBeingFounded.Error())
		return
	}
	if sch := s.backupService().Scheduler; sch != nil {
		if err := sch.CanRun(); errors.Is(err, backup.ErrNothingElseCouldOpenIt) {
			why := s.backupService().WhyNoBackupIsWritten()
			jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: "No backup is written",
				Details: why.Reason, Code: why.Code})
			return
		} else if errors.Is(err, backup.ErrCannotSignAsTheIdentity) {
			why := backup.WhyItCannotSign()
			jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: "No backup is written",
				Details: why.Reason, Code: why.Code})
			return
		} else if err != nil {
			writeError(w, http.StatusConflict, "This agent cannot take a backup", err.Error())
			return
		}
	}
	s.notifyBackupEvent(backup.EventManual)
	jsonreply.Write(w, http.StatusOK, map[string]string{"status": "scheduled"})
}

type backupCredentialsRequest struct {
	Credentials backup.RemoteCredentialSecrets `json:"credentials"`
}

func (s *CoreServer) handleBackupSaveCredentials(w http.ResponseWriter, r *http.Request) {
	var req backupCredentialsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	id, err := s.backupService().SaveDestinationCredentials(req.Credentials)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Save credentials failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]string{"credential_id": id})
}

func (s *CoreServer) handleBackupPull(w http.ResponseWriter, r *http.Request) {
	destID := chi.URLParam(r, "destID")
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Load config failed", err.Error())
		return
	}
	var dest *backup.Destination
	for i := range cfg.Destinations {
		if cfg.Destinations[i].ID == destID {
			dest = &cfg.Destinations[i]
			break
		}
	}
	if dest == nil {
		writeError(w, http.StatusNotFound, "Destination not found", destID)
		return
	}
	// Streamed from a file this agent wrote it to, as the archive's own bytes.
	// It used to be read whole and base64-encoded into a JSON body, which put
	// the archive in memory three times over — about 3 GB for the largest one
	// accepted, which ends a phone's process.
	path, key, size, done, err := s.backupService().PullLatestArchiveToFile(*dest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Pull failed", err.Error())
		return
	}
	defer done()
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Pull failed", err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set(ArchiveObjectKeyHeader, url.PathEscape(key))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// ArchiveObjectKeyHeader carries the name an archive had in the destination it
// was pulled from, path-escaped.
const ArchiveObjectKeyHeader = "X-Archive-Object-Key"

// handleBackupDownload serves a received opaque archive back to its owner.
//
// PUBLIC and unauthenticated, like the two routes beside it: an identity
// recovering has no credential to present yet, which is the whole situation.
// That makes both parameters attacker-controlled, and both used to be joined
// straight onto a filesystem path.
//
//	GET /api/backup/receive/../download/backup_config.json
//
// returned the file. filepath.Join collapses the "..", so any host that could
// open a connection could list this agent's data directory and read the files
// sitting in it — contacts, profile, the backup configuration. The write side
// of this same surface was given an identifier check; these two read routes
// were not, and they are the half that hands data out.
func (s *CoreServer) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	identityAID := chi.URLParam(r, "identityAID")
	if err := backup.AcceptableAID(identityAID); err != nil {
		writeError(w, http.StatusBadRequest, "Not an identifier", err.Error())
		return
	}
	name := chi.URLParam(r, "name")
	if err := backup.AcceptableArchiveName(name); err != nil {
		writeError(w, http.StatusBadRequest, "Not an archive", err.Error())
		return
	}
	root := filepath.Join(s.DataDir, "backup_receive")
	path := filepath.Join(root, identityAID, name)
	// Confirmed to be inside the receive directory before it is opened, the
	// same second lock StopHoldingFor puts on its delete. The allowlists above
	// already make traversal impossible; this survives one of them being
	// loosened later by somebody who does not know that is what is holding the
	// door shut.
	if rel, rerr := filepath.Rel(root, path); rerr != nil ||
		rel != filepath.Join(identityAID, name) {
		writeError(w, http.StatusBadRequest, "Not an archive",
			"that is not somewhere this machine keeps archives")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusNotFound, "Not found", err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, f)
}

// handleBackupHeld answers "what is this machine holding, and for whom".
//
// Metadata only — identifier, how many archives, how much disk, when the last
// one arrived. Never contents, and there is no route that would return them:
// the archives are sealed to keys this machine does not have, so the honest
// screen is one that shows a person enough to manage disk and notice a backup
// that stopped arriving, and nothing more.
func (s *CoreServer) handleBackupHeld(w http.ResponseWriter, r *http.Request) {
	// Archives stored before a push had to name its sender sit loose in the
	// receive directory and are reachable by nothing. Gathered here, on the
	// screen that reports them, rather than in a startup path where a failure
	// would be invisible.
	if _, merr := s.backupService().AdoptArchivesFiledUnderNoIdentity(); merr != nil {
		log.Printf("[backup] could not tidy archives that name no identity: %v", merr)
	}
	held, err := s.backupService().Held()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read what this machine holds", err.Error())
		return
	}
	// Reported beside the identities and never as one. Gathering them somewhere
	// tidy is not the same as making them visible: Held skips any directory
	// that is not a well-formed identifier, so a screen that only moved them
	// would leave them exactly where they started, which is unseen — the state
	// this whole screen exists to end.
	body := map[string]interface{}{"held": held}
	if u, uerr := s.backupService().UnattributedArchives(); uerr != nil {
		log.Printf("[backup] could not read archives that name no identity: %v", uerr)
	} else if u != nil {
		body["unattributed"] = u
	}
	jsonreply.Write(w, http.StatusOK, body)
}

func (s *CoreServer) handleBackupGetOffer(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Load config failed", err.Error())
		return
	}
	offer := cfg.Offer
	if offer.ReserveBytes == 0 {
		// A config written before this existed decodes to a zero reserve, which
		// would mean "fill the disk completely". Reported as the default rather
		// than as zero, because this value is shown to somebody.
		offer.ReserveBytes = backup.DefaultOffer().ReserveBytes
	}
	jsonreply.Write(w, http.StatusOK, offer)
}

// handleBackupPutOffer is where a machine volunteers, and stops volunteering.
func (s *CoreServer) handleBackupPutOffer(w http.ResponseWriter, r *http.Request) {
	var offer backup.Offer
	if err := json.NewDecoder(r.Body).Decode(&offer); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid offer", err.Error())
		return
	}
	if offer.ReserveBytes <= 0 {
		offer.ReserveBytes = backup.DefaultOffer().ReserveBytes
	}
	if err := s.backupService().ChangeConfig(func(cfg *backup.Config) error {
		cfg.Offer = offer
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "Save config failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, offer)
}

// handleBackupStopHolding removes what this machine holds for one identity.
//
// Whoever owns the hardware is entitled to their disk back. What they are not
// entitled to is doing it silently: the identity has to be told, or it goes on
// believing it has an off-site copy it does not have, which is the worst state
// of the three. Telling it is the caller's job and is not yet built —
// tracked rather than pretended.
func (s *CoreServer) handleBackupStopHolding(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "identityAID")
	if err := s.backupService().StopHoldingFor(aid); err != nil {
		var refused *backup.RefusedToHold
		if errors.As(err, &refused) {
			writeError(w, http.StatusBadRequest, "Not something this machine holds", refused.Reason)
			return
		}
		writeError(w, http.StatusInternalServerError, "Could not remove", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mayHold answers whether this machine would hold an archive for this identity,
// without needing the archive.
//
// A cheap pre-check so a refusal costs a caller nothing and this machine no
// memory. It deliberately mirrors rather than replaces the check inside
// ReceiveArchive: that one is the gate, and it runs whether or not this one
// did.
func (s *CoreServer) mayHold(aid string) error {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		// Cannot tell. Fall through and let the real check answer.
		return nil
	}
	held, _ := s.backupService().ListReceived(aid)
	return cfg.Offer.MayAccept(aid, len(held) > 0)
}

type backupGoogleStartRequest struct {
	RedirectURI string `json:"redirect_uri"`
}

// handleBackupGoogleStart returns the Google address the app opens for the
// person to sign in at.
func (s *CoreServer) handleBackupGoogleStart(w http.ResponseWriter, r *http.Request) {
	var req backupGoogleStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	authURL, state, err := s.backupService().StartGoogleSignIn(req.RedirectURI)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Cannot start Google sign-in", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]string{"auth_url": authURL, "state": state})
}

type backupGoogleCompleteRequest struct {
	State       string `json:"state"`
	Code        string `json:"code"`
	RedirectURI string `json:"redirect_uri"`
}

// handleBackupGoogleComplete takes the code Google returned to the app and
// makes the Drive destination. It works on a machine with no destinations, which
// is what restoring onto a different machine is.
func (s *CoreServer) handleBackupGoogleComplete(w http.ResponseWriter, r *http.Request) {
	var req backupGoogleCompleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	dest, err := s.backupService().CompleteGoogleSignIn(req.State, req.Code, req.RedirectURI)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Google sign-in failed", err.Error())
		return
	}
	// The credential id is a file name, not something the app needs.
	dest.CredentialID = ""
	jsonreply.Write(w, http.StatusOK, map[string]any{"destination": dest})
}
