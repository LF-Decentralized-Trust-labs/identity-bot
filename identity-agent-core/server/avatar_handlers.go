package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"

	"identity-agent-core/avatar"
	"identity-agent-core/store"
)

// The avatar endpoints, and the guarantee that there is always one.
//
// Everything here runs on the device. Generating a mark, scaling a photo and
// turning a photo into a drawing are all local computation — no model, no
// upload, no service. That is what lets the onboarding screen say your picture
// never leaves your phone and have it be literally true.

// ensureAvatar gives a profile an avatar if it has none, and reports whether it
// had to. Called after identity creation so no profile is ever without one, and
// safe to call repeatedly.
func (s *CoreServer) ensureAvatar() (created bool, err error) {
	if s.DataStore == nil {
		return false, nil
	}
	profile, err := s.DataStore.GetProfile()
	if err != nil {
		return false, err
	}
	if profile == nil {
		profile = &store.ProfileData{}
	}
	if profile.Photo != "" {
		return false, nil
	}
	generated, err := avatar.Generate()
	if err != nil {
		return false, err
	}
	profile.Photo = generated
	if err := s.DataStore.SaveProfile(*profile); err != nil {
		return false, err
	}
	return true, nil
}

// handleGenerateAvatar hands back a fresh generated avatar without saving it,
// so the user can look at it and ask for another before committing. Rerolling
// costs nothing and touches nothing.
func (s *CoreServer) handleGenerateAvatar(w http.ResponseWriter, r *http.Request) {
	generated, err := avatar.Generate()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not generate an avatar", err.Error())
		return
	}
	writeJSON(w, map[string]string{"avatar": generated})
}

// handleStylizeAvatar turns a submitted picture into a drawing of itself. The
// picture is processed in memory and never stored by this call — saving is the
// user's separate, deliberate act through the profile. It takes a picture by
// the rule (package avatar): the device makes it small before sending it.
func (s *CoreServer) handleStylizeAvatar(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPhotoBody) // see signedBodyBounds
	var req struct {
		Image string `json:"image"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Image == "" {
		if refuseABodyTooLong(w, err) {
			return
		}
		writeError(w, http.StatusBadRequest, "Missing image", "send {\"image\": \"<data URI or base64>\"}")
		return
	}
	raw, err := avatar.DecodeDataURI(req.Image)
	if err != nil {
		refuseAPicture(w, err)
		return
	}
	drawn, err := avatar.Stylize(raw)
	if err != nil {
		refuseAPicture(w, err)
		return
	}
	writeJSON(w, map[string]string{"avatar": drawn})
}

// pictureRefused is the title of every refusal of a picture, on every route
// that takes one. The reason, in words, is in the details.
const pictureRefused = "That picture cannot be used"

// refuseAPicture answers 400 with the words of a picture's refusal. Why a
// picture could not be read is the decoder's to say, and goes to the log.
func refuseAPicture(w http.ResponseWriter, err error) {
	if why := avatar.WhyUnreadable(err); why != nil {
		log.Printf("[identity-agent-core] a picture could not be read: %v", why)
	}
	writeError(w, http.StatusBadRequest, pictureRefused, err.Error())
}

// refuseABodyTooLong answers a request on a route that carries a picture
// whose body ran past its bound, in words that are true whatever the body
// held, and reports whether it did.
func refuseABodyTooLong(w http.ResponseWriter, err error) bool {
	var tooLong *http.MaxBytesError
	if !errors.As(err, &tooLong) {
		return false
	}
	writeError(w, http.StatusBadRequest, "That is more than this request may carry",
		fmt.Sprintf("a picture is at most %d by %d pixels and %d KB; if this carries a picture, make it smaller before sending it",
			avatar.Size, avatar.Size, avatar.MaxSourceBytes>>10))
	return true
}

// normalizeProfileAvatar makes the picture a profile is being saved with the
// one that is stored: a picture by the rule (package avatar), written again
// from its pixels as a square of avatar.Size a side. One that is not a
// picture by the rule is an error, in words, and the caller refuses the save.
// No picture at all is not an error; the save path draws one.
//
// stored is the picture the profile holds now. A save that sends that same
// picture back, as every save that changes another field does, leaves it as
// it is: it was made from its pixels when it was taken, and writing a JPEG
// again would cost it a little detail each time.
func normalizeProfileAvatar(profile *store.ProfileData, stored string) error {
	if profile.Photo == "" {
		return nil
	}
	if profile.Photo == stored && avatar.CheckDataURI(stored) == nil {
		return nil
	}
	taken, err := avatar.Taken(profile.Photo)
	if err != nil {
		return err
	}
	profile.Photo = taken
	return nil
}

// aPictureFromAnotherParty is a picture another party sent of itself, as it
// is kept or shown: only if it is a picture by the rule (package avatar), and
// then only its pixels, written again as a square of avatar.Size a side. One
// that is not a picture is dropped with a line in the log, and whatever it
// came with stands without it: who the other party is rests on its key
// history, never on its picture.
func aPictureFromAnotherParty(picture, from string) string {
	if picture == "" {
		return ""
	}
	taken, err := avatar.Taken(picture)
	if err != nil {
		log.Printf("[identity-agent-core] the picture sent by %s was not kept: %v", from, err)
		return ""
	}
	return taken
}
