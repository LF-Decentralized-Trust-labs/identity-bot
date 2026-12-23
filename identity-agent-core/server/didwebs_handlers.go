package server

import (
	"errors"
	"fmt"
	"identity-agent-core/asset"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/didwebs"
	"identity-agent-core/drivers"
)

func (s *CoreServer) mountDidWebsPublicRoutes(r chi.Router) {
	r.Get("/{aid}/did.json", s.handleDidJSON)
	r.Get("/{aid}/kel", s.handleKEL)
	r.Get("/{aid}/keri.cesr", s.handleKeriCesr)
	r.Get("/{aid}/oobi", s.handleAidOobi)
	r.Get("/oobi/{aid}", s.handleAidOobi)
}

func (s *CoreServer) handleDidJSON(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	in, err := s.publisherInput(r, aid)
	if err != nil {
		if errors.Is(err, errNotPublishable) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	raw, err := didwebs.BuildDidJSON(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/did+json; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=30")
	w.Header().Set("X-Keri-Keystate-Seq", strconv.Itoa(in.SequenceNumber))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *CoreServer) handleKEL(w http.ResponseWriter, r *http.Request) {
	s.serveCesrArtifact(w, r, true)
}

func (s *CoreServer) handleKeriCesr(w http.ResponseWriter, r *http.Request) {
	s.serveCesrArtifact(w, r, false)
}

func (s *CoreServer) serveCesrArtifact(w http.ResponseWriter, r *http.Request, canonical bool) {
	aid := chi.URLParam(r, "aid")
	in, err := s.publisherInput(r, aid)
	if err != nil {
		if errors.Is(err, errNotPublishable) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	raw, complete, receiptHdr := didwebs.BuildCesrStream(in)
	w.Header().Set("Content-Type", "application/cesr")
	w.Header().Set("Cache-Control", "max-age=30")
	w.Header().Set("X-Keri-Keystate-Seq", strconv.Itoa(in.SequenceNumber))
	if complete {
		w.Header().Set("X-Keri-Cesr-Complete", "true")
	} else {
		w.Header().Set("X-Keri-Cesr-Complete", "false")
	}
	w.Header().Set("X-Keri-Cesr-Witness-Receipts", receiptHdr)
	if canonical {
		w.Header().Set("X-Keri-Cesr-Path-Role", "canonical")
	} else {
		w.Header().Set("X-Keri-Cesr-Path-Role", "spec-compat-alias")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *CoreServer) handleAidOobi(w http.ResponseWriter, r *http.Request) {
	s.handleOobiServe(w, r)
}

func (s *CoreServer) publisherInput(r *http.Request, aid string) (didwebs.PublishInput, error) {
	// Derive host from relay allocation / active tunnel public_url (not raw r.Host).
	// This ensures did.json for a re-randomized relay P-AID uses the stable public_url host.
	direct := arrivedDirect(r)
	host := r.Host
	if idx := strings.Index(host, ":"); idx != -1 && !direct {
		host = host[:idx]
	}
	// Through a relay, the identifier is published at the address the request
	// came to, path included: did:webs keeps a path as further segments of the
	// identifier.
	if u, ok := s.relayedAddress(r); ok {
		host = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	} else if s.EndpointService != nil {
		if u := s.EndpointService.CurrentURL(); u != "" {
			if idx := strings.Index(u, "://"); idx != -1 {
				u = u[idx+3:]
			}
			if idx := strings.Index(u, "/"); idx != -1 {
				u = u[:idx]
			}
			// The direct listener is on a port of its own and nothing else says
			// which, so a document served there names it.
			if idx := strings.Index(u, ":"); idx != -1 && !direct {
				u = u[:idx]
			}
			if u != "" {
				host = u
			}
		}
	}
	identity, _ := s.DataStore.GetIdentity()
	if identity != nil && identity.AID == aid {
		return didwebs.PublishInput{}, fmt.Errorf("%w: root aid", errNotPublishable)
	}
	pubKey := ""
	if c, _ := s.DataStore.GetContact(aid); c != nil && c.PublicKey != "" {
		pubKey = c.PublicKey
	}
	var kelEvents []map[string]interface{}
	seq := 0
	kelName := aid
	var asAsset *asset.Asset
	if s.assetHandler != nil {
		assets, err := s.assetHandler.Store.ListAssets()
		if err != nil {
			return didwebs.PublishInput{}, fmt.Errorf("the assets this agent holds cannot be read: %w", err)
		}
		for _, a := range assets {
			if a.PairwiseAID == aid {
				kelName = a.DisplayName
				a := a
				asAsset = &a
				break
			}
		}
	}
	if s.KeriDriver != nil {
		kel, err := s.KeriDriver.GetKel(kelName)
		if err != nil && asAsset != nil {
			// The engine forgets every identity on a restart. An asset's is
			// rebuilt the same way the OOBI route rebuilds it, so this route does
			// not serve an empty log for an identity that exists.
			if rerr := s.reviveAssetIdentity(*asAsset); rerr == nil {
				kel, err = s.KeriDriver.GetKel(kelName)
			}
		}
		if err == nil && kel.AID != "" && kel.AID != aid {
			// Found by name, and it is another identity's log: publishing it
			// would put another identity's key in this one's document.
			// Whose it is is not said: the caller chose the name.
			return didwebs.PublishInput{}, fmt.Errorf("no public key for aid %s", aid)
		}
		if err == nil {
			kelEvents = kel.KEL
			seq = kel.SequenceNumber
			// The identity's key if still empty: the signing key of its
			// newest establishment event, as drivers.TheSigningKey names it.
			if pubKey == "" {
				for _, ev := range kel.KEL {
					switch ev["t"] {
					case "icp", "rot", "dip", "drt":
						pubKey, _ = drivers.SigningKeyOfEvent(ev)
					}
				}
			}
		}
	}
	// Never the owner's key. This route publishes OTHER identities — the owner's
	// is refused above — so a key that could not be found for this one is an
	// error, not a cue to put the owner's key in its document, which would claim
	// the owner's key controls an identity it does not.
	if pubKey == "" {
		return didwebs.PublishInput{}, fmt.Errorf("no public key for aid %s", aid)
	}
	// Real witness receipt counts (plumbed; default conservative until per-AID tracking is wired in witness service).
	receipts, threshold := 0, 5
	if s.WitnessService != nil {
		// TODO(joint with the CESR-stream driver): query actual receipt count / threshold for this aid from witness state.
		threshold = 5
	}
	return didwebs.PublishInput{
		AID: aid, Host: host, PublicKeyB64: pubKey, Plain: direct,
		SequenceNumber: seq, KELEvents: kelEvents,
		WitnessReceipts: receipts, WitnessThreshold: threshold,
	}, nil
}

var errNotPublishable = errors.New("not publishable")
