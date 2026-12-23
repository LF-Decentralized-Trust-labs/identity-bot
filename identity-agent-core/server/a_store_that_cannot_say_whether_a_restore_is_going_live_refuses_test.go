package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// exchangesUnreadable is a store whose exchanges cannot be read just now.
type exchangesUnreadable struct{ store.Store }

func (exchangesUnreadable) LiveExchange() (*store.FoundingExchange, error) {
	return nil, errors.New("database is locked")
}

// A machine whose store cannot say whether a restore is going live answers
// as though one were: it signs, proves and serves nothing as the identity
// until the store can say. A check that cannot read its store refuses, and
// never answers as if it had passed.
func TestAStoreThatCannotSayWhetherARestoreIsGoingLiveRefuses(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	router := s.buildRouter()
	// While the store answers, the identity is served.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, local("GET", "/api/identity", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("the identity was not served while the store answered: %d", rec.Code)
	}

	replaceStore(t, s, exchangesUnreadable{s.DataStore})
	if !s.aRestoreIsGoingLive() {
		t.Fatal("a store that cannot be read was taken to say no restore is going live")
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, local("GET", "/api/identity", ""))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("the identity was served while the store could not say whether a restore is going live: %d %s",
			rec.Code, rec.Body.String())
	}

	// The app still learns that this is the core it started, or it would take
	// it for one that is gone and start it again in the middle of the restore.
	nonce := "a-fresh-nonce-0123456789"
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, local("GET", "/api/local-owner/proof?nonce="+nonce, ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), LocalOwnerProof(s.localOwnerSecret, nonce, s.Port)) {
		t.Fatalf("the core did not prove itself to its app while a restore is going live: %d %s",
			rec.Code, rec.Body.String())
	}
}
