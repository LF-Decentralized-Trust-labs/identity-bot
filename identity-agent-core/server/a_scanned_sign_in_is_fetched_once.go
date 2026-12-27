package server

import (
	"strings"
	"time"
)

// A scanned sign-in is fetched and checked once, when its consent screen is
// built. The decode step keeps the Ask it fetched, and the login handler keeps
// the challenge it verified with it (login.Handler.Preview). The execute that
// answers the screen uses both, so the person's tap is answered without
// fetching the Ask, the challenge and the site's key log a second time.
//
// What is kept is only ever what this Identity Agent fetched itself. Execute
// takes it only for the exact address scanned and only when its digest is the
// one the client echoes back (ask_digest), so it is the document the person
// approved. Every check execute makes on a fetched Ask (expiry, signature,
// consent binding) is made on a kept one too.

// keptAskLifetime is how long a sign-in Ask is kept for its answer: ten
// minutes, the lifetime a sign-in challenge is issued with by convention.
// Past it the Ask is fetched again; its own expiry is checked either way.
const keptAskLifetime = 10 * time.Minute

// keptAskMax is the most sign-in Asks kept at once; the oldest goes first.
const keptAskMax = 32

type keptAsk struct {
	bytes []byte
	at    time.Time
}

// keepAsk keeps a sign-in Ask fetched for a consent screen. Only sign-ins
// (t=1) are kept: other actions are fetched again when answered, as before.
func (s *CoreServer) keepAsk(ctx AskContext, now time.Time) {
	if ctx.T != 1 {
		return
	}
	s.keptAsksMu.Lock()
	defer s.keptAsksMu.Unlock()
	if s.keptAsks == nil {
		s.keptAsks = map[string]keptAsk{}
	}
	for u, k := range s.keptAsks {
		if now.Sub(k.at) > keptAskLifetime {
			delete(s.keptAsks, u)
		}
	}
	delete(s.keptAsks, ctx.URL)
	for len(s.keptAsks) >= keptAskMax {
		oldestURL, oldest := "", time.Time{}
		for u, k := range s.keptAsks {
			if oldestURL == "" || k.at.Before(oldest) {
				oldestURL, oldest = u, k.at
			}
		}
		delete(s.keptAsks, oldestURL)
	}
	s.keptAsks[ctx.URL] = keptAsk{bytes: append([]byte(nil), ctx.AskBytes...), at: now}
}

// takeKeptAsk returns the Ask kept for rawURL when it is still within its
// lifetime and its digest is digest, and forgets it: it answers one execute.
// An execute with another digest leaves it for the one that approved it.
// ok is false otherwise, and the caller fetches the Ask as before.
func (s *CoreServer) takeKeptAsk(rawURL, digest string, now time.Time) (AskContext, bool) {
	if digest == "" {
		return AskContext{}, false
	}
	rawURL, _, _ = strings.Cut(rawURL, "#")
	s.keptAsksMu.Lock()
	k, held := s.keptAsks[rawURL]
	match := held && askDigest(k.bytes) == digest
	if match {
		delete(s.keptAsks, rawURL)
	}
	s.keptAsksMu.Unlock()
	if !match || now.Sub(k.at) > keptAskLifetime {
		return AskContext{}, false
	}
	ctx, err := parseAskPointer(rawURL)
	if err != nil {
		return AskContext{}, false
	}
	t, err := askActionType(k.bytes)
	if err != nil || t != 1 {
		return AskContext{}, false
	}
	ctx.AskBytes, ctx.T = k.bytes, t
	return ctx, true
}
