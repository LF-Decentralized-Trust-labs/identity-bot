package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"identity-agent-core/asset"
)

// Revocation is pushed (ADR-072 section 6, Amendment 12). When an installed app's
// grant ends, by any road (the person, the owner, the owner switching the front end
// off, a member removed, the app itself), the core tells the app's back end, so it
// ends that person's sessions at once instead of at its next standing check.
//
// The notice is signed with the app's own asset key (the identifier the person's
// link names), which the back end already holds the key for; it is posted to the
// address the sign-in was approved for (the audience the back end itself named
// when it started the sign-in) at login's GrantEndedPath. The wire shape and the
// check are packages/login-go's (grant_ended.go) and both run
// packages/login-web/test-vectors/grant-ended.json.
//
// Telling the back end never holds up ending the grant, and never replaces the
// core's own refusal at each use: the grant is already gone here when the notice
// is sent. A back end that cannot be reached is tried again a few times, then left
// to its standing check, which asks whether the key still speaks (within a minute).
//
// Only an installed app's grant is pushed: a front end that lapses within a working
// day keeps no address, and is left to the back end's standing check (Amendment 12,
// "Not built").

const grantEndedPath = "/identity-agent/grant-ended"

// grantEndedBackoff is the wait before each attempt; a CoreServer's own list stands in for it in a test.
var grantEndedBackoff = []time.Duration{0, 2 * time.Second, 10 * time.Second, 60 * time.Second}

// grantEndedAtOnce bounds how many back ends are being told at once, so an owner
// switching a front end off for many grants, or an app with many, cannot start
// that many outbound calls to addresses the app chose.
const grantEndedAtOnce = 16

var grantEndedSlots = make(chan struct{}, grantEndedAtOnce)

// grantEndedFresh is how old a notice may be when an attempt starts. A back end refuses
// one dated more than five minutes from its clock (login-go's GrantEndedWindow), so a
// notice that waited for a slot, or for its retries, past this is dropped rather than
// sent stale; the minute is room for the attempt itself and for the two clocks differing.
// The back end's standing check still ends the session.
const grantEndedFresh = 4 * time.Minute

// grantEndedNotice is the wire body, held to login-go's GrantEnded.
type grantEndedNotice struct {
	V         int    `json:"v"`
	Asset     string `json:"asset"`
	Key       string `json:"key"`
	Person    string `json:"person"`
	Issued    string `json:"issued"`
	Signature string `json:"signature"`
}

// grantEndedStatement is what the asset's key signs, held to login-go's GrantEndedStatement.
func grantEndedStatement(assetAID, key, person, issued string) []byte {
	return []byte("identity-agent grant-ended v1\n" + assetAID + "\n" + key + "\n" + person + "\n" + issued)
}

func signGrantEnded(seed []byte, assetAID, key, person string, at time.Time) grantEndedNotice {
	issued := at.UTC().Format("2006-01-02T15:04:05Z")
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), grantEndedStatement(assetAID, key, person, issued))
	return grantEndedNotice{V: 1, Asset: assetAID, Key: key, Person: person, Issued: issued,
		Signature: base64.RawURLEncoding.EncodeToString(sig)}
}

// pushOrigin is the address a notice goes to, or why not: an https origin and
// nothing more (no user, path, query or fragment), because the address came from
// the app and the core is the one that will call it. An app may leave the port
// out, which the signed spelling of an origin (endpointrecord.CheckOrigin) never
// does.
func pushOrigin(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.Contains(origin, " ") {
		return "", errors.New("the address is not an https origin")
	}
	return "https://" + u.Host, nil
}

// refusePrivate stops a dial to an address that is not a public one: the core
// must not be made to call its own machine or a network behind it by an app that
// names such an address. It runs on the address actually dialled, after DNS.
func refusePrivate(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%s is not an address", host)
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("%s is not a public address", host)
	}
	for _, n := range notPublic {
		if n.Contains(ip) {
			return fmt.Errorf("%s is not a public address", host)
		}
	}
	return nil
}

// notPublic are the ranges the standard library's predicates leave out: the
// "this network" block, carrier-grade NAT, the protocol and benchmarking blocks,
// the reserved block, and the IPv6 forms that carry an IPv4 address inside
// (NAT64, 6to4, the compatible and mapped-in-6 forms), any of which can reach a
// private network behind a translator.
var notPublic = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "100::/64", "2001:db8::/32"} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}()

func (s *CoreServer) grantFreshFor() time.Duration {
	if s.grantFresh > 0 {
		return s.grantFresh
	}
	return grantEndedFresh
}

// grantPushHTTP is the client a notice is sent with: the one a test gives, or the
// core's own (grantPushDefault).
func (s *CoreServer) grantPushHTTP() *http.Client {
	if s.grantPushClient != nil {
		return s.grantPushClient
	}
	return grantPushDefault()
}

// grantPushDefault is the core's one client for notices, made once so its connections are
// reused: it dials public addresses only, follows no redirect and gives up in ten seconds.
var grantPushDefault = sync.OnceValue(func() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, Control: refusePrivate}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
})

// tellBackEndsGrantsEnded is browserKeys.ended: it starts one push for each grant
// that had an address, and returns at once.
func (s *CoreServer) tellBackEndsGrantsEnded(gone []browserKeyRecord) {
	// The notice is dated when the grant ended, not when it is sent, so a back end
	// ending the sessions begun at or before it never ends one the person began
	// again later, however late an attempt is.
	ended := time.Now()
	ctx := s.AppCtx
	if ctx == nil {
		ctx = context.Background()
	}
	for _, r := range gone {
		if r.Push == "" {
			continue
		}
		go func(r browserKeyRecord) {
			select {
			case grantEndedSlots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-grantEndedSlots }()
			// A notice that waited here too long is dropped by tellBackEnd before its first attempt.
			s.tellBackEnd(ctx, r, ended)
		}(r)
	}
}

func (s *CoreServer) tellBackEnd(ctx context.Context, r browserKeyRecord, ended time.Time) {
	origin, err := pushOrigin(r.Push)
	if err != nil {
		log.Printf("[identity-agent-core] not telling the back end of %s its grant ended: %v", r.Asset, err)
		return
	}
	if s.assetHandler == nil || s.assetHandler.Store == nil {
		return
	}
	a, found, err := s.assetHandler.Store.GetAsset(r.Asset)
	if err != nil || !found || a.PairwiseAID == "" {
		log.Printf("[identity-agent-core] not telling the back end of %s its grant ended: the app is gone or has no identifier", r.Asset)
		return
	}
	seed, err := asset.AssetSigningSeed(s.DataDir, a)
	if err != nil {
		log.Printf("[identity-agent-core] could not sign a grant-ended notice for %s: %v", r.Asset, err)
		return
	}
	// Signed once: every attempt carries the same notice, dated when the grant
	// ended. The attempts all fall well inside the window a back end takes.
	body, _ := json.Marshal(signGrantEnded(seed, a.PairwiseAID, r.Thumbprint, r.Person, ended))
	var last error
	backoff := s.grantBackoff
	if backoff == nil {
		backoff = grantEndedBackoff
	}
	for i, wait := range backoff {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if time.Since(ended) > s.grantFreshFor() {
			last = errors.New("the notice is too old to be taken now")
			break
		}
		// A key that has been given a grant again since, for the same person, is not
		// told about again: the notice's date already spares the new session, and this
		// also spares it where the person signed in again within the same second. A
		// grant for someone else at the same key does not stop the first person's
		// sessions being ended.
		if i > 0 {
			if again, speaks := s.browserKeys().Get(r.Asset, r.Thumbprint, time.Now()); speaks && again.Person == r.Person {
				return
			}
		}
		last = s.postGrantEnded(ctx, origin+grantEndedPath, body)
		var refused *refusedNotice
		if last == nil || errors.As(last, &refused) {
			break
		}
	}
	if last != nil {
		log.Printf("[identity-agent-core] the back end of %s was not told a grant ended (it will find out at its standing check): %v", r.Asset, last)
	}
}

type refusedNotice struct{ code int }

func (e *refusedNotice) Error() string {
	return fmt.Sprintf("the back end refused the notice with %d", e.code)
}

func (s *CoreServer) postGrantEnded(ctx context.Context, to string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.grantPushHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	// A 4xx other than a timeout or a rate limit is the back end's answer, and the
	// same notice would be refused again.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return &refusedNotice{resp.StatusCode}
	}
	return fmt.Errorf("the back end answered %d", resp.StatusCode)
}
