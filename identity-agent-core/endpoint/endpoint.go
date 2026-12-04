package endpoint

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"identity-agent-core/relay"
	"identity-agent-core/tunnel"
)

// EndpointPersister is a minimal interface for persisting endpoint state.
// Implemented by store.SQLiteStore — defined here to avoid a circular import.
type EndpointPersister interface {
	GetEndpoint() (url, source string, err error)
	SaveEndpoint(url, source string) error
}

type EndpointState struct {
	URL       string `json:"url"`
	Source    string `json:"source"`
	UpdatedAt string `json:"updated_at"`
}

type EndpointService struct {
	currentURL    string
	source        string
	updatedAt     time.Time
	tunnelManager *tunnel.Manager
	relayManager  *relay.Manager
	overrideURL   string
	// servedOrigin is the origin whoever set this machine up serves it at,
	// told before the machine could be claimed. See SetServedOrigin.
	servedOrigin string
	// observedURL is where a trusted proxy said this agent is actually being
	// reached. See SetObservedURL.
	observedURL string
	localPort   int
	store       EndpointPersister
	onChange    []func(newURL, source string)
	mu          sync.RWMutex
}

func New(store EndpointPersister, localPort int) *EndpointService {
	es := &EndpointService{
		store:     store,
		localPort: localPort,
	}
	es.load()
	return es
}

func (es *EndpointService) SetPort(port int) {
	es.mu.Lock()
	es.localPort = port
	es.mu.Unlock()
	es.Refresh()
}

// SetRelayManager installs the relay, which outranks the tunnel when it is up.
//
// The ordering is about what the address is FOR rather than which is better
// plumbing. A tunnel address is ephemeral by nature — it is a byproduct of the
// vendor's product and dies when the process or the account does. A relay
// address is allocated to a signed enrollment, which is what makes it worth
// handing to somebody who has to find this agent again later. When both are
// available the durable one should be the one being published.
func (es *EndpointService) SetRelayManager(rm *relay.Manager) {
	es.mu.Lock()
	es.relayManager = rm
	es.mu.Unlock()
	es.Refresh()
}

func (es *EndpointService) SetTunnelManager(tm *tunnel.Manager) {
	es.mu.Lock()
	defer es.mu.Unlock()
	es.tunnelManager = tm
}

// SetServedOrigin records the origin this machine is served at, as told by
// whoever set it up, so that it is one of its own origins (OwnURLs). It is not
// an address it publishes: what it publishes is unchanged.
//
// A sealed machine on a confidential VM is reached through its host, at an
// address only the host knows, and its environment is part of its measured
// image, so it cannot be configured with PUBLIC_URL per machine. The host
// tells it instead, in the window before it can be claimed, on the same
// expectation that names who may claim it (ADR-062, Amendment of 2026-12-03).
func (es *EndpointService) SetServedOrigin(origin string) {
	es.mu.Lock()
	es.servedOrigin = strings.TrimRight(origin, "/")
	es.mu.Unlock()
}

func (es *EndpointService) SetOverrideURL(url string) {
	es.mu.Lock()
	es.overrideURL = strings.TrimRight(url, "/")
	es.mu.Unlock()
	es.Refresh()
}

// SetObservedURL records where a proxy in front of this agent says it is
// reached.
//
// An agent behind a reverse proxy cannot work its own public address out. It
// sees a request on loopback; the name, the scheme and the path prefix the
// person actually used are known only to the proxy. Guessing from a local
// interface produces an address that resolves nowhere, and publishing that in
// an OOBI hands counterparties somewhere they cannot reach.
//
// ONLY EVER CALLED FOR A REQUEST THE AGENT HAS BEEN TOLD TO TRUST. Forwarding
// headers are set by whoever sends them, so an agent that believed them from
// any caller could be told it lives at an attacker's address and would publish
// that as its own — which is why this is a separate method rather than
// something Refresh works out for itself.
//
// It sits below an explicit override, which is somebody stating the answer, and
// above a relay or tunnel, which are paths this agent knows about rather than
// the one a request actually arrived by.
func (es *EndpointService) SetObservedURL(url string) {
	es.mu.Lock()
	es.observedURL = strings.TrimRight(url, "/")
	es.mu.Unlock()
	es.Refresh()
}

func (es *EndpointService) OnChange(cb func(newURL, source string)) {
	es.mu.Lock()
	defer es.mu.Unlock()
	es.onChange = append(es.onChange, cb)
}

func (es *EndpointService) CurrentURL() string {
	es.mu.RLock()
	defer es.mu.RUnlock()
	return es.currentURL
}

func (es *EndpointService) Source() string {
	es.mu.RLock()
	defer es.mu.RUnlock()
	return es.source
}

func (es *EndpointService) UpdatedAt() time.Time {
	es.mu.RLock()
	defer es.mu.RUnlock()
	return es.updatedAt
}

func (es *EndpointService) State() EndpointState {
	es.mu.RLock()
	defer es.mu.RUnlock()
	return EndpointState{
		URL:       es.currentURL,
		Source:    es.source,
		UpdatedAt: es.updatedAt.UTC().Format(time.RFC3339),
	}
}

func (es *EndpointService) Refresh() {
	newURL, source := es.resolve()

	es.mu.Lock()
	changed := newURL != es.currentURL
	es.currentURL = newURL
	es.source = source
	if changed {
		es.updatedAt = time.Now()
	}
	callbacks := make([]func(string, string), len(es.onChange))
	copy(callbacks, es.onChange)
	es.mu.Unlock()

	if changed {
		log.Printf("[endpoint] URL updated: %s (source: %s)", newURL, source)
		es.save()
		for _, cb := range callbacks {
			cb(newURL, source)
		}
	}
}

// OwnURLs is every address this agent has been CONFIGURED with, or holds
// itself, not only the one it publishes: an explicit override, its relay, its
// tunnel, a configured public URL, the origin whoever set it up serves it at
// (SetServedOrigin), and loopback. The direct listener's address is not
// among them: it carries no management traffic. A request signed for an origin that is
// none of these was not meant for this agent.
//
// NEVER an address read off a request. The address a trusted proxy reported
// (SetObservedURL) and the published address, which may be that one or one
// saved from it, are left out on purpose: a forwarding header is the sender's,
// and an agent that took its own origins from one could be told by a proxy that
// the proxy's address is its own, which is the very relay this list exists to
// refuse. The served origin is not read off a request in that sense: it is
// told by whoever set the machine up, with who may claim it, before anybody
// else could reach it, and is kept only when that claim founds the machine. It
// is configuration delivered the only way a sealed machine can receive it.
func (es *EndpointService) OwnURLs() []string {
	es.mu.RLock()
	override, served := es.overrideURL, es.servedOrigin
	tm, rm, port := es.tunnelManager, es.relayManager, es.localPort
	es.mu.RUnlock()

	urls := []string{override, os.Getenv("PUBLIC_URL"), served}
	if rm != nil {
		urls = append(urls, rm.URL())
	}
	if tm != nil {
		urls = append(urls, tm.URL())
	}
	// The direct listener's address (DirectListenAddr) is left out on purpose. It
	// serves only public identifier documents and carries no management traffic,
	// so a controller never signs a request for it, and listing it would make a
	// LAN address an origin the agent accepts signed management requests for.
	urls = append(urls,
		fmt.Sprintf("http://localhost:%d", port),
		fmt.Sprintf("http://127.0.0.1:%d", port),
		fmt.Sprintf("http://[::1]:%d", port))
	out := urls[:0]
	for _, u := range urls {
		if u = strings.TrimRight(u, "/"); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func (es *EndpointService) resolve() (string, string) {
	es.mu.RLock()
	override := es.overrideURL
	observed := es.observedURL
	tm := es.tunnelManager
	rm := es.relayManager
	port := es.localPort
	es.mu.RUnlock()

	if override != "" {
		return override, "override"
	}

	// Where a trusted proxy said this agent is actually being reached.
	//
	// Above a relay or a tunnel because those are paths this agent knows it set
	// up, while this is the path a request actually arrived by — and when the
	// two disagree, the one somebody really used is the one that resolves. Below
	// an explicit override, which is a person stating the answer outright.
	//
	// SetObservedURL is the only way this is ever set, it is refused unless the
	// deployment opts in, and it takes the first trusted answer and then stops
	// looking. All of which was already true and guarded a value nothing read:
	// it was written in SetObservedURL and never consulted here, so an agent
	// behind a proxy learned its real address and then published a local one
	// anyway. The safety reasoning was sound and simply had no consumer.
	if observed != "" {
		return observed, "observed:proxy"
	}

	// URL() is empty unless the relay is genuinely connected, so an
	// allocated-but-unreachable relay falls through to the tunnel rather
	// than shadowing it with an address nothing is listening on.
	if rm != nil {
		if relayURL := rm.URL(); relayURL != "" {
			return strings.TrimRight(relayURL, "/"),
				fmt.Sprintf("relay:%s", rm.GetStatus().Provider)
		}
	}

	if tm != nil {
		tunnelURL := tm.URL()
		if tunnelURL != "" {
			status := tm.GetStatus()
			providerName := string(status.Provider)
			return strings.TrimRight(tunnelURL, "/"), fmt.Sprintf("tunnel:%s", providerName)
		}
	}

	if envURL := os.Getenv("PUBLIC_URL"); envURL != "" {
		return strings.TrimRight(envURL, "/"), "env:PUBLIC_URL"
	}

	// A LAN address is only worth publishing when something outside this box can
	// actually reach the agent there. The root/management surface binds loopback
	// only (see server.rootListenAddr), so the one off-box place an agent answers
	// directly is the path-scoped direct listener (AGENT_DIRECT_LISTEN_ADDR, ADR-042
	// §2). Short of that, advertise localhost: publishing http://<LAN-IP>:port into
	// an OOBI or pairing QR sends a counterparty to an address that answers with
	// connection-refused, a silent break. The port published is the direct
	// listener's own, never the root's.
	if host, dport, ok := DirectListenAddr(); ok && !IsLoopbackHost(host) {
		if ip := directAdvertiseIP(host); ip != "" {
			return fmt.Sprintf("http://%s:%d", ip, dport), fmt.Sprintf("local:%s", ip)
		}
	}

	return fmt.Sprintf("http://localhost:%d", port), "localhost"
}

func (es *EndpointService) save() {
	if es.store == nil {
		return
	}
	es.mu.RLock()
	url, source := es.currentURL, es.source
	es.mu.RUnlock()

	if err := es.store.SaveEndpoint(url, source); err != nil {
		log.Printf("[endpoint] Failed to save endpoint to store: %v", err)
	}
}

func (es *EndpointService) load() {
	if es.store == nil {
		return
	}
	url, source, err := es.store.GetEndpoint()
	if err != nil {
		log.Printf("[endpoint] Failed to load endpoint from store: %v", err)
		return
	}
	if url == "" {
		return
	}
	es.currentURL = url
	es.source = source
	es.updatedAt = time.Now()
	log.Printf("[endpoint] Loaded previous state: %s (source: %s)", url, source)
}

// DirectListenAddr is the host and port of the direct listener, the second,
// path-scoped listener a Direct-mode agent is reached on off-box (ADR-042 §2),
// and false when none is configured or the setting is not a host and a port.
//
// It reads AGENT_DIRECT_LISTEN_ADDR, the one signal both server.directListenAddr
// binds on and the advertised address resolves on, so binding and advertising
// cannot disagree. A port is required: the root surface has its own, and the two
// never share a socket.
func DirectListenAddr() (host string, port int, ok bool) {
	v := strings.TrimSpace(os.Getenv("AGENT_DIRECT_LISTEN_ADDR"))
	if v == "" {
		return "", 0, false
	}
	h, p, err := net.SplitHostPort(v)
	if err != nil || h == "" {
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, false
	}
	return h, n, true
}

// directAdvertiseIP is the address a counterparty is given for a direct listener
// bound to host: the host itself when it names one interface, this machine's LAN
// address when it names all of them (0.0.0.0).
func directAdvertiseIP(host string) string {
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		return host
	}
	if ip := net.ParseIP(host); ip == nil {
		return host // a name: published as given
	}
	return detectLocalIP()
}

// SealedInstanceIngress reports whether this agent runs as a sealed instance
// reached only through a host reverse proxy on its VM network interface — the
// sealed-instance model in ADR-042 §2. On that substrate the proxy and the agent
// do NOT share a loopback: the host reaches the guest over a NAT'd interface and
// guest loopback is unreachable from the host, so the agent must bind the
// interface for the proxy (and the provisioner) to reach it at all.
//
// This is NOT the direct listener (DirectListenAddr), which serves identifier
// documents only. Here the
// interface is reachable only from the host (the VM's user-mode NAT isolates it), that NAT
// makes every host-originated request present a non-loopback source so the owner
// gate treats it as remote-and-signed, and reaching the management surface
// through the proxy is the whole point of a sealed instance — so binding the
// interface is a supported production posture, not an exposure.
//
// Set only in the measured image's unit, so it is covered by the launch
// measurement an owner verifies. server.rootListenAddr binds on this signal.
func SealedInstanceIngress() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AGENT_SEALED_INSTANCE_INGRESS")))
	return v == "1" || v == "true"
}

// IsLoopbackHost reports whether host names the loopback interface — "localhost"
// or any address in 127.0.0.0/8 or ::1. It is the shared predicate both the
// listen address and the advertised address decide on, so the two stay in step.
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func detectLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ipNet.IP.To4() != nil {
				return ipNet.IP.String()
			}
		}
	}
	return ""
}
