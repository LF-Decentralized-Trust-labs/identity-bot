package login

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// A person decides on a sign-in by who asks. Two things in a challenge could
// tell them, and only one is a fact:
//
//   - the address this Identity Agent fetched the challenge from, which is also
//     where the answer goes (checkAnsweredWhereAsked). It is what the person is
//     shown.
//   - the audience, which the site writes about itself. It is often another
//     address for a good reason: a website's sign-in is served by its owner's
//     Identity Agent, at a relay or a host of its own, and a utility app may give
//     a name and no address. So a difference refuses nothing, and the audience is
//     shown as the site's own word (SiteNameUnchecked).

// errNotAnAddress is an address that cannot be shown to a person as one.
var errNotAnAddress = errors.New("it is not a plain http or https address")

// errAnsweredElsewhere is a challenge served from an address its signature does
// not name: a genuine one passed on by somebody else, or one that would send the
// answer somewhere the person is not shown.
var errAnsweredElsewhere = errors.New("this sign-in was not served from the address the site signed it to be answered at")

// AskedFrom is the one spelling of the address a challenge is fetched from,
// whole: scheme, host, a port that is not the scheme's own, and the path above
// the pointer, since several Identity Agents can share a relay's host. The
// host is lower case, and a name with letters outside ASCII is in its xn--
// form, so a letter that only looks like another one is seen.
func AskedFrom(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errNotAnAddress
	}
	host, err := plainHost(u.Hostname())
	if err != nil {
		return "", err
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if climbs(path) {
		return "", errNotAnAddress
	}
	return u.Scheme + "://" + host + path, nil
}

// plainHost is host as the request to it dials it, in lower-case ASCII: an IP
// address, or a name of letters, digits, hyphens, underscores and dots. A name
// with letters outside ASCII goes through the conversion net/http dials with
// (idna.Lookup), so the name shown is the name that is asked. One that has no
// such form is refused.
func plainHost(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	for _, r := range host {
		if r > 127 {
			ascii, err := idna.Lookup.ToASCII(host)
			if err != nil {
				return "", errNotAnAddress
			}
			host = ascii
			break
		}
	}
	host = strings.ToLower(host)
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.' {
			return "", errNotAnAddress
		}
	}
	if host == "" {
		return "", errNotAnAddress
	}
	return host, nil
}

// climbs is whether an escaped path has a part that a server may read as "the
// folder above" or as a separator, so that it would end somewhere other than
// where it reads.
func climbs(escaped string) bool {
	low := strings.ToLower(escaped)
	if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") {
		return true
	}
	for _, seg := range strings.Split(strings.ReplaceAll(low, "%2e", "."), "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// checkAnsweredWhereAsked refuses a challenge whose signed callback is not under
// askedFrom, the address it was fetched from (as AskedFrom spells it). So the
// address the person is shown is one the site signed, and is where their answer
// goes. An Identity Agent issues the pointer and the callback from one address.
func checkAnsweredWhereAsked(askedFrom, callbackURL string) error {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return errAnsweredElsewhere
	}
	u.RawQuery, u.Fragment = "", ""
	callback, err := AskedFrom(u.String())
	if err != nil || !strings.HasPrefix(callback, askedFrom+"/") {
		return errAnsweredElsewhere
	}
	return nil
}

// SiteNameUnchecked is what a site calls itself, where that is anything but the
// address its sign-in was fetched from. "" when it is that address, or when it
// names nothing.
func SiteNameUnchecked(askedFrom, audience string) string {
	if named, err := AskedFrom(audience); err == nil && named == askedFrom {
		return ""
	}
	return strings.TrimSpace(audience)
}

// whereItCameFrom is the address to show for a sign-in fetched from base, after
// the checks that make it the truth.
func whereItCameFrom(base string, bundle *ChallengeBundle) (string, error) {
	askedFrom, err := AskedFrom(base)
	if err != nil {
		return "", fmt.Errorf("the address this sign-in came from cannot be shown: %w", err)
	}
	if err := checkAnsweredWhereAsked(askedFrom, bundle.CallbackURL); err != nil {
		return "", err
	}
	return askedFrom, nil
}
