package server

import (
	"fmt"
	"net/url"
	"strings"
)

// whereAnIdentityIsServed is the address oobi is served under (agentBaseFromOOBI),
// where oobi names aid. It is what every other route of the Identity Agent there
// hangs off, the key proof's among them, and is kept letter for letter as it was
// given, so that the address asked is the address dialled later. An address that
// names somebody else, or carries a user name or a fragment, is refused.
func whereAnIdentityIsServed(oobi, aid string) (string, error) {
	oobi = strings.TrimSpace(oobi)
	u, err := url.Parse(oobi)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || aid == "" {
		return "", fmt.Errorf("%q is not an address where %q can be introduced", oobi, aid)
	}
	base, err := agentBaseFromOOBI(oobi)
	if err != nil {
		return "", err
	}
	path, _, _ := strings.Cut(strings.TrimPrefix(oobi, base), "?")
	switch strings.TrimRight(path, "/") {
	case "/public/oobi/" + aid, "/oobi/" + aid, "/" + aid + "/oobi":
		return base, nil
	}
	return "", fmt.Errorf("%q does not name %s where an identity's introduction is served", oobi, aid)
}
