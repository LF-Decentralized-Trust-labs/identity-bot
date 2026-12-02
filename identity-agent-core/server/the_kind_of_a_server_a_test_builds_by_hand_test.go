package server

import "identity-agent-core/devicekind"

// A server a test of this package puts together by hand, without New, is a
// machine that waits to be owned, unless the test says otherwise: most of
// these tests stand an Identity Agent that made its own root seed. Outside
// this package's tests such a server is a front end only, which makes
// nothing (kindOfAServerNotMadeByNew). A server made by New is always the
// kind it was declared.
func init() { kindOfAServerNotMadeByNew = devicekind.Machine }
