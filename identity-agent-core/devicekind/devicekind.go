// Package devicekind is the kind of device an Identity Agent's core runs on,
// which is declared to the core before it starts and never discovered by it.
//
// The core is the same code on a phone, on a machine its owner rents and
// beside a front end that only reaches an Identity Agent kept elsewhere. What
// may make or replace a root seed there, and what the backup status may say,
// differs between the three (ADR-029 Amendment 10), and the core cannot tell
// which it is. So whoever starts it says.
package devicekind

import (
	"fmt"
	"strings"
)

// Kind is the declared kind of device.
type Kind string

const (
	// Undeclared is a core that was told nothing. Holding nothing, it is
	// treated as FrontEndOnly; holding a root seed or an identity, it refuses
	// to serve.
	Undeclared Kind = ""

	// PersonsDevice holds a person's own identity and takes the root seed
	// their recovery words produce. It never makes a seed of its own.
	PersonsDevice Kind = "persons-device"

	// Machine is a machine that waits to be owned, and stays this kind once
	// it is: it makes its own root seed the first time it starts, and that
	// seed is replaced only by a restore its owner approves, while it holds
	// no identity.
	Machine Kind = "machine"

	// FrontEndOnly reaches an Identity Agent kept elsewhere. It holds no root
	// seed and founds nothing.
	FrontEndOnly Kind = "front-end"
)

// EnvVar is the environment variable the core's own binary reads the kind
// from. Its values are the three kinds' strings.
const EnvVar = "IDENTITY_AGENT_DEVICE_KIND"

// Parse reads a declared kind. Empty is Undeclared; anything else that is not
// one of the three kinds is refused, so a misspelt declaration is never taken
// for no declaration.
func Parse(s string) (Kind, error) {
	switch k := Kind(strings.TrimSpace(s)); k {
	case Undeclared, PersonsDevice, Machine, FrontEndOnly:
		return k, nil
	}
	return Undeclared, fmt.Errorf("%s is %q, which is none of %q, %q and %q",
		EnvVar, s, PersonsDevice, Machine, FrontEndOnly)
}

// String is how a kind is said in a sentence.
func (k Kind) String() string {
	switch k {
	case PersonsDevice:
		return "a person's device"
	case Machine:
		return "a machine that waits to be owned"
	case FrontEndOnly:
		return "a front end only"
	}
	return "no declared kind"
}
