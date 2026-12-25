package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"identity-agent-core/devicekind"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// The kind of device a core runs on, declared before it starts (ADR-029
// Amendment 10).
//
// The core is the same code on a phone, on a machine its owner rents, and
// beside a front end that only reaches an Identity Agent kept elsewhere. What
// may put a root seed there differs between the three, and the core cannot
// tell which it is. So whoever starts it says: the core's own binary reads
// IDENTITY_AGENT_DEVICE_KIND (devicekind.EnvVar), a program built on the core
// sets Config.DeviceKind, and the phone entry point sets it itself.
//
//   - A person's device takes the seed its person's recovery words produce
//     (act 1). It never makes a seed, makes no key before its identity is
//     recorded other than its founding's own, and refuses the two routes that
//     offer a machine to be owned.
//   - A machine that waits to be owned makes its own seed the first time it
//     starts (act 2), and that seed is replaced only by a restore, while the
//     machine holds no identity (act 3). It refuses a person's seed.
//   - A front end only holds no seed, founds nothing, and is not offered to
//     be owned either.
//
// A core that was told nothing and holds nothing is a front end only: the
// default is the kind that makes nothing. A core that was told nothing and
// holds a root seed or an identity does not serve at all, and says the kind is
// missing: started as a front end it would silently be unable to sign, and
// guessing the other way could make a seed where a person's belongs.

// ErrDeviceKind is why a core does not serve: no kind was declared for a core
// that holds something, or the kind declared cannot hold what is there.
type ErrDeviceKind struct {
	// Code is "device_kind_not_declared" or "device_kind_does_not_fit".
	Code   string
	Detail string
}

func (e *ErrDeviceKind) Error() string { return e.Code + ": " + e.Detail }

const (
	codeKindNotDeclared = "device_kind_not_declared"
	codeKindDoesNotFit  = "device_kind_does_not_fit"
	// codeNotOnThisKindOfDevice is the code of a route this kind of device
	// refuses.
	codeNotOnThisKindOfDevice = "not_on_this_kind_of_device"
)

// theKindThisCoreServesAs settles the kind a core serves as from what was
// declared and what it holds, or refuses to serve.
func theKindThisCoreServesAs(declared devicekind.Kind, dataDir string, st store.Store) (devicekind.Kind, error) {
	// As read, so that a value with a space or a line end around it is the
	// kind it names, whether it came from the environment or from a program
	// that set Config.DeviceKind itself.
	declared, err := devicekind.Parse(string(declared))
	if err != nil {
		return "", &ErrDeviceKind{Code: codeKindDoesNotFit, Detail: err.Error()}
	}
	holdsASeed := secureenclave.ARootSeedIsStored(dataDir)
	identity, err := st.GetIdentity()
	if err != nil {
		return "", fmt.Errorf("whether this Identity Agent holds an identity could not be read: %w", err)
	}
	holdsAnIdentity := identity != nil && identity.AID != ""
	held := "a root seed"
	switch {
	case holdsASeed && holdsAnIdentity:
		held = "a root seed and an identity"
	case holdsAnIdentity:
		held = "an identity"
	}
	switch declared {
	case devicekind.Undeclared:
		if holdsASeed || holdsAnIdentity {
			return "", &ErrDeviceKind{Code: codeKindNotDeclared, Detail: "this Identity Agent holds " + held +
				" and was not told what kind of device it runs on, so it does not serve. Set " +
				devicekind.EnvVar + " to " + string(devicekind.PersonsDevice) + " (a person's own device), " +
				string(devicekind.Machine) + " (a machine that has, or waits for, an owner) or " +
				string(devicekind.FrontEndOnly) + " (a front end for an Identity Agent kept elsewhere) and start it again"}
		}
		return devicekind.FrontEndOnly, nil
	case devicekind.FrontEndOnly:
		if holdsASeed || holdsAnIdentity {
			return "", &ErrDeviceKind{Code: codeKindDoesNotFit, Detail: "this Identity Agent was declared a front " +
				"end only and holds " + held + ", which a front end never does, so it does not serve. Declare " +
				"the kind of device it is (" + devicekind.EnvVar + "), or start it on a data directory that holds neither"}
		}
	}
	return declared, nil
}

// deviceKind is the kind of device this core serves as. A server made by New
// always has one. One a test put together by hand has none, and is
// kindOfAServerNotMadeByNew.
func (s *CoreServer) deviceKind() devicekind.Kind {
	if s.kind == devicekind.Undeclared {
		return kindOfAServerNotMadeByNew
	}
	return s.kind
}

// DeviceKind is the kind of device this core serves as: what it was declared
// before it started, or a front end only where nothing was declared and it
// held nothing.
func (s *CoreServer) DeviceKind() devicekind.Kind { return s.deviceKind() }

// kindOfAServerNotMadeByNew is the kind a CoreServer that New did not make is
// taken to be: a front end only, the kind that makes nothing. Only a test
// builds such a server, and this package's tests say in one place what theirs
// are.
var kindOfAServerNotMadeByNew = devicekind.FrontEndOnly

// isAPersonsDevice reports whether this core runs on a person's own device.
func (s *CoreServer) isAPersonsDevice() bool { return s.deviceKind() == devicekind.PersonsDevice }

// refuseUnlessThisIs answers 409 with the code not_on_this_kind_of_device, and
// reports true, where this core is not of kind. what is what was asked, as
// the object of "is not done on".
func (s *CoreServer) refuseUnlessThisIs(w http.ResponseWriter, kind devicekind.Kind, what string) bool {
	if s.deviceKind() == kind {
		return false
	}
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error:   "Not on this kind of device",
		Details: what + " is done only on " + kind.String() + ", and this is " + s.deviceKind().String(),
		Code:    codeNotOnThisKindOfDevice})
	return true
}

// refuseAFoundingOutsideTheExchange answers 409 with the code
// not_on_this_kind_of_device, and reports true, on a machine. A machine's
// identity is an organisation's, and an organisation is founded only by the
// exchange, whose founding lists its owner's key beside the machine's (ADR-087
// Amendment 6, rule 11). The core's own inception routes found a person's
// identity on a person's device.
func (s *CoreServer) refuseAFoundingOutsideTheExchange(w http.ResponseWriter) bool {
	if s.deviceKind() != devicekind.Machine {
		return false
	}
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error: "Founded only by the exchange",
		Details: "a machine's identity is founded by the exchange (begin, prepare, commit), " +
			"so that its founding lists its owner's key; this route founds a person's identity on a person's device",
		Code: codeNotOnThisKindOfDevice})
	return true
}

// aMachineMakesItsOwnSeedAtItsFirstStart is the one caller of act 2
// (secureenclave.MakeThisMachinesOwnSeed): a machine that waits to be owned,
// holding no identity and no root seed, makes one of its own, so that it can
// enrol at its URL relay and be reached, and offer the keys it would found
// with. No other kind of device makes a seed, and a machine that holds a seed
// or an identity makes none, nor does one whose put-back of a recovery is
// unfinished: it makes one once that has ended and left it none (startWhatWasHeld).
func (s *CoreServer) aMachineMakesItsOwnSeedAtItsFirstStart() error {
	if s.deviceKind() != devicekind.Machine || s.DataStore == nil {
		return nil
	}
	// Also where the recovery's session could not be read at this start.
	if s.aPutBackIsUnfinished() || recovery.AnyIsKept(s.DataDir) && s.recoveryService().MayBePutBack() {
		return nil // the one it had is kept, and goes back in the place of one that is gone
	}
	id, err := s.DataStore.GetIdentity()
	if err != nil {
		return fmt.Errorf("whether this machine holds an identity could not be read, so it makes no seed: %w", err)
	}
	if id != nil && id.AID != "" {
		return nil
	}
	_, err = secureenclave.MakeThisMachinesOwnSeed(s.DataDir)
	return err
}

// noRootSeedCode is the code of every answer that could not be given because
// no root seed is stored here.
const noRootSeedCode = "no_root_seed"

// isNoRootSeed reports whether err is that no root seed is stored.
func isNoRootSeed(err error) bool { return errors.Is(err, secureenclave.ErrNoRootSeed) }

// logTheKind says at start what kind of device this core serves as.
func (s *CoreServer) logTheKind(declared devicekind.Kind) {
	if declared == devicekind.Undeclared {
		log.Printf("[identity-agent-core] no kind of device was declared (%s) and this Identity Agent holds "+
			"neither a root seed nor an identity, so it serves as a front end only: it makes no seed and founds nothing",
			devicekind.EnvVar)
		return
	}
	log.Printf("[identity-agent-core] this Identity Agent serves as %s", s.kind)
}
