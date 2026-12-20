package server

import (
	"testing"

	"identity-agent-core/witness"
)

// usesTheBootstrapPool makes pool the bootstrap witnesses for the rest of t,
// and puts back the ones before once t ends.
//
// The pool is a package variable that a server's background work reads, a
// witnessing pass among it. Cleanups run last-registered first, so a server t
// made before the swap would still be reading the pool when the swap is
// undone, which is a data race. So the background work of t's servers is
// ended first, and only then is the pool put back.
func usesTheBootstrapPool(t testing.TB, pool func() []witness.BootstrapWitness) {
	t.Helper()
	prior := witness.BootstrapWitnesses
	witness.BootstrapWitnesses = pool
	t.Cleanup(func() {
		endTheBackgroundWorkOfItsServers(t)
		witness.BootstrapWitnesses = prior
	})
}
