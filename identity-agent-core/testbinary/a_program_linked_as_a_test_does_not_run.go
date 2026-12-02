// Package testbinary refuses a program that was linked as a test binary. It
// is apart from buildmode, whose mode nothing may read at run time.
package testbinary

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ErrLinkedAsATest refuses a program that was linked as a test binary.
//
// testing.Testing reports true in a binary linked with
// -X testing.testBinary=1, which go test does for its test binaries and
// nothing else should. The core uses it to switch on what only a test may
// use: a proof of an identity a test made up, a seed a test chooses for a
// machine, a record a test writes without a key log. A program that answered
// true could record an identity its seed does not make. go test names its
// binaries with a .test suffix; any other program that answers true was
// linked with the flag, and does not run.
var ErrLinkedAsATest = errors.New("this program was linked as a test binary (-X testing.testBinary=1), which " +
	"switches on what only tests may use, so it does not run: build it without that flag")

// RefuseAProgramLinkedAsATest answers ErrLinkedAsATest where this process is
// not a go test binary and was linked as one. A program's entry point asks it
// before anything else.
func RefuseAProgramLinkedAsATest() error {
	return refuseLinkedAsATest(testing.Testing(), os.Args[0])
}

func refuseLinkedAsATest(linkedAsATest bool, program string) error {
	if !linkedAsATest {
		return nil
	}
	name := strings.ToLower(filepath.Base(program))
	name = strings.TrimSuffix(name, ".exe")
	if strings.HasSuffix(name, ".test") {
		return nil
	}
	return ErrLinkedAsATest
}
