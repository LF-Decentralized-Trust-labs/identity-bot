package testbinary

import (
	"errors"
	"testing"
)

// A program linked as a test binary does not run, and a go test binary
// (named with .test) and a program linked normally do.
func TestAProgramLinkedAsATestIsRefused(t *testing.T) {
	for _, c := range []struct {
		linked  bool
		program string
		refused bool
	}{
		{true, "/usr/local/bin/identity-agent-core", true},
		{true, `C:\Program Files\core\core.exe`, true},
		{true, "Runner", true},
		{true, "/tmp/go-build1/b001/server.test", false},
		{true, `C:\tmp\server.test.exe`, false},
		{false, "/usr/local/bin/identity-agent-core", false},
	} {
		err := refuseLinkedAsATest(c.linked, c.program)
		if c.refused != errors.Is(err, ErrLinkedAsATest) {
			t.Fatalf("linked as a test %v, program %q: %v", c.linked, c.program, err)
		}
	}
	// This is a go test binary, so it runs.
	if err := RefuseAProgramLinkedAsATest(); err != nil {
		t.Fatalf("a go test binary was refused: %v", err)
	}
}
