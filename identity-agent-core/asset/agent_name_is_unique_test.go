package asset

import (
	"errors"
	"strings"
	"testing"
)

// A second agent under a name already in use is refused before any key is
// derived or any identity is minted, however the name is spaced or cased.
func TestASecondAgentWithTheSameNameIsRefused(t *testing.T) {
	h, _ := newAgentForTest(t, []string{"infra.zone.list"})
	for _, name := range []string{"test-agent", " TEST-agent "} {
		_, err := h.ProvisionAgentAsset(name, []string{"infra.zone.list"}, nil, nil, nil)
		if !errors.Is(err, ErrAgentNameTaken) {
			t.Fatalf("provisioning %q again gave %v, want ErrAgentNameTaken", name, err)
		}
	}
}

// A different name gets past the name check to the real work — here the
// missing root identity, since this handler has none.
func TestADifferentNameIsNotRefusedAsTaken(t *testing.T) {
	h, _ := newAgentForTest(t, nil)
	_, err := h.ProvisionAgentAsset("another-agent", []string{"infra.zone.list"}, nil, nil, nil)
	if errors.Is(err, ErrAgentNameTaken) {
		t.Fatal("a name nobody uses was refused as taken")
	}
}

// An AI agent is not made under a name its Identity Agent could never list to
// a contact: one entry a contact refuses would have it refuse the whole list.
func TestAnAIAgentIsNotMadeUnderANameNoContactCouldBeShown(t *testing.T) {
	h, _ := newAgentForTest(t, []string{"infra.zone.list"})
	for _, name := range []string{"boss@alias", strings.Repeat("n", 65), "bo\nss", "bo\u202ess"} {
		_, err := h.ProvisionAgentAsset(name, []string{"infra.zone.list"}, nil, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "an AI agent's name is") {
			t.Errorf("provisioning %q gave %v, want its name refused", name, err)
		}
	}
	if _, err := h.ProvisionAgentAsset(strings.Repeat("n", 64), []string{"infra.zone.list"}, nil, nil, nil); err != nil &&
		strings.Contains(err.Error(), "an AI agent's name is") {
		t.Errorf("a name of 64 bytes was refused: %v", err)
	}
}
