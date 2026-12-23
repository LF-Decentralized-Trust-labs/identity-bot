package recovery

import (
	"bytes"
	"errors"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/store"
)

// theOwnersApprove fails unless err refuses a restore by the words as one the
// owners approve instead, by its code.
func theOwnersApprove(t *testing.T, what string, err error) {
	t.Helper()
	var refused *ErrTheOwnersApproveThisRestore
	if !errors.As(err, &refused) || RefusalCode(err) != CodeTheOwnersApproveThisRestore {
		t.Errorf("%s: %v, want %s", what, err, CodeTheOwnersApproveThisRestore)
	}
}

// A machine takes no restore by the words, on any of the three calls, and
// refuses before it reads the archive at all: an archive that is not one is
// refused for being on a machine, not for what it holds.
func TestAMachineTakesNoRestoreByTheWords(t *testing.T) {
	svc := &Service{Kind: devicekind.Machine, sessions: map[string]*sessionRecord{}}
	notAnArchive := "bm90IGFuIGFyY2hpdmU="
	_, err := svc.Verify(VerifyRequest{ArchiveB64: notAnArchive, Mnemonic: "any words"})
	theOwnersApprove(t, "verify", err)
	_, err = svc.Start(StartRequest{ArchiveB64: notAnArchive, Mnemonic: "any words"})
	theOwnersApprove(t, "start", err)
	_, err = svc.Activate("any-session", ActivateRequest{Mnemonic: "any words"})
	theOwnersApprove(t, "activate", err)

	if err := theWordsAreNotTakenOn(devicekind.PersonsDevice); err != nil {
		t.Errorf("a person's device refused the words: %v", err)
	}
}

// Nor on a front end only, or a core told no kind: refused before the words
// are tried, as the wrong kind of device and not as words that open nothing.
func TestAFrontEndTakesNoRestoreByTheWords(t *testing.T) {
	for _, kind := range []devicekind.Kind{devicekind.FrontEndOnly, devicekind.Undeclared} {
		svc := &Service{Kind: kind, sessions: map[string]*sessionRecord{}}
		notAnArchive := "bm90IGFuIGFyY2hpdmU="
		_, verify := svc.Verify(VerifyRequest{ArchiveB64: notAnArchive, Mnemonic: "any words"})
		_, start := svc.Start(StartRequest{ArchiveB64: notAnArchive, Mnemonic: "any words"})
		_, activate := svc.Activate("any-session", ActivateRequest{Mnemonic: "any words"})
		for step, err := range map[string]error{"verify": verify, "start": start, "activate": activate} {
			if RefusalCode(err) != CodeNotOnThisKindOfDevice {
				t.Errorf("%s on %q: %v, want %s", step, kind, err, CodeNotOnThisKindOfDevice)
			}
		}
	}
}

// Opened by the words, an archive is restored only where it is the person's
// own identity: one carrying a root seed the words do not make (a machine's
// own) is refused, and so is one whose key log names owners in any
// establishment event. A person's own archive, whose root seed the words
// make, is not.
func TestTheWordsRestoreOnlyTheirOwnPersonsIdentity(t *testing.T) {
	words := bytes.Repeat([]byte{7}, 64)
	carrying := func(root []byte) *RestoredPayload {
		return &RestoredPayload{wordsSeed: words, Bundle: &backup.PayloadBundle{Sections: map[string][]byte{"root_seed": root}}}
	}
	if err := whyTheWordsDoNotRestoreThis(carrying(words)); err != nil {
		t.Fatalf("a person's own archive was refused: %v", err)
	}
	theOwnersApprove(t, "an archive carrying a machine's own seed", whyTheWordsDoNotRestoreThis(carrying(bytes.Repeat([]byte{9}, 64))))

	const owner = "EOwnerOfThisOrganisation00000000000000000000"
	seal := `{"i":"` + owner + `","s":"0","d":"` + owner + `"}`
	for _, ilk := range []string{"icp", "rot", "dip", "drt"} {
		p := carrying(words)
		p.KelEvents = []store.EventRecord{
			{EventJSON: `{"t":"icp","a":[]}`},
			{EventJSON: `{"t":"` + ilk + `","a":[` + seal + `]}`},
		}
		theOwnersApprove(t, "a log whose "+ilk+" names an owner", whyTheWordsDoNotRestoreThis(p))
	}
	// An interaction anchors seals of the same shape and names no owner.
	p := carrying(words)
	p.KelEvents = []store.EventRecord{{EventJSON: `{"t":"icp","a":[]}`}, {EventJSON: `{"t":"ixn","a":[` + seal + `]}`}}
	if err := whyTheWordsDoNotRestoreThis(p); err != nil {
		t.Fatalf("an interaction's seal was read as an owner: %v", err)
	}
}
