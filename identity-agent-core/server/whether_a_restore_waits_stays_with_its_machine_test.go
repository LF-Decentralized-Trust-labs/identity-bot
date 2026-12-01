package server

import (
	"net/http"
	"testing"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
)

// A machine that chose to wait backs up; its archive does not carry the
// choice, and a restore onto a machine that chose otherwise leaves that
// machine's own choice as it was.
func TestWhetherARestoreWaitsStaysWithTheMachineItIsSetOn(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	if err := machine.recoveryService().SaveRestoreWait(recovery.RestoreWait{Wait: true}); err != nil {
		t.Fatal(err)
	}
	archive := aScheduledArchive(t, machine, ownerSeed)
	opened, err := recovery.RestoreFromArchive(archive, recovery.OpenRequest{
		Mnemonic: sealTestMnemonic, ExpectedWriterKey: writerOf(t, machine)})
	if err != nil {
		t.Fatal(err)
	}
	if _, carried := opened.Bundle.Sections["file:restore_wait.json"]; carried {
		t.Fatal("the archive carries whether a restore waits")
	}

	restored := aFreshMachine(t)
	if err := restored.recoveryService().SaveRestoreWait(recovery.RestoreWait{Wait: false}); err != nil {
		t.Fatal(err)
	}
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if restored.recoveryService().LoadRestoreWait().Wait {
		t.Fatal("the restore replaced this machine's own choice with the archive's machine's")
	}
}
