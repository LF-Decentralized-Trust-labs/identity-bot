package server

import (
	"testing"

	"identity-agent-core/recovery"
)

// A machine that chose to wait backs up; its archive does not carry the
// choice, and a restore onto a machine that chose otherwise leaves that
// machine's own choice as it was.
func TestWhetherARestoreWaitsStaysWithTheMachineItIsSetOn(t *testing.T) {
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) {
		if err := o.m.recoveryService().SaveRestoreWait(recovery.RestoreWait{Wait: true}); err != nil {
			t.Fatal(err)
		}
	})
	machine, restored := w.machine, w.fresh
	opened, err := recovery.RestoreFromArchive(w.archive, recovery.OpenRequest{
		Mnemonic: sealTestMnemonic, ExpectedWriterKey: writerOf(t, machine)})
	if err != nil {
		t.Fatal(err)
	}
	if _, carried := opened.Bundle.Sections["file:restore_wait.json"]; carried {
		t.Fatal("the archive carries whether a restore waits")
	}

	if err := restored.recoveryService().SaveRestoreWait(recovery.RestoreWait{Wait: false}); err != nil {
		t.Fatal(err)
	}
	w.restoredByItsOwner(t)
	if restored.recoveryService().LoadRestoreWait().Wait {
		t.Fatal("the restore replaced this machine's own choice with the archive's machine's")
	}
}
