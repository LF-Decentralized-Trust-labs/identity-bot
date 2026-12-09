package store

import (
	"sync/atomic"
	"testing"
)

// Whatever writes to the store, what asked to be told is told; a read tells
// nothing.
func TestTheStoreTellsOfEveryWriteAndOfNoRead(t *testing.T) {
	st, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var told atomic.Int64
	st.WhenSomethingIsWritten(func() { told.Add(1) })

	if _, err := st.GetIdentity(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.WhatOnlyABackupBringsBack(); err != nil {
		t.Fatal(err)
	}
	if n := told.Load(); n != 0 {
		t.Fatalf("reading told of %d writes", n)
	}

	// A write by a method of the store.
	if err := st.SaveSettings(SettingsData{TunnelProvider: "none"}); err != nil {
		t.Fatal(err)
	}
	after := told.Load()
	if after == 0 {
		t.Fatal("a write through the store told nothing")
	}
	// A write straight to the database, as a package given its handle makes.
	if _, err := st.DB().Exec(`UPDATE settings SET tunnel_provider = tunnel_provider`); err != nil {
		t.Fatal(err)
	}
	if told.Load() == after {
		t.Fatal("a write straight to the database told nothing")
	}
}
