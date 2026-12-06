package store

import (
	"sync"
	"testing"
	"time"
)

// A put-back that runs while something else keeps writing to the database
// still finishes. Otherwise, a put-back that read the tables before its first
// write was refused at that write, at once and with no wait, whenever the
// other writer committed in between ("database is locked").
func TestAPutBackWhileTheDatabaseIsBeingWrittenFinishes(t *testing.T) {
	s := newExchangeStore(t)
	snapshot := snapshotOf(t, s)

	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.SaveSettings(SettingsData{}); err != nil {
				t.Errorf("the other writer: %v", err)
				return
			}
			time.Sleep(time.Millisecond) // a writer that lets others in between
		}
	}()
	defer func() { close(stop); writer.Wait() }()

	for i := 0; i < 50; i++ {
		if err := s.PutBack(snapshot); err != nil {
			t.Fatalf("put-back %d: %v", i, err)
		}
	}
}

// A contact's log saved while the database is being written to is saved: the
// save reads the log it holds before it writes, and was refused at its write,
// at once, whenever another writer committed in between.
func TestAContactLogSavedWhileTheDatabaseIsBeingWrittenIsSaved(t *testing.T) {
	s := newExchangeStore(t)
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.SaveSettings(SettingsData{}); err != nil {
				t.Errorf("the other writer: %v", err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() { close(stop); writer.Wait() }()

	for i := 0; i < 300; i++ {
		if err := s.SaveContactKEL(ContactKELRecord{AID: "Econtact"}); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
}
