package store

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"identity-agent-core/foundingproof/foundingprooftest"
)

// Another connection writes after a save of an event has read the identity held and
// before it writes. Every way the store saves an event goes through: a transaction
// that read first without the write lock would be refused at its first write, at
// once.
func TestAnEventIsSavedThoughAnotherWriterCommitsMeanwhile(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	for what, save := range map[string]func(*SQLiteStore, EventRecord) error{
		"SaveEvent":            (*SQLiteStore).SaveEvent,
		"SaveSupersedingEvent": (*SQLiteStore).SaveSupersedingEvent,
		"SaveContactEvent": func(st *SQLiteStore, ev EventRecord) error {
			if err := st.SaveContact(ContactRecord{AID: "Econtact", Alias: "c"}); err != nil {
				return err
			}
			if _, err := st.db.Exec(`UPDATE contacts SET relationship_aid = ?`, ev.AID); err != nil {
				return err
			}
			return st.SaveContactEvent("Econtact", ev)
		},
		"KeepEvents": func(st *SQLiteStore, ev EventRecord) error { return st.KeepEvents(ev) },
		"KeepRecordAnchor": func(st *SQLiteStore, ev EventRecord) error {
			return st.KeepRecordAnchor(ev, RecordAnchor{Seq: 1, SAID: "Eanchor", Statement: "{}", Digest: "Edigest", CreatedAt: ev.Timestamp})
		},
		"KeepRegistry": func(st *SQLiteStore, ev EventRecord) error {
			return st.KeepRegistry(CredentialRegistry{RegistrySAID: "Eregistry", IssuerAID: ev.AID, VcpJson: "{}"}, &ev)
		},
		"KeepCredentialEvent": func(st *SQLiteStore, ev EventRecord) error {
			return st.KeepCredentialEvent(CredentialTELEvent{RegistrySAID: "Eregistry", AcdcSAID: "Ecredential", SAID: "Eevent",
				Kind: "iss", RawB64: "e30="}, &ev)
		},
	} {
		t.Run(what, func(t *testing.T) {
			st, chain, l := aStoreHoldingAnIdentity(t, seed)
			k1, _ := chain.Key(1)
			l.Rotate([]string{chain.Public(1)}, []string{chain.Commitment(2)}, 1, foundingprooftest.Signature{Seed: k1})
			wrote := make(chan error, 1)
			asked := false
			// The rule is asked between the read and the write.
			st.HoldOwnEstablishmentEventsTo(func(IdentityState, []byte, int) error {
				asked = true
				ended := make(chan struct{})
				go func() {
					wrote <- st.SaveSettings(SettingsData{TunnelProvider: "written meanwhile"})
					close(ended)
				}()
				select {
				case <-ended:
				case <-time.After(300 * time.Millisecond): // it waits for this transaction
				}
				return nil
			})
			if err := save(st, theEventAt(l, 1, "rot")); err != nil {
				t.Errorf("the event is refused: %v", err)
			}
			if !asked {
				t.Fatal("nothing was written between the read and the write")
			}
			if err := <-wrote; err != nil {
				t.Errorf("the other writer is refused: %v", err)
			}
			if events, err := st.GetEvents(l.AID); err != nil || len(events) != 2 {
				t.Errorf("the log holds %d events (%v)", len(events), err)
			}
			if got, err := st.GetSettings(); err != nil || got == nil || got.TunnelProvider != "written meanwhile" {
				t.Errorf("what the other writer wrote is not there: %+v (%v)", got, err)
			}
		})
	}
}

// Every transaction of the store takes the write lock before anything else
// (takeTheWriteLock), except those named here with the reason, so one added later
// that reads first is found.
func TestEveryTransactionTakesTheWriteLockFirst(t *testing.T) {
	const writes, reads = "its first statement is a write", "it writes nothing"
	without := map[string]string{
		"SaveSupersedingEvent":      writes,
		"SetAsideEventsFrom":        writes,
		"DeleteContactAndOurLog":    writes,
		"SaveSettings":              writes,
		"SaveProfile":               writes,
		"KeepCredentialEvent":       writes,
		"KeepRegistry":              writes,
		"ReplaceEndpointRecord":     writes,
		"WhatOnlyABackupBringsBack": reads,
	}
	begins := regexp.MustCompile(`\btx, err :?= \w+(\.\w+)*\.Begin(Tx)?\(`)
	anyBegin := regexp.MustCompile(`\.Begin(Tx)?\(`)
	uses := regexp.MustCompile(`\btx\.(Exec|Query)|\(tx\b|\(ctx, tx\b|, tx\b`)
	name := regexp.MustCompile(`^func (?:\([^)]*\) )?(\w+)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "migrations.go" { // run before anything else writes
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src := withoutComments(string(raw))
		for _, at := range anyBegin.FindAllStringIndex(src, -1) {
			seen++
			fn := name.FindStringSubmatch(enclosingFunc(src, at[0]))
			if fn == nil {
				t.Errorf("%s begins a transaction outside a function", file)
				continue
			}
			if _, ok := without[fn[1]]; ok {
				delete(without, fn[1])
				continue
			}
			rest := src[at[1]:]
			first := uses.FindStringIndex(rest)
			if !begins.MatchString(src[max(0, at[1]-80):at[1]]) || first == nil ||
				!strings.HasSuffix(rest[:first[0]], "takeTheWriteLock") {
				t.Errorf("%s: %s begins a transaction and does not take the write lock first", file, fn[1])
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d transactions were found", seen)
	}
	for fn, why := range without {
		t.Errorf("%s is named as an exception (%s) and begins no transaction", fn, why)
	}
}
