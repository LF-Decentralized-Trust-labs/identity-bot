package iacrypto

import "testing"

func TestTheBackupKeyIsInsideWhatTheHardwareVouchesFor(t *testing.T) {
	// Two offers differing only in the key backups are signed with must not
	// produce the same binding — otherwise anything terminating the connection
	// can swap that key and the hardware's statement still checks out.
	a, err := PairingOfferBinding("KEY-ONE", "BACKUP-KEY-MINE")
	if err != nil {
		t.Fatal(err)
	}
	b, err := PairingOfferBinding("KEY-ONE", "BACKUP-KEY-THEIRS")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("the key a machine signs its backups with is outside what its hardware " +
			"vouches for, so it can be substituted and every forgery afterwards verifies")
	}
	if _, err := PairingOfferBinding("KEY-ONE", ""); err == nil {
		t.Fatal("an offer with no backup signing key was covered anyway")
	}
	if _, err := PairingOfferBinding("", "BACKUP"); err == nil {
		t.Fatal("an offer with no key to be founded with was covered anyway")
	}
}

// Moving bytes from one field to the next changes the binding: each value is
// preceded by its length, so no two different offers share their bytes.
func TestTwoDifferentOffersNeverShareABinding(t *testing.T) {
	a, _ := PairingOfferBinding("KEY-ONE", "BACKUP")
	b, _ := PairingOfferBinding("KEY-ONEBACK", "UP")
	if a == "" || a == b {
		t.Fatal("two offers with different fields gave one binding")
	}
}
