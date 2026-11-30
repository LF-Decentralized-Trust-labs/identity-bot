package iacrypto

import "testing"

func TestTheBackupKeyIsInsideWhatTheHardwareVouchesFor(t *testing.T) {
	// Two offers differing only in the key backups are signed with must not
	// produce the same binding — otherwise anything terminating the connection
	// can swap that key and the hardware's statement still checks out.
	a, err := PairingOfferBinding("KEY-ONE", "KEY-TWO", "PQ-DIGEST", "BACKUP-KEY-MINE")
	if err != nil {
		t.Fatal(err)
	}
	b, err := PairingOfferBinding("KEY-ONE", "KEY-TWO", "PQ-DIGEST", "BACKUP-KEY-THEIRS")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("the key a machine signs its backups with is outside what its hardware " +
			"vouches for, so it can be substituted and every forgery afterwards verifies")
	}
	if _, err := PairingOfferBinding("KEY-ONE", "KEY-TWO", "PQ-DIGEST", ""); err == nil {
		t.Fatal("an offer with no backup signing key was covered anyway")
	}
}

// The post-quantum next digest is inside what the hardware vouches for
// (ADR-087 Amendment 1 item 5), so it cannot be swapped on the way.
func TestThePostQuantumNextDigestIsInsideWhatTheHardwareVouchesFor(t *testing.T) {
	a, _ := PairingOfferBinding("KEY-ONE", "KEY-TWO", "PQ-MINE", "BACKUP")
	b, _ := PairingOfferBinding("KEY-ONE", "KEY-TWO", "PQ-THEIRS", "BACKUP")
	if a == "" || a == b {
		t.Fatal("the post-quantum next digest is outside what the hardware vouches for")
	}
	if _, err := PairingOfferBinding("KEY-ONE", "KEY-TWO", "", "BACKUP"); err == nil {
		t.Fatal("an offer with no post-quantum next digest was covered anyway")
	}
	// Moving a value from one place to the next changes the binding: each is
	// preceded by its length, so no two offers share their bytes.
	c, _ := PairingOfferBinding("KEY-ONE", "KEY-TWOPQ", "MINE", "BACKUP")
	if c == a {
		t.Fatal("two offers with different fields gave one binding")
	}
}
