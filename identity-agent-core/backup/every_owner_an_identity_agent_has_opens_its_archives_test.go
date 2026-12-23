package backup

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// anotherOwner is a seed and the key an owner made from it gives.
func anotherOwner(t *testing.T, b byte) (seed []byte, pubB64 string) {
	t.Helper()
	seed = bytes.Repeat([]byte{b}, 64)
	pub, err := DeriveSealPublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, EncodeB64(pub)
}

func (s *Service) sealsToNow(t *testing.T, keys ...string) {
	t.Helper()
	cfg, err := s.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetSealRecipients(keys, nil)
	if err := s.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

// When the owners change, the next archive to a destination is a complete one
// every owner now opens and a removed one does not, and then it goes on with
// changes. Without that, an owner brought in is sent changes to an archive
// they cannot open.
func TestAChangeOfOwnersSendsACompleteArchiveTheOwnersNowOpen(t *testing.T) {
	svc, dest := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	first := cfg.SealToPublicKeysB64[0]
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	secondSeed, second := anotherOwner(t, 21)
	tiers := []string{TierCritical}
	next := func(want string) *ExportResult {
		t.Helper()
		res, err := svc.exportWithReason("", "", "", "", tiers, "daily_timer")
		if err != nil {
			t.Fatal(err)
		}
		if res.SnapshotType != want {
			t.Fatalf("the archive is %s, want %s", res.SnapshotType, want)
		}
		return res
	}
	opens := func(res *ExportResult, seed []byte) bool {
		_, _, err := OpenArchive(theArchiveSentTo(t, dest, res), OpenRequest{BIP39Seed: seed})
		return err == nil
	}

	if res := next(SnapshotFull); !opens(res, founder) || opens(res, secondSeed) {
		t.Fatal("the archive before the change is not the founding owner's alone")
	}
	next(SnapshotDelta)

	svc.sealsToNow(t, first, second)
	if res := next(SnapshotFull); !opens(res, founder) || !opens(res, secondSeed) {
		t.Fatal("an owner cannot open the archive made after the second was brought in")
	}
	next(SnapshotDelta)

	// The same owners in another order are the same owners.
	svc.sealsToNow(t, second, first)
	next(SnapshotDelta)

	svc.sealsToNow(t, second)
	if res := next(SnapshotFull); opens(res, founder) || !opens(res, secondSeed) {
		t.Fatal("the archive made after the first owner was removed does not open for the second alone")
	}
	ds, err := svc.ConfigStore.LoadDeltaState()
	if err != nil || ds.VerifyChain() != nil {
		t.Fatalf("the record of what was sent does not hold: %v", err)
	}
}

// A copy on the device made before the owners changed is behind.
func TestACopyMadeBeforeTheOwnersChangedIsBehind(t *testing.T) {
	svc, _ := anOwnedService(t)
	if _, err := svc.WriteACopyIfTheOneHereIsBehind("first.iab", noSeedIsAsked(t)); err != nil {
		t.Fatal(err)
	}
	cfg, _ := svc.LoadConfig()
	_, second := anotherOwner(t, 21)
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], second)
	if s := theCopyStands(t, svc); !s.IsBehind || !s.IsOwed {
		t.Fatalf("a copy the new owner cannot open is not behind: %+v", s)
	}
}

// A key nothing can be sealed to is told from one something can.
func TestAKeyNothingCanBeSealedToIsRefused(t *testing.T) {
	_, good := anotherOwner(t, 21)
	if err := CanBeSealedTo(good); err != nil {
		t.Fatalf("an owner's key was refused: %v", err)
	}
	// Order 8, from RFC 7748's list of values that give the zero secret.
	order8 := []byte{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00}
	for name, key := range map[string]string{
		"zero":       EncodeB64(make([]byte, 32)),
		"one":        EncodeB64(append([]byte{1}, make([]byte, 31)...)),
		"order 8":    EncodeB64(order8),
		"short":      EncodeB64(make([]byte, 31)),
		"not base64": "***",
		"empty":      "",
		// The same key in another spelling, which the volume's slot does not
		// read and which would pass for another owner's key.
		"a line break after": good + "\n",
		"no padding":         strings.TrimRight(good, "="),
	} {
		if CanBeSealedTo(key) == nil {
			t.Errorf("%s was taken as a key to seal to", name)
		}
		// As an owner hands it over, beside a good one.
		if CheckOwnersSealKeys([]string{good, key}, []string{EncodeB64(bytes.Repeat([]byte{1}, OwnerBytesLen)),
			EncodeB64(bytes.Repeat([]byte{2}, OwnerBytesLen))}) == nil {
			t.Errorf("%s was taken from an owner", name)
		}
	}
}

// The name of a set of owners' keys is the same in any order, and another for
// another key or other owner bytes.
func TestASetOfOwnersKeysHasOneName(t *testing.T) {
	a, b := base64.StdEncoding.EncodeToString([]byte("a")), base64.StdEncoding.EncodeToString([]byte("b"))
	named := func(keys, bytes []string) string {
		var c Config
		c.SetSealRecipients(keys, bytes)
		return c.WhoItSealsTo()
	}
	if named(nil, nil) != "" {
		t.Error("no keys have a name")
	}
	if named([]string{a, b}, []string{"x", "y"}) != named([]string{b, a}, []string{"y", "x"}) {
		t.Error("the order of the keys changes the name")
	}
	seen := map[string]bool{}
	for _, n := range []string{named([]string{a}, nil), named([]string{b}, nil), named([]string{a, b}, nil),
		named([]string{a, b}, []string{"x", "y"}), named([]string{a, b}, []string{"y", "x"})} {
		if n == "" || seen[n] {
			t.Errorf("two sets have the name %q", n)
		}
		seen[n] = true
	}
}
