package volume

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

// The owners' recovery slot is added to a checked copy of the volume header,
// the result is checked again, and only then is it written to the device. The
// copy is changed here by luks2test the way cryptsetup changes it; the luks2
// package's test against real cryptsetup and TestOwnerRecoveryAgainstARealVolume
// hold that to cryptsetup itself.

// adoptedHost is a sealed host after its first boot, with the step that
// changes the header copy standing in.
func adoptedHost(t *testing.T, change func(region, volumeKey, secret, record []byte) ([]byte, error)) (*host, []byte) {
	t.Helper()
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatal(err)
	}
	prev := addRecoveryToCopy
	addRecoveryToCopy = change
	t.Cleanup(func() { addRecoveryToCopy = prev })
	return h, bytes.Repeat([]byte{0xA1}, 32)
}

func asCryptsetupWould(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error) {
	return func(region, volumeKey, secret, record []byte) ([]byte, error) {
		return luks2test.AddRecoveryTo(t, region, volumeKey, secret, record), nil
	}
}

func ownerKey(t *testing.T) (priv []byte, pubB64 string) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 64)
	priv, pub, err := backup.DeriveSealKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.StdEncoding.EncodeToString(pub)
}

func TestTheRecoverySlotIsAddedFromACheckedCopyAndOpensTheVolume(t *testing.T) {
	h, key := adoptedHost(t, asCryptsetupWould(t))
	priv, pub := ownerKey(t)
	if err := addOwnerRecoveryFor(h.device, []string{pub}, key); err != nil {
		t.Fatal(err)
	}
	hdr, err := readCheckedHeader(h.device)
	if err != nil {
		t.Fatalf("the header written back did not pass the check: %v", err)
	}
	if !hdr.HasRecovery() {
		t.Fatal("no recovery slot on the device")
	}

	// The owner recovers the secret from the record and it opens the slot.
	var meta struct {
		Tokens map[string]ownerRecoverySlot `json:"tokens"`
	}
	text := hdr.Region[4096:luks2.HeaderSize]
	if i := bytes.IndexByte(text, 0); i >= 0 {
		text = text[:i]
	}
	if err := json.Unmarshal(text, &meta); err != nil {
		t.Fatal(err)
	}
	var secret []byte
	for _, o := range meta.Tokens["0"].Owners {
		epk, _ := base64.StdEncoding.DecodeString(o.EphemeralPublicKeyB64)
		wrapped, _ := base64.StdEncoding.DecodeString(o.WrappedSecretB64)
		nonce, _ := base64.StdEncoding.DecodeString(o.NonceB64)
		if s, err := backup.UnsealBEK(priv, epk, wrapped, nonce); err == nil {
			secret = s
		}
	}
	if secret == nil {
		t.Fatal("the owner could not recover a secret from the record")
	}
	got, err := luks2.Unwrap(hdr, luks2.RecoverySlot, secret)
	if err != nil || !bytes.Equal(got, h.formatted.VolumeKey) {
		t.Fatalf("the owner's secret did not open the volume key: %v", err)
	}

	// A second adoption leaves the device as it is.
	before := h.contents(t)
	if err := addOwnerRecoveryFor(h.device, []string{pub}, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, h.contents(t)) {
		t.Fatal("a second adoption changed the header")
	}
}

// A copy that fails the check, or whose slots do not give the volume key, is
// not written, and the device is left as it was.
func TestARecoverySlotCopyThatFailsIsNotWritten(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error)
	}{
		{"an extra keyslot", func(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error) {
			return func(region, volumeKey, secret, record []byte) ([]byte, error) {
				r := luks2test.AddRecoveryTo(t, region, volumeKey, secret, record)
				l := luks2test.Load(t, r, volumeKey)
				l.AddSlot(t, "2", secret, 2*luks2.HeaderSize+2*luks2test.AreaSize)
				l.Write(t)
				return l.Region, nil
			}
		}},
		{"a recovery slot holding another key", func(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error) {
			return func(region, volumeKey, secret, record []byte) ([]byte, error) {
				r := luks2test.AddRecoveryTo(t, region, volumeKey, secret, record)
				l := luks2test.Load(t, r, luks2test.Random(t, luks2.VolumeKeySize))
				l.AddSlot(t, luks2.RecoverySlot, secret, 2*luks2.HeaderSize+luks2test.AreaSize)
				d := l.Obj("digests", "0")
				d["keyslots"] = []any{luks2.LaunchSlot, luks2.RecoverySlot}
				l.Write(t)
				return l.Region, nil
			}
		}},
		{"cryptsetup failing", func(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error) {
			return func(region, volumeKey, secret, record []byte) ([]byte, error) {
				return nil, errors.New("cryptsetup: exit status 1")
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, key := adoptedHost(t, c.change(t))
			before := h.contents(t)
			_, pub := ownerKey(t)
			if err := addOwnerRecoveryFor(h.device, []string{pub}, key); err == nil {
				t.Fatal("the copy was accepted")
			}
			if !bytes.Equal(before, h.contents(t)) {
				t.Fatal("the device was changed")
			}
		})
	}
}

// A launch whose key does not open the launch slot adds nothing.
func TestARecoverySlotIsNotAddedByAnotherLaunch(t *testing.T) {
	h, _ := adoptedHost(t, asCryptsetupWould(t))
	before := h.contents(t)
	_, pub := ownerKey(t)
	err := addOwnerRecoveryFor(h.device, []string{pub}, bytes.Repeat([]byte{0xB2}, 32))
	if !errors.Is(err, luks2.ErrWrongKey) {
		t.Fatalf("want the launch slot refusing the key, got %v", err)
	}
	if !bytes.Equal(before, h.contents(t)) {
		t.Fatal("the device was changed")
	}
}
