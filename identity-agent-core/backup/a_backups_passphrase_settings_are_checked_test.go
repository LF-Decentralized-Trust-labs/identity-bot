package backup

import (
	"errors"
	"fmt"
	"testing"
)

// openWithSettings opens raw with the passphrase settings in its header replaced, and answers a panic as an error.
func openWithSettings(t *testing.T, raw []byte, settings Argon2Params, req OpenRequest) (err error) {
	t.Helper()
	arch, err := DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	arch.Manifest.Argon2Params = &settings
	changed, err := EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("it panicked: %v", r)
		}
	}()
	_, err = OpenSigned(changed, req)
	return err
}

// A backup whose passphrase settings are outside the limits is refused as damaged, before a key is derived with them,
// whether the passphrase is needed beside the words or opens the backup by itself.
func TestABackupWithPassphraseSettingsOutsideTheLimitsIsDamaged(t *testing.T) {
	log := oneKeyLog()
	for _, kind := range []struct {
		name   string
		policy SlotPolicy
		open   OpenRequest
	}{
		{"words and passphrase", PolicyAND, OpenRequest{Mnemonic: testMnemonic, Passphrase: "a passphrase"}},
		{"passphrase alone", PolicyOR, OpenRequest{Passphrase: "a passphrase"}},
	} {
		res, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
			Bundle: log.bundle(), Mnemonic: testMnemonic, Passphrase: "a passphrase", SlotPolicy: kind.policy,
			Tiers: []string{TierCritical}, ArchiveSigner: log,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenArchive(res.Bytes, kind.open); err != nil {
			t.Fatalf("%s: as it was written it does not open: %v", kind.name, err)
		}
		for name, change := range map[string]func(*Argon2Params){
			"no iterations":       func(p *Argon2Params) { p.Iterations = 0 },
			"too many iterations": func(p *Argon2Params) { p.Iterations = 17 },
			"no parallelism":      func(p *Argon2Params) { p.Parallelism = 0 },
			"no memory":           func(p *Argon2Params) { p.MemoryKiB = 0 },
			"over 256 MiB":        func(p *Argon2Params) { p.MemoryKiB = 256<<10 + 1 },
			"4 GiB of memory":     func(p *Argon2Params) { p.MemoryKiB = 4 << 20 },
		} {
			t.Run(kind.name+", "+name, func(t *testing.T) {
				settings := *res.Manifest.Argon2Params
				change(&settings)
				err := openWithSettings(t, res.Bytes, settings, kind.open)
				if !errors.Is(err, ErrArchiveDamaged) || RefusalCode(err) != CodeArchiveDamaged || !IsAboutTheFile(err) {
					t.Errorf("%v; want it refused as damaged", err)
				}
			})
		}
	}
}

// The limits themselves are taken, and so is what this software writes.
func TestPassphraseSettingsAtTheLimitsAreTaken(t *testing.T) {
	for _, p := range []Argon2Params{
		DefaultArgon2Params(),
		{Iterations: 1, MemoryKiB: 8, Parallelism: 1},
		{Iterations: 16, MemoryKiB: 256 << 10, Parallelism: 255},
	} {
		if err := p.check(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for _, p := range []Argon2Params{
		{Iterations: 1, MemoryKiB: 7, Parallelism: 1},
		{Iterations: 16, MemoryKiB: 256<<10 + 1, Parallelism: 1},
	} {
		if err := p.check(); !errors.Is(err, ErrArchiveDamaged) {
			t.Errorf("%+v: %v; want it refused as damaged", p, err)
		}
	}
}

// An archive has one passphrase slot at most: with more it is refused as damaged, before a key is derived.
func TestABackupWithMoreThanOnePassphraseSlotIsDamaged(t *testing.T) {
	log := oneKeyLog()
	res, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Bundle: log.bundle(), Mnemonic: testMnemonic, Passphrase: "a passphrase", SlotPolicy: PolicyOR,
		Tiers: []string{TierCritical}, ArchiveSigner: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	arch, err := DecodeArchive(res.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range arch.Manifest.KeySlots {
		if slot.Type == SlotPassphrase {
			arch.Manifest.KeySlots = append(arch.Manifest.KeySlots, slot)
			break
		}
	}
	changed, err := EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSigned(changed, OpenRequest{Passphrase: "a passphrase"}); !errors.Is(err, ErrArchiveDamaged) || !IsAboutTheFile(err) {
		t.Errorf("%v; want it refused as damaged", err)
	}
}
