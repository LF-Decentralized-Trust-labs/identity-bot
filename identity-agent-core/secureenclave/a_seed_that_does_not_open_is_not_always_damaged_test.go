package secureenclave

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A stored root seed is called damaged only where nothing can open it any longer:
// not where another version wrapped it, which the answer says.
func TestASeedAnotherVersionStoredIsNotDamaged(t *testing.T) {
	prev := platformSeedWrapper
	platformSeedWrapper = func() SeedWrapper { return xorWrapperForATest{} }
	defer func() { platformSeedWrapper = prev }()
	dir := t.TempDir()
	path := filepath.Join(dir, "a-seed")
	for name, c := range map[string]struct {
		file    []byte
		damaged bool
		says    string
	}{
		"another wrapping":              {[]byte(`{"v":2,"wrap":"a-later-scheme","blob":"` + strings.Repeat("A", 88) + `"}`), false, "start that version"},
		"a later envelope":              {[]byte(`{"v":3,"wrap":"none","blob":"AAAA"}`), false, "start that version"},
		"a later gate":                  {[]byte(`{"v":2,"wrap":"none","gate":"a-later-gate","blob":"AAAA"}`), false, "a-later-gate"},
		"nothing but zeros":             {make([]byte, 64), true, ""},
		"zeros of an envelope's length": {make([]byte, 180), true, ""},
		"cut off":                       {[]byte(`{"v":2,"wrap":"none","blob":"AAAA`), true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, c.file, 0o600); err != nil {
				t.Fatal(err)
			}
			err := CheckTheSeedAt(dir, path)
			if err == nil || errors.Is(err, ErrTheSeedIsDamaged) != c.damaged || !strings.Contains(err.Error(), c.says) {
				t.Errorf("it is found to be: %v", err)
			}
		})
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte{7}, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckTheSeedAt(dir, path); err != nil {
		t.Errorf("a seed stored before there were envelopes: %v", err)
	}
	// Before a front end has given the wrapper it has, which opens it then.
	if err := os.WriteFile(path, []byte(`{"v":2,"wrap":"a-front-ends","blob":"`+strings.Repeat("A", 88)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	platformSeedWrapper = func() SeedWrapper { return nil }
	if err := CheckTheSeedAt(dir, path); err == nil || errors.Is(err, ErrTheSeedIsDamaged) || strings.Contains(err.Error(), "version") {
		t.Errorf("with no wrapper there yet it is found to be: %v", err)
	}
}

// A file of nothing but zeros, which a disk may leave of one it did not finish, and
// the beginning of an envelope are not opened as a root seed, nor stored anew as one.
func TestWhatDamageLeavesIsNoRootSeed(t *testing.T) {
	for name, left := range map[string][]byte{"zeros": make([]byte, 64), "half an envelope": []byte(`{"v":2,"wrap":"none","blob":"` + strings.Repeat("A", 60))} {
		dir := t.TempDir()
		path := rootSeedPath(dir)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, left, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRootSeed(dir); !errors.Is(err, ErrTheSeedIsDamaged) {
			t.Errorf("%s: read as a root seed: %v", name, err)
		}
		if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, left) {
			t.Errorf("%s: the file was changed: %v", name, err)
		}
	}
}
