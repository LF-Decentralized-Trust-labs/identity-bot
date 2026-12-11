package recovery

// What a test here needs to make an archive a restore takes: a signer that
// signs as an identity whose key log the test built, with the key the
// identity's root seed derives. Nothing here weakens a check: an archive a
// test makes with it is signed and checked as any other.
//
// These are the helpers of the package backup/backuptest, kept here because
// that package cannot be imported as it stands: its one file is named
// a_signer_for_a_test.go, and the Go tool reads a name ending in _test.go as
// a test file, so the package has no file to import. Once that file is
// renamed, these go and the tests call backuptest.SignerOf, SignerIn and
// SignHeader instead.

import (
	"crypto/ed25519"
	"fmt"
	"strconv"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/store"
	"identity-agent-core/store/storetest"
)

// signerOf signs as the identity whose key log is l, with the key of chain
// that is at index 0 of the key state at the place signed.
func signerOf(l *foundingprooftest.Log, chain foundingprooftest.Chain) backup.ArchiveSigner {
	return testLogSigner{l: l, chain: chain}
}

// signerIn is the signer an Identity Agent's own server gives its backup
// service, for an identity a test founded in st (storetest.Found): it reads
// the key log from the store, and signs with the key of generation g.
func signerIn(st store.Store, f *storetest.Founded, g int) backup.ArchiveSigner {
	return backup.LogSigner{Store: st, OwnKey: f.OwnKey(g)}
}

// signerWithTheKeysOf is signerIn for an identity founded in st with the keys
// seed derives, which is every identity storetest.Found founds.
func signerWithTheKeysOf(st store.Store, seed []byte, g int) backup.ArchiveSigner {
	return signerIn(st, &storetest.Founded{Chain: foundingprooftest.Of(seed)}, g)
}

type testLogSigner struct {
	l     *foundingprooftest.Log
	chain foundingprooftest.Chain
}

func (s testLogSigner) CanSign() error { return nil }

func (s testLogSigner) KeysAt(sn string) (backup.KeyLogPlace, error) {
	want, err := strconv.ParseUint(sn, 16, 64)
	if err != nil {
		return backup.KeyLogPlace{}, err
	}
	place := backup.KeyLogPlace{SN: sn}
	found := false
	for i := range s.l.Events {
		ev, err := keri.ParseEvent(s.l.Raw(i))
		if err != nil {
			return backup.KeyLogPlace{}, err
		}
		if ev.SN > want {
			break
		}
		if ev.Establishment() {
			place.Keys = append([]string(nil), ev.Keys...)
		}
		if ev.SN == want {
			place.SAID, found = ev.SAID, true
		}
	}
	if !found {
		return backup.KeyLogPlace{}, fmt.Errorf("the log holds no event at %s", sn)
	}
	return place, nil
}

func (s testLogSigner) Sign(text []byte, place backup.KeyLogPlace) ([]string, error) {
	if len(place.Keys) == 0 {
		return nil, backup.ErrCannotSignAsTheIdentity
	}
	for g := 0; g <= len(s.l.Events); g++ {
		seed, pub := s.chain.Key(g)
		if pub != place.Keys[0] {
			continue
		}
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(seed), text), keri.SamePlace(0))
		if err != nil {
			return nil, err
		}
		return []string{sig}, nil
	}
	return nil, fmt.Errorf("%w: the chain makes no key at index 0 of the key state", backup.ErrCannotSignAsTheIdentity)
}

// signHeader signs a header a test assembled by hand, as the writer signs
// one: it sets the format version, the place (the last event of l), the
// ciphertext's digest and the content key's commitment, and the identity's
// signature by chain's key. A test that needs an archive a real writer could
// not have made (a body it then cuts short, a header it then changes) starts
// from this and changes what it means to.
func signHeader(arch *backup.ArchiveFile, bek []byte, l *foundingprooftest.Log, chain foundingprooftest.Chain) error {
	signer := testLogSigner{l: l, chain: chain}
	tip, err := keri.ParseEvent(l.Raw(len(l.Events) - 1))
	if err != nil {
		return err
	}
	place, err := signer.KeysAt(strconv.FormatUint(tip.SN, 16))
	if err != nil {
		return err
	}
	digest, err := backup.CiphertextDigest(arch.Ciphertext)
	if err != nil {
		return err
	}
	m := &arch.Manifest
	m.FormatVersion = backup.FormatVersion
	m.KelSN, m.KelSAID = place.SN, place.SAID
	m.CiphertextDigestQB64 = digest
	m.ContentKeyCommitmentB64 = backup.ContentKeyCommitment(bek)
	m.IdentitySigs = nil
	text, err := backup.ArchiveText(*m)
	if err != nil {
		return err
	}
	m.IdentitySigs, err = signer.Sign(text, place)
	return err
}
