package login

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
)

// A sign-in with a website and a contact are two relationships that must
// never be linkable, so the key a sign-in signs with is never a key a contact
// could be given. A sign-in's key is made at the named-party purpose from the
// website's identifier, and a contact's at the contact purpose from random
// bytes: the purpose is a hardened step of the path, so the two can never
// meet whatever the inputs. This checks the key the sign-in actually reads
// back is that one, and that it is none of the contact keys made from the same
// root, nor any key of the earlier tree a contact was once made at.
func TestASignInsKeyIsNeverAContactsKey(t *testing.T) {
	root := aTestRoot(9)
	h := aHandlerWithRoot(t, root)

	var signIns [][]byte
	for _, site := range []string{"a website", "another website", "a third website"} {
		party := partyForATest(site)
		rel, err := h.getOrCreateRelationship(party, nil)
		if err != nil {
			t.Fatal(err)
		}
		for generation := uint32(0); generation < 3; generation++ {
			seed, err := relationshipSeedAt(h, rel, generation)
			if err != nil {
				t.Fatal(err)
			}
			want, err := keyderivation.Ed25519Key(root, keyderivation.NamedParty, rel.Instance, []byte(party.Identifier()), generation)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(seed, want.Seed()) {
				t.Fatalf("%s: the sign-in's key of generation %d is not the named-party key of the website's identifier", site, generation)
			}
			signIns = append(signIns, seed)
		}
	}

	// Contact keys from the same root: contexts drawn as a contact's are, and
	// contexts made from the websites' own identifiers, the closest a contact's
	// input could come to a sign-in's.
	var contexts [][]byte
	for i := 0; i < 64; i++ {
		c := sha256.Sum256([]byte{byte(i), 'c'})
		contexts = append(contexts, c[:])
	}
	for _, site := range []string{"a website", "another website", "a third website"} {
		id := []byte(partyForATest(site).Identifier())
		contexts = append(contexts, id[:keyderivation.RandomContextSize], id[len(id)-keyderivation.RandomContextSize:])
	}
	contactKey := map[string]bool{}
	for _, c := range contexts {
		for generation := uint32(0); generation < 3; generation++ {
			k, err := keyderivation.Ed25519Key(root, keyderivation.Contact, 0, c, generation)
			if err != nil {
				t.Fatal(err)
			}
			contactKey[string(k.Seed())] = true
		}
	}
	// The earlier tree, where a contact was once made at an index counted
	// from 1.
	for index := 1; index <= 32; index++ {
		for generation := 0; generation < 3; generation++ {
			seed, err := backup.DerivePairwiseSeed(root, index, generation)
			if err != nil {
				t.Fatal(err)
			}
			contactKey[string(seed)] = true
		}
	}

	for _, s := range signIns {
		if contactKey[string(s)] {
			pub := ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey)
			t.Fatalf("a sign-in signs with %x, a key a contact could also be given", pub)
		}
	}
}
