package store

import (
	"bytes"
	"image"
	"image/png"
	"reflect"
	"testing"

	"identity-agent-core/avatar"
)

func aPNGOf(t *testing.T, side int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewNRGBA(image.Rect(0, 0, side, side))); err != nil {
		t.Fatal(err)
	}
	return avatar.DataURI("image/png", buf.Bytes())
}

// A picture kept that is not a picture by the rule is not kept any longer:
// the profile's is replaced by a generated one and a contact's is cleared.
// A picture by the rule is left as it is, and nothing else of a profile or a
// contact changes.
func TestOnlySmallPicturesAreKept(t *testing.T) {
	small, large := aPNGOf(t, avatar.Size), aPNGOf(t, 512)
	for name, c := range map[string]struct {
		kept    string
		remains bool
	}{
		"a small picture":       {small, true},
		"512 pixels a side":     {large, false},
		"megabytes":             {avatar.DataURI("image/heic", make([]byte, 3<<20)), false},
		"words where a picture": {"the picture already there", false},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := NewSQLiteStore(t.TempDir())
			if err != nil {
				t.Skipf("data store unavailable: %v", err)
			}
			if err := s.SaveProfile(ProfileData{FullName: "Ada", Note: "a note", Photo: c.kept}); err != nil {
				t.Fatal(err)
			}
			for _, contact := range []ContactRecord{
				{AID: "EWithIt", Alias: "Grace", PublicKey: "Dkey", OobiURL: "https://example.test/oobi", Status: "active", Photo: c.kept},
				{AID: "EWithout", Alias: "Mary", PublicKey: "Dkey2", Status: "active"},
			} {
				if err := s.SaveContact(contact); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := s.GetContacts()

			for pass := 0; pass < 2; pass++ { // and going over them again changes nothing more
				if err := KeepOnlySmallPictures(s); err != nil {
					t.Fatal(err)
				}
			}

			profile, err := s.GetProfile()
			if err != nil || profile.FullName != "Ada" || profile.Note != "a note" {
				t.Fatalf("the profile changed: %+v (%v)", profile, err)
			}
			if (profile.Photo == c.kept) != c.remains {
				t.Errorf("the profile's picture remains: %v, want %v", profile.Photo == c.kept, c.remains)
			}
			if err := avatar.CheckDataURI(profile.Photo); err != nil {
				t.Errorf("the profile is left with a picture that is refused: %v", err)
			}
			after, _ := s.GetContacts()
			for i := range after {
				want := before[i]
				if !c.remains {
					want.Photo = ""
				}
				if !reflect.DeepEqual(after[i], want) {
					t.Errorf("contact %s: got %+v, want %+v", want.AID, after[i], want)
				}
			}
		})
	}
}
