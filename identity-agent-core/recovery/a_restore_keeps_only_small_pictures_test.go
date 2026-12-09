package recovery

import (
	"bytes"
	"image"
	"image/png"
	"testing"

	"identity-agent-core/avatar"
	"identity-agent-core/store"
)

func aPNGOf(t *testing.T, side int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewNRGBA(image.Rect(0, 0, side, side))); err != nil {
		t.Fatal(err)
	}
	return avatar.DataURI("image/png", buf.Bytes())
}

// A picture is kept only as a small thumbnail, and that holds for what a
// backup brings back, through a whole restore onto another device: a
// contact's picture and the profile's that are not pictures by the rule do
// not come back, by the archive's database or by its contacts section; a
// picture by the rule does, and so does everything else about the contact.
func TestARestoreKeepsOnlySmallPictures(t *testing.T) {
	oldDir, oldStore, _ := anAgentWithRealDataInIt(t)
	contacts, err := oldStore.GetContacts()
	if err != nil || len(contacts) < 2 {
		t.Fatalf("the fixture needs two contacts, has %d (%v)", len(contacts), err)
	}
	small, large := aPNGOf(t, avatar.Size), aPNGOf(t, 512)
	withSmall, withLarge := contacts[0], contacts[1]
	withSmall.Photo, withLarge.Photo = small, large
	for _, c := range []store.ContactRecord{withSmall, withLarge} {
		if err := oldStore.SaveContact(c); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := oldStore.GetProfile()
	if err != nil {
		t.Fatal(err)
	}
	if profile == nil {
		profile = &store.ProfileData{FullName: "Ada"}
	}
	profile.Photo = large
	if err := oldStore.SaveProfile(*profile); err != nil {
		t.Fatal(err)
	}

	_, newStore := restoreOntoAnotherDevice(t, oldDir, oldStore)

	for _, want := range []struct {
		was   store.ContactRecord
		photo string
	}{{withSmall, small}, {withLarge, ""}} {
		got, err := newStore.GetContact(want.was.AID)
		if err != nil || got == nil {
			t.Fatalf("contact %s did not come back (%v)", want.was.AID, err)
		}
		if got.Photo != want.photo {
			t.Errorf("contact %s came back with %d characters of picture, want %d", got.AID, len(got.Photo), len(want.photo))
		}
		if got.Alias != want.was.Alias || got.PublicKey != want.was.PublicKey {
			t.Errorf("contact %s came back changed: %+v", got.AID, got)
		}
	}
	restored, err := newStore.GetProfile()
	if err != nil || restored == nil {
		t.Fatalf("the profile did not come back (%v)", err)
	}
	if restored.FullName != profile.FullName {
		t.Errorf("the profile's name came back as %q", restored.FullName)
	}
	if restored.Photo == large || avatar.CheckDataURI(restored.Photo) != nil {
		t.Errorf("the profile came back with a picture that is not one by the rule")
	}
}
