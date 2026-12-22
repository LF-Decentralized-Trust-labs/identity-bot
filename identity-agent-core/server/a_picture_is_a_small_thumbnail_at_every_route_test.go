package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/avatar"
	"identity-agent-core/store"
)

// The two routes that take a picture, each with the body that carries one.
var routesThatTakeAPicture = []struct {
	name, method, path string
	body               func(picture string) any
}{
	{"saving the profile", http.MethodPut, "/api/profile", func(p string) any {
		return store.ProfileData{FullName: "Grace", Photo: p}
	}},
	{"drawing a picture", http.MethodPost, "/api/profile/avatar/stylize", func(p string) any {
		return map[string]string{"image": p}
	}},
}

// sendAPicture sends a picture to a route through the real router, as the
// owner, and reports the answer and every byte the Identity Agent allocated in
// handling it.
func sendAPicture(t *testing.T, s *CoreServer, method, path string, body any) (*httptest.ResponseRecorder, int64) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	router := s.buildRouter()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:51000"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	w := httptest.NewRecorder()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	router.ServeHTTP(w, req)
	runtime.ReadMemStats(&after)
	return w, int64(after.TotalAlloc - before.TotalAlloc)
}

// aPictureOf is a PNG of noise, the heaviest a picture of its size can be.
func aPictureOf(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	rand.New(rand.NewSource(int64(w*1000 + h))).Read(img.Pix)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return avatar.DataURI("image/png", buf.Bytes())
}

// The heaviest picture of the largest size is taken at both routes, what is
// stored is the picture its pixels make, and handling the whole request
// allocates little.
func TestAPictureOfTheLargestSizeIsTakenAtEveryRoute(t *testing.T) {
	picture := aPictureOf(t, avatar.Size, avatar.Size)
	for _, route := range routesThatTakeAPicture {
		t.Run(route.name, func(t *testing.T) {
			s := avatarTestServer(t)
			w, took := sendAPicture(t, s, route.method, route.path, route.body(picture))
			if w.Code != http.StatusOK {
				t.Fatalf("got %d: %.300s", w.Code, w.Body.String())
			}
			if route.path == "/api/profile" {
				after, err := s.DataStore.GetProfile()
				if want, _ := avatar.Taken(picture); err != nil || after.Photo != want {
					t.Errorf("what is stored is not the picture its pixels make (%v)", err)
				}
			}
			if took > 3<<20 {
				t.Errorf("handling the request allocated %d bytes", took)
			}
		})
	}
}

// Whatever is not a picture by the rule is refused at both routes: a 400 with
// one title and a sentence that says what to send, nothing of the save kept,
// and little allocated whatever was sent.
func TestWhatIsNotASmallPictureIsRefusedAtEveryRoute(t *testing.T) {
	good, err := avatar.DecodeDataURI(aPictureOf(t, 64, 64))
	if err != nil {
		t.Fatal(err)
	}
	const tooLong = "a picture is at most 100 by 100 pixels and 64 KB; if this carries a picture, make it smaller before sending it"
	for _, picture := range []struct{ name, sent, title, want string }{
		{"one pixel too wide", aPictureOf(t, avatar.Size+1, avatar.Size), pictureRefused,
			"that picture is 101 by 100 pixels; a picture is at most 100 by 100, so make it smaller before sending it"},
		{"512 pixels a side", flatPicture(t, 512), pictureRefused,
			"that picture is 512 by 512 pixels; a picture is at most 100 by 100, so make it smaller before sending it"},
		{"over the byte bound", avatar.DataURI("image/png", append(append([]byte(nil), good...), make([]byte, avatar.MaxSourceBytes)...)), pictureRefused,
			"that picture is larger than 64 KB; send one of at most 100 by 100 pixels"},
		{"megabytes", avatar.DataURI("image/jpeg", make([]byte, 3<<20)), "That is more than this request may carry", tooLong},
		{"another format", avatar.DataURI("image/gif", []byte("GIF89a and the rest")), pictureRefused, "a picture is a JPEG or a PNG, and that is neither"},
		{"a PNG cut short", avatar.DataURI("image/png", good[:len(good)/2]), pictureRefused, "could not read that picture; send another one"},
		{"not base64", "data:image/png;base64,not base64 at all!", pictureRefused, "could not read that picture; send another one"},
	} {
		for _, route := range routesThatTakeAPicture {
			t.Run(picture.name+", "+route.name, func(t *testing.T) {
				s := avatarTestServer(t)
				if err := s.DataStore.SaveProfile(store.ProfileData{FullName: "Ada", Photo: "the picture already there"}); err != nil {
					t.Fatal(err)
				}
				w, took := sendAPicture(t, s, route.method, route.path, route.body(picture.sent))
				var answer ErrorResponse
				if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
					t.Fatalf("the answer is not a refusal: %.200s", w.Body.String())
				}
				if w.Code != http.StatusBadRequest || answer.Error != picture.title || answer.Details != picture.want {
					t.Errorf("got %d %q: %q, want 400 %q: %q", w.Code, answer.Error, answer.Details, picture.title, picture.want)
				}
				after, err := s.DataStore.GetProfile()
				if err != nil || after == nil || after.FullName != "Ada" || after.Photo != "the picture already there" {
					t.Errorf("a refused picture changed the profile: %+v (%v)", after, err)
				}
				if took > 2<<20 {
					t.Errorf("refusing it allocated %d bytes", took)
				}
			})
		}
	}
}

// flatPicture is one colour at the given size.
func flatPicture(t *testing.T, side int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewNRGBA(image.Rect(0, 0, side, side))); err != nil {
		t.Fatal(err)
	}
	return avatar.DataURI("image/png", buf.Bytes())
}

// A body over its bound is refused in words that are true whatever it held.
func TestABodyOverItsBoundIsRefusedInWordsTrueOfAnyBody(t *testing.T) {
	s := avatarTestServer(t)
	w, _ := sendAPicture(t, s, http.MethodPut, "/api/profile", store.ProfileData{FullName: "Ada", Note: strings.Repeat("n", 1<<20)})
	var answer ErrorResponse
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	if w.Code != http.StatusBadRequest || answer.Error == pictureRefused || !strings.Contains(answer.Details, "if this carries a picture") {
		t.Errorf("got %d %q: %q", w.Code, answer.Error, answer.Details)
	}
}

// A save that sends back the picture already stored, as every save that
// changes another field does, leaves it as it is, a JPEG included: it is not
// written again, so it loses nothing however often the profile is saved.
func TestSavingAnotherFieldLeavesTheStoredPictureAsItIs(t *testing.T) {
	s := avatarTestServer(t)
	if _, err := s.ensureAvatar(); err != nil {
		t.Fatal(err)
	}
	before, _ := s.DataStore.GetProfile()
	for _, stored := range []string{before.Photo, aPictureOf(t, avatar.Size, avatar.Size), aJPEGPicture(t)} {
		if err := s.DataStore.SaveProfile(store.ProfileData{FullName: "Ada", Photo: stored}); err != nil {
			t.Fatal(err)
		}
		w, _ := sendAPicture(t, s, http.MethodPut, "/api/profile", store.ProfileData{FullName: "Ada Lovelace", Photo: stored})
		if w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		after, err := s.DataStore.GetProfile()
		if err != nil || after.FullName != "Ada Lovelace" || after.Photo != stored {
			t.Errorf("want the new name and the same picture, got name %q, picture changed %v (%v)", after.FullName, after.Photo != stored, err)
		}
	}
}

// aJPEGPicture is a JPEG of avatar.Size a side.
func aJPEGPicture(t *testing.T) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, avatar.Size, avatar.Size))
	rand.New(rand.NewSource(7)).Read(img.Pix)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return avatar.DataURI("image/jpeg", buf.Bytes())
}

// carrying is a PNG picture with a text chunk put in after its header chunk.
func carrying(t *testing.T, picture, text string) string {
	t.Helper()
	raw, err := avatar.DecodeDataURI(picture)
	if err != nil {
		t.Fatal(err)
	}
	chunk := binary.BigEndian.AppendUint32(nil, uint32(len(text)+8))
	chunk = append(chunk, "tEXtComment\x00"+text...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	const afterHeader = 8 + 25
	out := append(append(append([]byte(nil), raw[:afterHeader]...), chunk...), raw[afterHeader:]...)
	return avatar.DataURI("image/png", out)
}

// Only the picture's pixels are kept: what a saved profile's picture, a
// contact's picture and an organisation's picture in an ask carried beside
// their pixels is not in what is stored or shown, at avatar.Size a side and
// one pixel under it.
func TestOnlyThePixelsOfAPictureAreKeptWhereverOneIsTaken(t *testing.T) {
	const beside = "beside-the-pixels"
	holds := func(picture string) bool {
		raw, err := avatar.DecodeDataURI(picture)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(raw, []byte(beside))
	}
	for _, side := range []int{avatar.Size, avatar.Size - 1} {
		plain := aPictureOf(t, side, avatar.Size)
		sent := carrying(t, plain, beside)
		if !holds(sent) {
			t.Fatal("the fixture carries nothing")
		}
		want, err := avatar.Taken(plain)
		if err != nil {
			t.Fatal(err)
		}

		s := avatarTestServer(t)
		if w, _ := sendAPicture(t, s, http.MethodPut, "/api/profile", store.ProfileData{FullName: "Ada", Photo: sent}); w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		if after, err := s.DataStore.GetProfile(); err != nil || after.Photo != want || holds(after.Photo) {
			t.Errorf("%d wide: the stored profile picture is not the one its pixels make (%v)", side, err)
		}
		if got := aPictureFromAnotherParty(sent, "EOtherParty"); got != want || holds(got) {
			t.Errorf("%d wide: a contact's picture is not the one its pixels make", side)
		}
		raw, _ := json.Marshal(map[string]any{"v": "ASK1", "t": 4, "org_name": "Acme", "org_aid": "EOrg", "site_aid": "EOrg", "org_oobi": anOrganisationsAddressForATest("EOrg"),
			"site_oobi": anOrganisationsAddressForATest("EOrg"), "signer_oobi": anOrganisationsAddressForATest("EOrg"), "invite_token": "tok", "org_logo": sent})
		preview, err := addSignerAsk{}.Preview(s, AskContext{Base: theAddressNothingAnswersAt, AskBytes: raw})
		if err != nil || preview.CounterpartyAvatar != want {
			t.Errorf("%d wide: the picture an ask shows is not the one its pixels make (%v)", side, err)
		}
	}
}

func taken(t *testing.T, picture string) string {
	t.Helper()
	got, err := avatar.Taken(picture)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A picture another party sends of itself is kept only if it is a picture by
// the rule; one that is not is dropped, and nothing else about it changes.
func TestAPictureFromAnotherPartyIsKeptOnlyIfItIsSmall(t *testing.T) {
	small := aPictureOf(t, avatar.Size, avatar.Size)
	small, _ = avatar.Taken(small)
	for name, c := range map[string]struct{ sent, kept string }{
		"a small picture":       {small, small},
		"no picture":            {"", ""},
		"512 pixels a side":     {flatPicture(t, 512), ""},
		"megabytes":             {avatar.DataURI("image/jpeg", make([]byte, 3<<20)), ""},
		"another format":        {avatar.DataURI("image/gif", []byte("GIF89a")), ""},
		"words where a picture": {"not a picture", ""},
	} {
		if got := aPictureFromAnotherParty(c.sent, "EOtherParty"); got != c.kept {
			t.Errorf("%s: kept %d bytes, want %d", name, len(got), len(c.kept))
		}
	}
}

// The organisation's picture in an ask to sign for it is shown only if it is
// a picture by the rule; without it the ask stands, and shows no picture.
func TestAnAskToSignShowsOnlyASmallPicture(t *testing.T) {
	for name, c := range map[string]struct{ logo, shown string }{
		"a small picture":   {aPictureOf(t, 80, 80), taken(t, aPictureOf(t, 80, 80))},
		"512 pixels a side": {flatPicture(t, 512), ""},
	} {
		raw, _ := json.Marshal(map[string]any{"v": "ASK1", "t": 4, "org_name": "Acme", "org_aid": "EOrg", "site_aid": "EOrg", "org_oobi": anOrganisationsAddressForATest("EOrg"),
			"site_oobi": anOrganisationsAddressForATest("EOrg"), "signer_oobi": anOrganisationsAddressForATest("EOrg"), "invite_token": "tok", "org_logo": c.logo})
		preview, err := addSignerAsk{}.Preview(avatarTestServer(t), AskContext{Base: theAddressNothingAnswersAt, AskBytes: raw})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if preview.CounterpartyAvatar != c.shown || preview.CounterpartyName != "Acme" {
			t.Errorf("%s: shown %d bytes of picture for %q", name, len(preview.CounterpartyAvatar), preview.CounterpartyName)
		}
	}
}

// A redeem carries the picture its sender keeps, which may be one kept from
// before a picture was a small thumbnail: 12 MiB of picture is inside the
// bound of a redeem, which neither opens nor keeps it.
func TestARedeemCarriesAPictureAsItsSenderKeepsIt(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 53)
	_, r := anOrganisationAnchoring(t, owner.aid, "tok-p")
	body := redeemBody(t, "tok-p", owner, owner.seed)
	body["photo"] = avatar.DataURI("image/heic", make([]byte, 12<<20))
	if rec := redeemAt(t, r, "tok-p", body); rec.Code != http.StatusOK {
		t.Fatalf("a redeem carrying a 12 MiB picture was answered %d %.300s", rec.Code, rec.Body)
	}
}
