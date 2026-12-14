package witness

import (
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

// storeThatCannotBeRead is a witness store whose reads fail.
type storeThatCannotBeRead struct{ Store }

func (storeThatCannotBeRead) GetKelEvents(string) ([]KelEvent, error) {
	return nil, errors.New("the disk could not be read")
}

func (storeThatCannotBeRead) GetConfig(string) (string, error) {
	return "", errors.New("the disk could not be read")
}

// A witness whose store cannot be read does not say what it holds: the tip and
// the key state notice are refused, not signed for "nothing held", and whether
// a reader may read is unknown rather than "no".
func TestAStoreThatCannotBeReadIsNotAnsweredFor(t *testing.T) {
	d := newDelegation(t)
	d.approved(t)
	signed := 0
	sign := d.w.SignReceipt
	d.w.SignReceipt = func(msg string) (string, string, error) {
		signed++
		return sign(msg)
	}
	d.w.Store = storeThatCannotBeRead{d.w.Store}

	if _, err := d.w.KelTip(d.org, "n", true); !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("the tip of a log that cannot be read: %v, want ErrStoreUnreadable", err)
	}
	if _, err := d.w.KeyStateNotice(d.org, true); !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("the key state notice of a log that cannot be read: %v, want ErrStoreUnreadable", err)
	}
	if signed != 0 {
		t.Errorf("%d answers were signed about a log that could not be read", signed)
	}

	icp, _ := base64.StdEncoding.DecodeString(d.icpB64)
	byInception := httptest.NewRequest("GET", "/witness/kel/"+d.org+"/tip?nonce=n", nil)
	byInception.Header.Set(HeaderInception, base64.RawURLEncoding.EncodeToString(icp))
	if may, err := d.w.MayRead(d.org, byInception); may || !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("a read presenting the inception: %v %v, want unknown", may, err)
	}
	if may, err := d.w.MayReadFromAPage(d.org, byInception); may || !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("a page's read presenting the inception: %v %v, want unknown", may, err)
	}
	byDelegator := httptest.NewRequest("GET", "/witness/kel/"+d.delegate+"/tip?nonce=n", nil)
	byDelegator.Header.Set(HeaderReader, d.org)
	byDelegator.Header.Set(HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
	byDelegator.Header.Set(HeaderReadSignature, "0Bsig")
	if may, err := d.w.MayRead(d.delegate, byDelegator); may || !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("a signed read by a party that may be the delegator: %v %v, want unknown", may, err)
	}

	// A read with no proof reads nothing, so it is answered as it always is:
	// as for a log not held.
	stranger := httptest.NewRequest("GET", "/witness/kel/"+d.org+"/tip?nonce=n", nil)
	if may, err := d.w.MayRead(d.org, stranger); may || err != nil {
		t.Errorf("a stranger's read: %v %v, want answered as not held", may, err)
	}
	tip, err := d.w.KelTip(d.org, "n", false)
	if err != nil || tip.SN != -1 || tip.Signature == "" {
		t.Errorf("a stranger's tip: %+v %v, want the signed answer for a log not held", tip, err)
	}
}
