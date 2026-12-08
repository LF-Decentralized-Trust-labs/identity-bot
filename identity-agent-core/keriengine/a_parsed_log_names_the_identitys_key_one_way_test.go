package keriengine

import "testing"

// A log given in parsed form, with no bytes to verify, still names the
// identity's key only the one way, drivers.TheSigningKey: the key that meets
// the signing threshold alone, or none.
func TestAParsedLogNamesTheIdentitysKeyOneWay(t *testing.T) {
	const a, b = "DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "DBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	for name, tc := range map[string]struct {
		kt   interface{}
		keys []interface{}
		want string
	}{
		"one key":                                 {"1", []interface{}{a}, a},
		"a machine's key and an owner's at 0":     {[]interface{}{"1", "0"}, []interface{}{a, b}, a},
		"two keys both of which must sign":        {"2", []interface{}{a, b}, ""},
		"two keys either of which meets it alone": {"1", []interface{}{a, b}, ""},
	} {
		got, err := (&Engine{}).ValidateKEL("", []map[string]interface{}{
			{"i": "Eid", "s": "0", "d": "Ed0", "t": "icp", "kt": tc.kt, "k": tc.keys},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.CurrentPublicKey != tc.want || got.KelVerified {
			t.Errorf("%s: the identity's key is %q (verified %v), want %q unverified", name, got.CurrentPublicKey, got.KelVerified, tc.want)
		}
	}
}
