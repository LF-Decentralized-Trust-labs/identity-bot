package server

import "testing"

func TestWhereAnIdentityIsServed(t *testing.T) {
	const aid = "ETheIdentity"
	for oobi, want := range map[string]string{
		"https://a.example/oobi/" + aid:                                "https://a.example",
		"https://a.example/public/oobi/" + aid + "?action=add_contact": "https://a.example",
		"https://a.example:8443/one/two/oobi/" + aid + "/":             "https://a.example:8443/one/two",
		"https://a.example/one/" + aid + "/oobi":                       "https://a.example/one",
		// Kept as it was given, not decoded.
		"https://a.example/one%2Ftwo/oobi/" + aid: "https://a.example/one%2Ftwo",

		"https://a.example/oobi/ESomebodyElse":        "",
		"https://a.example/oobi/" + aid + "/more":     "",
		"https://a.example/oobi/" + aid + "#fragment": "",
		"https://user@a.example/oobi/" + aid:          "",
		"https://a.example/" + aid:                    "",
		"ftp://a.example/oobi/" + aid:                 "",
		"":                                            "",
	} {
		got, err := whereAnIdentityIsServed(oobi, aid)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q is served at %q (%v), want %q", oobi, got, err, want)
		}
	}
	if at, err := whereAnIdentityIsServed("https://a.example/oobi/", ""); err == nil {
		t.Errorf("an address naming nobody was taken: %q", at)
	}
}
