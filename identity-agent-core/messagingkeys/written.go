package messagingkeys

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/curve25519"
)

// written is a keyset as it is kept: its private halves, which give the public
// ones, and the identifier it is filed under.
type written struct {
	AID     string `json:"aid"`
	EdPriv  string `json:"ed_priv"`
	DsaPriv string `json:"dsa_priv"`
	XPriv   string `json:"x_priv"`
	KemPriv string `json:"kem_priv"`
}

var b64 = base64.RawURLEncoding

// Marshal writes the private halves, filed under aid. Whoever keeps the result
// seals it.
func (k *Keys) Marshal(aid string) ([]byte, error) {
	dsaB, err := k.DsaPriv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	kemB, err := k.KemPriv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(written{
		AID:     aid,
		EdPriv:  b64.EncodeToString(k.EdPriv),
		DsaPriv: b64.EncodeToString(dsaB),
		XPriv:   b64.EncodeToString(k.XPriv[:]),
		KemPriv: b64.EncodeToString(kemB),
	})
}

// Unmarshal reads what Marshal wrote.
func Unmarshal(data []byte) (aid string, k *Keys, err error) {
	var w written
	if err := json.Unmarshal(data, &w); err != nil {
		return "", nil, err
	}
	edB, err := b64.DecodeString(w.EdPriv)
	if err != nil || len(edB) != ed25519.PrivateKeySize {
		return "", nil, fmt.Errorf("bad ed priv")
	}
	dsaB, err := b64.DecodeString(w.DsaPriv)
	if err != nil {
		return "", nil, err
	}
	dsaPriv, err := mldsa65.Scheme().UnmarshalBinaryPrivateKey(dsaB)
	if err != nil {
		return "", nil, err
	}
	kemB, err := b64.DecodeString(w.KemPriv)
	if err != nil {
		return "", nil, err
	}
	kemPriv, err := mlkem768.Scheme().UnmarshalBinaryPrivateKey(kemB)
	if err != nil {
		return "", nil, err
	}
	xB, err := b64.DecodeString(w.XPriv)
	if err != nil || len(xB) != 32 {
		return "", nil, fmt.Errorf("bad x priv")
	}
	k = &Keys{
		EdPriv:  ed25519.PrivateKey(edB),
		EdPub:   ed25519.PrivateKey(edB).Public().(ed25519.PublicKey),
		DsaPriv: dsaPriv.(*mldsa65.PrivateKey),
		KemPriv: kemPriv.(*mlkem768.PrivateKey),
	}
	copy(k.XPriv[:], xB)
	pub, err := curve25519.X25519(k.XPriv[:], curve25519.Basepoint)
	if err != nil {
		return "", nil, err
	}
	copy(k.XPub[:], pub)
	k.DsaPub = k.DsaPriv.Public().(*mldsa65.PublicKey)
	k.KemPub = k.KemPriv.Public().(*mlkem768.PublicKey)
	return w.AID, k, nil
}
