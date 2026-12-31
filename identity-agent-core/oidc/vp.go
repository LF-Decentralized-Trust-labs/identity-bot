package oidc

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"identity-agent-core/login"
)

// VPFormat constants for vp_formats negotiation (OWD-1).
const (
	VPFormatSDJWT = "vc+sd-jwt"
	VPFormatACDC  = "acdc"
)

// BuildVPFormatsMetadata advertises supported OIDC4VP presentation formats.
func BuildVPFormatsMetadata() map[string]interface{} {
	return map[string]interface{}{
		VPFormatSDJWT: map[string]interface{}{
			"alg_values_supported": []string{"EdDSA"},
			"default":              true,
		},
		VPFormatACDC: map[string]interface{}{
			"alg_values_supported": []string{"EdDSA"},
			"keri_native":          true,
		},
	}
}

// VPToken is the OIDC4VP authorization response envelope.
type VPToken struct {
	Format string      `json:"format"`
	Token  interface{} `json:"token"`
}

// BuildVPToken packages credentials + Grape Score per negotiated format.
// The assertion names its credentials by digest (ADR-071); credentials are the
// full ones it names, which go into the token for the relying party that asked.
func BuildVPToken(format string, assertion *login.Assertion, credentials []login.PresentedCredential) (*VPToken, error) {
	shown := make([]interface{}, 0, len(credentials))
	for _, c := range credentials {
		shown = append(shown, c)
	}
	switch format {
	case "", VPFormatSDJWT:
		return buildSDJWTVPToken(assertion, shown)
	case VPFormatACDC:
		return buildACDCVPToken(assertion, shown)
	default:
		return nil, fmt.Errorf("unsupported vp_format: %s", format)
	}
}

func buildACDCVPToken(assertion *login.Assertion, shown []interface{}) (*VPToken, error) {
	payload := map[string]interface{}{
		"@context":             []string{"https://identityagent.org/oidc4vp/acdc/v1"},
		"type":                 []string{"VerifiablePresentation"},
		"holder":               assertion.I,
		"verifiableCredential": shown,
	}

	return &VPToken{Format: VPFormatACDC, Token: payload}, nil
}

func buildSDJWTVPToken(assertion *login.Assertion, shown []interface{}) (*VPToken, error) {
	claims := map[string]interface{}{
		"sub": assertion.I,
		"iat": assertion.Dt,
	}

	if len(shown) > 0 {
		claims["vc"] = shown
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	// Steel-thread SD-JWT VC: unsigned payload segment + seam8 digest binding.
	token := fmt.Sprintf("%s.%s~%s", sdJWTHeader(), payloadB64, assertion.D)
	return &VPToken{Format: VPFormatSDJWT, Token: token}, nil
}

func sdJWTHeader() string {
	hdr, _ := json.Marshal(map[string]string{"alg": "none", "typ": "vc+sd-jwt"})
	return base64.RawURLEncoding.EncodeToString(hdr)
}

// SelectVPFormat picks a format from the RP request (default SD-JWT VC).
func SelectVPFormat(requested string) string {
	requested = strings.TrimSpace(requested)
	if requested == VPFormatACDC {
		return VPFormatACDC
	}
	return VPFormatSDJWT
}
