package schemas

// MayHaveItIssued says who may have a credential of a schema issued by the
// routes that issue one of any schema: POST /api/credential/issue, /prepare and
// /record (ADR-045 Amendment 5, ADR-050 Amendment 9). It is stated where the
// schema is defined, and nowhere else.
//
// The zero value is nobody, so a schema that does not say is closed on those
// routes until somebody decides who it is for.
type MayHaveItIssued int

const (
	// Nobody is what a schema built from the asset template always is: a grant
	// or a body is issued only when an asset is granted, or its machine
	// approved, on a path that issues it into the registry and names who
	// authorized it.
	Nobody MayHaveItIssued = iota
	// TheOwner is the owner alone.
	TheOwner
	// TheOwnerOrAComputer is the owner, and a computer the owner authorized too.
	TheOwnerOrAComputer
)

// WhoMayHaveItIssued is who may have a credential of this schema issued by
// those routes. A schema this core does not carry is the owner's alone: nothing
// here says what one of them would mean. A retired placeholder answers as the
// schema that replaced it.
func WhoMayHaveItIssued(said string) MayHaveItIssued {
	if s := Get(said); s != nil {
		return s.MayHaveItIssued
	}
	return TheOwner
}

// IsAssetCredential reports whether a schema is one of the asset template's, in
// any version: a grant, or the body of an asset.
func IsAssetCredential(said string) bool {
	for _, g := range assetCredentials {
		if g.Schema.SAID == said {
			return true
		}
	}
	return false
}
