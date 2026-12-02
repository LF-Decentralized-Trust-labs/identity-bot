package backup

import "identity-agent-core/ownkeys"

// Where an Identity Agent's own keys come from (ADR-061 section 1, and
// ADR-087 Amendment 1 item 4).
//
// An identity founded by an exchange derives every key its founding names or
// commits to through a founding salt: 32 random bytes the machine keeps with
// the exchange, and with the identity once the founding commits. Erasing the
// salt is what destroys the keys of a founding that never commits, since the
// root seed alone no longer gives them.
//
// An identity with no salt, such as a person's identity on their own phone,
// derives exactly as before: classical key j at m/44'/0'/0'/index'/j', and
// post-quantum next key j on the fixed branch m/44'/0'/0'/7000001'/j'.
//
// An identity with a salt derives classical key j at m/44'/0'/0'/r'/j' and
// post-quantum next key j at m/44'/0'/0'/r'/(7000001+j)', r its index, and
// replaces each 32-byte child seed with HMAC-SHA-256 keyed by the salt over
// it. The key is then made from the result as from any child seed.

// FoundingSaltSize is the length of a founding salt.
const FoundingSaltSize = ownkeys.FoundingSaltSize

// OwnKeyPath is where one identity's own keys are found on the root seed: its
// index on the derivation path and, where it was founded by an exchange, its
// founding salt. Every derivation of an Identity Agent's own classical or
// post-quantum keys goes through it. The derivation itself is package
// ownkeys', which sits below the store so that the check an identity record
// is written behind derives a key exactly as the signer does.
type OwnKeyPath = ownkeys.Path
