export * from "./types.js";
export * from "./canonical.js";
export * from "./credentials.js";
export * from "./resolver.js";
export * from "./session-store.js";
export * from "./verifier.js";
export * from "./standalone-verify.js";
export * from "./required-score.js";
export * from "./golden-seed.js";
export * from "./express-handlers.js";
export * from "./dev-relay.js";
export * from "./qr-url.js";
export * as oidc from "./oidc/index.js";

// G-051: top-level verifyAssertion per spec (alias to implementation)
export { verifyLoginAssertion as verifyAssertion } from "./standalone-verify.js";