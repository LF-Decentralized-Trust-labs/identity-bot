#!/usr/bin/env bash
# test-sign-the-core-for-an-app.sh — sign-the-core-for-an-app.sh signs with the
# arguments in CODESIGN_ARGS, so a build for release gets the hardened runtime
# on the core it bundles, and without them signs as before. Also that the hash
# it prints is the hash of the signed binary. Signs ad-hoc, so it needs no
# identity. macOS only; anywhere else it says so and passes.
set -euo pipefail
[ "$(uname -s)" = "Darwin" ] || { echo "skip: codesign is macOS only"; exit 0; }
S="$(cd "$(dirname "$0")" && pwd)/sign-the-core-for-an-app.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
flags() { codesign --display --verbose=2 "$1" 2>&1 | sed -n 's/.*flags=[^(]*(\([^)]*\)).*/\1/p'; }

cp /usr/bin/true "$T/plain"; cp /usr/bin/true "$T/release"

h="$(SIGN_IDENTITY=- bash "$S" "$T/plain" 2>/dev/null)"
[ "$h" = "$(shasum -a 256 "$T/plain" | awk '{print $1}')" ] || fail "the hash printed is not the signed binary's"
case "$(flags "$T/plain")" in *runtime*) fail "the hardened runtime was set with no CODESIGN_ARGS" ;; esac

h="$(SIGN_IDENTITY=- CODESIGN_ARGS="--options runtime" bash "$S" "$T/release" 2>/dev/null)"
case "$(flags "$T/release")" in *runtime*) ;; *) fail "CODESIGN_ARGS did not reach codesign: no hardened runtime ($(flags "$T/release"))" ;; esac
[ "$h" = "$(shasum -a 256 "$T/release" | awk '{print $1}')" ] || fail "the hash printed is not the signed binary's, with CODESIGN_ARGS"
codesign --verify --strict "$T/release" || fail "the signature with CODESIGN_ARGS does not verify"

echo "PASS: sign-the-core-for-an-app.sh"
