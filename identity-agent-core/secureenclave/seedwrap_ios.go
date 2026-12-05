//go:build ios && cgo && arm64

// The iPhone's seed wrapper: a Secure Enclave key held in the keychain.
//
// This is the only wrapper that needs the keychain, and the only place it works:
// an iOS app is a bundle with its own keychain access group, so the entitlement
// problem that stops a bare macOS helper does not arise. macOS uses
// seedwrap_darwin_sep.go instead, which holds the enclave's wrapped key itself.
//
// GOOS=ios satisfies the `darwin` build tag, so this file's earlier tag
// (darwin && cgo && arm64) did cover iOS — and it also covered macOS arm64,
// where the keychain path cannot persist its key. Tagging it `ios` says which
// one it is for.

package secureenclave

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>

// Dedicated Secure Enclave key for wrapping the root seed at rest. Deliberately a
// DIFFERENT key from the attestation key (signing and decryption never share a
// key). No user-presence requirement: the agent runs headless/always-on;
// per-action consent is the authorization layer's job, not storage's.
//
// The tag names the key. A profile has a tag of its own (ADR-074 section 3), made
// by ProfileKeyName; the device-wide tag below is the one every seed written
// before that was wrapped under, and it is still what such a seed opens with.
//
// sw_findKey only looks: NULL with *status errSecItemNotFound when no key has
// the tag. Opening uses it alone, so a key that is gone is reported as gone. A
// fresh key made under the old tag could never open what the old one wrapped,
// and would only hide why.
static SecKeyRef sw_findKey(CFDataRef tag, OSStatus *status) {
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) { *status = errSecAllocate; return NULL; }
    CFDictionarySetValue(query, kSecClass, kSecClassKey);
    CFDictionarySetValue(query, kSecAttrApplicationTag, tag);
    CFDictionarySetValue(query, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue);

    SecKeyRef key = NULL;
    *status = SecItemCopyMatching(query, (CFTypeRef *)&key);
    CFRelease(query);
    if (*status != errSecSuccess) return NULL;
    return key;
}

static SecKeyRef sw_findExistingKey(const uint8_t *tagBytes, size_t tagLen, int *status) {
    CFDataRef tag = CFDataCreate(NULL, tagBytes, (CFIndex)tagLen);
    if (!tag) { *status = (int)errSecAllocate; return NULL; }
    OSStatus st = errSecSuccess;
    SecKeyRef key = sw_findKey(tag, &st);
    CFRelease(tag);
    *status = (int)st;
    return key;
}

// sw_findOrCreateKey is for wrapping: the key under the tag, made the first
// time. Only a key that is not there is made; a lookup that fails any other way
// (the keychain not yet readable after a restart) makes nothing, so a second
// key never shares a tag with the first. *lookup is the keychain's answer to
// the lookup, so a failure can say why.
static SecKeyRef sw_findOrCreateKey(const uint8_t *tagBytes, size_t tagLen, int *lookup) {
    *lookup = (int)errSecSuccess;
    CFDataRef tag = CFDataCreate(NULL, tagBytes, (CFIndex)tagLen);
    if (!tag) { *lookup = (int)errSecAllocate; return NULL; }

    OSStatus status = errSecSuccess;
    SecKeyRef key = sw_findKey(tag, &status);
    *lookup = (int)status;
    if (key != NULL) {
        CFRelease(tag);
        return key;
    }
    if (status != errSecItemNotFound) {
        CFRelease(tag);
        return NULL;
    }

    SecAccessControlRef access = SecAccessControlCreateWithFlags(
        NULL,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage,
        NULL);
    if (!access) {
        CFRelease(tag);
        return NULL;
    }

    CFMutableDictionaryRef privateAttrs = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(privateAttrs, kSecAttrIsPermanent, kCFBooleanTrue);
    CFDictionarySetValue(privateAttrs, kSecAttrApplicationTag, tag);
    CFDictionarySetValue(privateAttrs, kSecAttrAccessControl, access);

    CFMutableDictionaryRef params = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(params, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(params, kSecAttrKeySizeInBits, CFSTR("256"));
    CFDictionarySetValue(params, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
    CFDictionarySetValue(params, kSecPrivateKeyAttrs, privateAttrs);

    CFErrorRef error = NULL;
    key = SecKeyCreateRandomKey(params, &error);
    if (error) CFRelease(error);
    CFRelease(params);
    CFRelease(privateAttrs);
    CFRelease(access);
    CFRelease(tag);
    return key;
}

// ECIES (P-256 + X9.63 KDF + AES-GCM) — Apple's standard hybrid encryption for
// SE-held EC keys: encrypt with the public half, decrypt inside the enclave.
static int sw_encrypt(SecKeyRef privateKey, const uint8_t *msg, size_t msgLen, uint8_t *out, size_t outCap, size_t *outLen) {
    SecKeyRef publicKey = SecKeyCopyPublicKey(privateKey);
    if (!publicKey) return -1;

    CFDataRef message = CFDataCreate(NULL, msg, (CFIndex)msgLen);
    if (!message) { CFRelease(publicKey); return -1; }

    CFErrorRef error = NULL;
    CFDataRef ct = SecKeyCreateEncryptedData(publicKey, kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM, message, &error);
    CFRelease(message);
    CFRelease(publicKey);
    if (!ct) {
        if (error) CFRelease(error);
        return -2;
    }
    const UInt8 *bytes = CFDataGetBytePtr(ct);
    CFIndex len = CFDataGetLength(ct);
    if ((size_t)len > outCap) { CFRelease(ct); return -3; }
    for (CFIndex i = 0; i < len; i++) out[i] = bytes[i];
    *outLen = (size_t)len;
    CFRelease(ct);
    return 0;
}

static int sw_decrypt(SecKeyRef privateKey, const uint8_t *ct, size_t ctLen, uint8_t *out, size_t outCap, size_t *outLen) {
    CFDataRef data = CFDataCreate(NULL, ct, (CFIndex)ctLen);
    if (!data) return -1;

    CFErrorRef error = NULL;
    CFDataRef plain = SecKeyCreateDecryptedData(privateKey, kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM, data, &error);
    CFRelease(data);
    if (!plain) {
        if (error) CFRelease(error);
        return -2;
    }
    const UInt8 *bytes = CFDataGetBytePtr(plain);
    CFIndex len = CFDataGetLength(plain);
    if ((size_t)len > outCap) { CFRelease(plain); return -3; }
    for (CFIndex i = 0; i < len; i++) out[i] = bytes[i];
    *outLen = (size_t)len;
    CFRelease(plain);
    return 0;
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

// iosSeedWrapKeyTag is the device-wide key's tag: what every seed written before
// the per-profile key was wrapped under.
const iosSeedWrapKeyTag = "org.identitybot.seedwrap.v1"

type darwinSeedWrapper struct {
	mu    sync.Mutex
	tag   string
	key   C.SecKeyRef
	ready bool
}

func newPlatformSeedWrapper() SeedWrapper {
	return &darwinSeedWrapper{tag: iosSeedWrapKeyTag}
}

// KeyNameFor and ForKey make this a per-profile wrapper (PerProfileKeys): the
// keychain tag of the profile's own Secure Enclave key.
func (w *darwinSeedWrapper) KeyNameFor(profile string) string {
	return ProfileKeyName(iosSeedWrapKeyTag, profile)
}

func (w *darwinSeedWrapper) ForKey(name string) SeedWrapper {
	return &darwinSeedWrapper{tag: name}
}

// makeKeyMu serialises finding-or-making a key across every wrapper in the
// process: ForKey hands out a new wrapper each call, so w.mu alone would let two
// first wraps under one tag both find nothing and both make a key.
var makeKeyMu sync.Mutex

func (w *darwinSeedWrapper) ensureKey() error {
	makeKeyMu.Lock()
	defer makeKeyMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ready {
		return nil
	}
	tag := []byte(w.tag)
	if len(tag) == 0 {
		return fmt.Errorf("secure enclave seed-wrap key has no name")
	}
	var lookup C.int
	key := C.sw_findOrCreateKey((*C.uint8_t)(unsafe.Pointer(&tag[0])), C.size_t(len(tag)), &lookup)
	if key == 0 {
		if lookup != C.int(C.errSecItemNotFound) {
			return fmt.Errorf("secure enclave seed-wrap key %q could not be read from the keychain (OSStatus %d)", w.tag, int(lookup))
		}
		return fmt.Errorf("secure enclave seed-wrap key %q could not be made", w.tag)
	}
	w.key = key
	w.ready = true
	return nil
}

func (w *darwinSeedWrapper) Available() bool { return w.ensureKey() == nil }
func (w *darwinSeedWrapper) Scheme() string  { return "se-ecies-p256" }

func (w *darwinSeedWrapper) Wrap(plain []byte) ([]byte, error) {
	if err := w.ensureKey(); err != nil {
		return nil, err
	}
	if len(plain) == 0 {
		return nil, fmt.Errorf("empty seed")
	}
	buf := make([]byte, 512)
	var outLen C.size_t
	rc := C.sw_encrypt(w.key,
		(*C.uint8_t)(unsafe.Pointer(&plain[0])), C.size_t(len(plain)),
		(*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), &outLen)
	if rc != 0 {
		return nil, fmt.Errorf("secure enclave wrap failed: %d", int(rc))
	}
	return buf[:int(outLen)], nil
}

// openKey is the key for opening: the one already in hand, or the one the
// keychain holds under the tag. It never makes one. A wrapped secret opens only
// under the key that wrapped it, so a key made now could open nothing, and
// making it would turn "the key is gone" into a decryption failure that names
// no cause.
func (w *darwinSeedWrapper) openKey() (C.SecKeyRef, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ready {
		return w.key, nil
	}
	tag := []byte(w.tag)
	if len(tag) == 0 {
		return 0, fmt.Errorf("secure enclave seed-wrap key has no name")
	}
	var status C.int
	key := C.sw_findExistingKey((*C.uint8_t)(unsafe.Pointer(&tag[0])), C.size_t(len(tag)), &status)
	if key == 0 {
		if status == C.int(C.errSecItemNotFound) {
			return 0, fmt.Errorf("%w: no Secure Enclave key named %q is on this device", ErrWrappingKeyGone, w.tag)
		}
		return 0, fmt.Errorf("the Secure Enclave key %q could not be read from the keychain (OSStatus %d)", w.tag, int(status))
	}
	w.key = key
	w.ready = true
	return key, nil
}

func (w *darwinSeedWrapper) Unwrap(blob []byte) ([]byte, error) {
	key, err := w.openKey()
	if err != nil {
		return nil, err
	}
	if len(blob) == 0 {
		return nil, fmt.Errorf("empty blob")
	}
	buf := make([]byte, 512)
	var outLen C.size_t
	rc := C.sw_decrypt(key,
		(*C.uint8_t)(unsafe.Pointer(&blob[0])), C.size_t(len(blob)),
		(*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), &outLen)
	if rc != 0 {
		return nil, fmt.Errorf("secure enclave unwrap failed: %d", int(rc))
	}
	return buf[:int(outLen)], nil
}
