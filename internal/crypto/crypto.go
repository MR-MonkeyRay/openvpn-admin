// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package crypto implements Argon2id password hashing, constant-time password
// verification, cryptographically secure random tokens, and HMAC-SHA256 cookie
// signing.
package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory      uint32 = 65536
	argonIterations  uint32 = 3
	argonParallelism uint8  = 1
	argonSaltBytes   int    = 16
	argonKeyBytes    uint32 = 32

	// Upper bounds enforced when parsing untrusted hash parameters.
	maxArgonMemory      uint64 = 1024 * 1024 // 1 GiB
	maxArgonIterations  uint64 = 32
	maxArgonParallelism uint64 = 16
	maxPasswordBytes    int    = 256
)

// ErrInvalidPasswordLength indicates an empty or excessively long password.
var ErrInvalidPasswordLength = errors.New("password length must be between 1 and 256 bytes")

// HashPassword derives an Argon2id password hash encoded as
// "argon2id$<memory>$<iterations>$<parallelism>$<salt_hex>$<digest_hex>".
func HashPassword(password string) (string, error) {
	if len(password) == 0 || len(password) > maxPasswordBytes {
		return "", ErrInvalidPasswordLength
	}

	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2id salt: %w", err)
	}

	digest := argon2.IDKey(
		[]byte(password),
		salt,
		argonIterations,
		argonMemory,
		argonParallelism,
		argonKeyBytes,
	)

	return fmt.Sprintf(
		"argon2id$%d$%d$%d$%s$%s",
		argonMemory,
		argonIterations,
		argonParallelism,
		hex.EncodeToString(salt),
		hex.EncodeToString(digest),
	), nil
}

// VerifyPassword reports whether password matches storedHash in constant time.
// Empty inputs, oversized passwords, or malformed hashes return false.
func VerifyPassword(password, storedHash string) bool {
	if len(password) == 0 || len(password) > maxPasswordBytes || storedHash == "" {
		return false
	}

	parts := strings.Split(storedHash, "$")
	if len(parts) != 6 || parts[0] != "argon2id" {
		return false
	}

	mem, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || mem == 0 || mem > maxArgonMemory {
		return false
	}
	iter, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || iter == 0 || iter > maxArgonIterations {
		return false
	}
	par, err := strconv.ParseUint(parts[3], 10, 8)
	if err != nil || par == 0 || par > maxArgonParallelism {
		return false
	}

	salt, err := hex.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expectedDigest, err := hex.DecodeString(parts[5])
	if err != nil || len(expectedDigest) == 0 || len(expectedDigest) > 128 {
		return false
	}

	actualDigest := argon2.IDKey(
		[]byte(password),
		salt,
		uint32(iter),
		uint32(mem),
		uint8(par),
		uint32(len(expectedDigest)),
	)
	return subtle.ConstantTimeCompare(actualDigest, expectedDigest) == 1
}

// RandomHex returns a cryptographically random hex-encoded string built from
// byteLen random bytes.
func RandomHex(byteLen int) (string, error) {
	if byteLen <= 0 {
		return "", errors.New("byteLen must be positive")
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// SignValue appends an HMAC-SHA256 signature to value formatted as
// "<value>.<mac_hex>".
func SignValue(value, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	sig := hex.EncodeToString(mac.Sum(nil))
	return value + "." + sig
}

// VerifySignedValue verifies an HMAC-SHA256 signed string created by SignValue
// and returns the original payload when valid.
func VerifySignedValue(signed, secret string) (string, bool) {
	idx := strings.LastIndexByte(signed, '.')
	if idx <= 0 || idx == len(signed)-1 || secret == "" {
		return "", false
	}
	value := signed[:idx]
	gotSig, err := hex.DecodeString(signed[idx+1:])
	if err != nil {
		return "", false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	wantSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return "", false
	}
	return value, true
}

// ConstantTimeEqual reports whether two non-empty strings are equal in constant
// time. It returns false immediately if either string is empty.
func ConstantTimeEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
