// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package crypto

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword() unexpected error: %v", err)
	}
	if !strings.HasPrefix(hash, "argon2id$65536$3$1$") {
		t.Errorf("HashPassword() = %q, want argon2id$65536$3$1$ prefix", hash)
	}
	if !VerifyPassword("correct-horse-battery-staple", hash) {
		t.Error("VerifyPassword() = false for matching password, want true")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Error("VerifyPassword() = true for wrong password, want false")
	}
	if VerifyPassword("correct-horse-battery-staple", "malformed$hash") {
		t.Error("VerifyPassword() = true for malformed hash, want false")
	}
}

func TestHashPasswordBounds(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Error("HashPassword(\"\") = nil error, want error")
	}
	longPass := strings.Repeat("a", maxPasswordBytes+1)
	if _, err := HashPassword(longPass); err == nil {
		t.Error("HashPassword(oversized) = nil error, want error")
	}
}

func TestSignAndVerifyValue(t *testing.T) {
	signed := SignValue("sess_12345", "top-secret-key")
	got, ok := VerifySignedValue(signed, "top-secret-key")
	if !ok || got != "sess_12345" {
		t.Fatalf("VerifySignedValue() = (%q, %v), want (\"sess_12345\", true)", got, ok)
	}
	if _, ok := VerifySignedValue(signed, "wrong-secret"); ok {
		t.Error("VerifySignedValue() accepted wrong secret")
	}
	if _, ok := VerifySignedValue(signed+"00", "top-secret-key"); ok {
		t.Error("VerifySignedValue() accepted tampered signature")
	}
}
