// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package model

import (
	"testing"
	"time"
)

func TestUserCanAuthenticate(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	tests := []struct {
		name       string
		user       *User
		wantOK     bool
		wantReason AuthReason
	}{
		{
			name:       "nil user rejected",
			user:       nil,
			wantOK:     false,
			wantReason: ReasonUserNotFound,
		},
		{
			name:       "active without expiry succeeds",
			user:       &User{Status: StatusActive},
			wantOK:     true,
			wantReason: ReasonOK,
		},
		{
			name:       "active with future expiry succeeds",
			user:       &User{Status: StatusActive, ExpiresAt: &future},
			wantOK:     true,
			wantReason: ReasonOK,
		},
		{
			name:       "expired user rejected",
			user:       &User{Status: StatusActive, ExpiresAt: &past},
			wantOK:     false,
			wantReason: ReasonUserExpired,
		},
		{
			name:       "disabled user rejected",
			user:       &User{Status: StatusDisabled},
			wantOK:     false,
			wantReason: ReasonUserDisabled,
		},
		{
			name:       "deleted user rejected",
			user:       &User{Status: StatusDeleted},
			wantOK:     false,
			wantReason: ReasonUserDeleted,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotOK, gotReason := tc.user.CanAuthenticate(now)
			if gotOK != tc.wantOK || gotReason != tc.wantReason {
				t.Errorf("CanAuthenticate() = (%v, %q), want (%v, %q)", gotOK, gotReason, tc.wantOK, tc.wantReason)
			}
		})
	}
}

func TestEnumValidation(t *testing.T) {
	if !RoleAdmin.Valid() || !RoleUser.Valid() || Role("guest").Valid() {
		t.Error("Role.Valid() returned unexpected result")
	}
	if !StatusActive.Valid() || !StatusDisabled.Valid() || !StatusDeleted.Valid() || UserStatus("banned").Valid() {
		t.Error("UserStatus.Valid() returned unexpected result")
	}
	if !FormatInlineOVPN.Valid() || !FormatZip.Valid() || ProfileFormat("tar").Valid() {
		t.Error("ProfileFormat.Valid() returned unexpected result")
	}
}
