// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func TestTypedSettingsDefaultsAndValidation(t *testing.T) {
	db, err := testutil.InitializeTestDB(fmt.Sprintf("settings-test-%d", time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()
	svc := New(db, sqlc.New(db))
	ctx := context.Background()

	// Typed defaults are available even before rows are seeded.
	value, err := svc.GetSetting(ctx, SettingCRLDefaultValidityHours)
	if err != nil || value != "168" {
		t.Fatalf("default CRL validity = %q, err=%v, want 168", value, err)
	}
	value, err = svc.GetSetting(ctx, SettingCRLAutoGenerateOnRevoke)
	if err != nil || value != "false" {
		t.Fatalf("default auto CRL = %q, err=%v, want false", value, err)
	}
	value, err = svc.GetSetting(ctx, SettingAutoLockMinutes)
	if err != nil || value != "15" {
		t.Fatalf("default auto-lock minutes = %q, err=%v, want 15", value, err)
	}
	if setting, err := svc.SetSetting(ctx, SettingAutoLockMinutes, "0"); err != nil || setting.Value != "0" {
		t.Fatalf("SetSetting auto-lock 0 = %+v, err=%v", setting, err)
	}
	if _, err := svc.SetSetting(ctx, SettingAutoLockMinutes, "-1"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("SetSetting auto-lock negative err = %v, want validation", err)
	}
	if _, err := svc.SetSetting(ctx, SettingAutoLockMinutes, "15"); err != nil {
		t.Fatalf("restore auto-lock setting: %v", err)
	}

	// ListSettings exposes defaults for missing typed keys.
	settings, err := svc.ListSettings(ctx)
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	listed := map[string]string{}
	for _, setting := range settings {
		listed[setting.Key] = setting.Value
	}
	for _, def := range SettingDefinitions() {
		if listed[def.Key] != def.Default {
			t.Fatalf("ListSettings %s = %q, want default %q", def.Key, listed[def.Key], def.Default)
		}
	}

	// Invalid typed values are rejected.
	for _, tc := range []struct {
		key   string
		value string
	}{
		{SettingCRLDefaultValidityHours, "abc"},
		{SettingCRLDefaultValidityHours, "0"},
		{SettingCRLAutoGenerateOnRevoke, "yes"},
	} {
		if _, err := svc.SetSetting(ctx, tc.key, tc.value); !pkgerr.IsKind(err, pkgerr.KindValidation) {
			t.Fatalf("SetSetting(%s, %q) kind error = %v, want validation", tc.key, tc.value, err)
		}
	}

	// Valid typed values are normalized.
	setting, err := svc.SetSetting(ctx, SettingCRLDefaultValidityHours, " 24 ")
	if err != nil || setting.Value != "24" {
		t.Fatalf("SetSetting int = %+v, err=%v", setting, err)
	}
	setting, err = svc.SetSetting(ctx, SettingCRLAutoGenerateOnRevoke, "TRUE")
	if err != nil || setting.Value != "true" {
		t.Fatalf("SetSetting bool = %+v, err=%v", setting, err)
	}

	// EnsureDefaultSettings is idempotent and preserves overrides.
	if err := svc.EnsureDefaultSettings(ctx); err != nil {
		t.Fatalf("EnsureDefaultSettings: %v", err)
	}
	if err := svc.EnsureDefaultSettings(ctx); err != nil {
		t.Fatalf("EnsureDefaultSettings second call: %v", err)
	}
	if value, err := svc.GetSetting(ctx, SettingCRLDefaultValidityHours); err != nil || value != "24" {
		t.Fatalf("override after EnsureDefaultSettings = %q, err=%v, want 24", value, err)
	}
	if value, err := svc.GetSetting(ctx, SettingRenewalWindowDays); err != nil || value != "30" {
		t.Fatalf("seeded default renewal window = %q, err=%v, want 30", value, err)
	}

	// Deleting a typed override reverts to its default.
	if err := svc.DeleteSetting(ctx, SettingCRLDefaultValidityHours); err != nil {
		t.Fatalf("DeleteSetting typed override: %v", err)
	}
	if value, err := svc.GetSetting(ctx, SettingCRLDefaultValidityHours); err != nil || value != "168" {
		t.Fatalf("value after delete = %q, err=%v, want default 168", value, err)
	}

	// Unknown non-reserved keys remain supported as raw extensible settings.
	if _, err := svc.SetSetting(ctx, "ui.theme", "dark"); err != nil {
		t.Fatalf("SetSetting raw key: %v", err)
	}
	if value, err := svc.GetSetting(ctx, "ui.theme"); err != nil || value != "dark" {
		t.Fatalf("GetSetting raw key = %q, err=%v", value, err)
	}
}

func TestReservedSettingsProtected(t *testing.T) {
	db, err := testutil.InitializeTestDB(fmt.Sprintf("reserved-settings-test-%d", time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()
	q := sqlc.New(db)
	svc := New(db, q)
	ctx := context.Background()

	if _, err := q.UpsertSetting(ctx, sqlc.UpsertSettingParams{Key: WrappedDEKSettingKey, Value: "internal-envelope"}); err != nil {
		t.Fatalf("seed reserved setting: %v", err)
	}

	if _, err := svc.GetSetting(ctx, WrappedDEKSettingKey); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("GetSetting reserved kind error = %v", err)
	}
	if _, err := svc.SetSetting(ctx, WrappedDEKSettingKey, "tampered"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("SetSetting reserved kind error = %v", err)
	}
	if err := svc.DeleteSetting(ctx, WrappedDEKSettingKey); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("DeleteSetting reserved kind error = %v", err)
	}

	stored, err := q.GetSetting(ctx, WrappedDEKSettingKey)
	if err != nil {
		t.Fatalf("reserved setting disappeared: %v", err)
	}
	if stored.Value != "internal-envelope" {
		t.Fatalf("reserved setting value = %q, want internal-envelope", stored.Value)
	}

	settings, err := svc.ListSettings(ctx)
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	for _, setting := range settings {
		if IsReservedSetting(setting.Key) {
			t.Fatalf("ListSettings exposed reserved key %q", setting.Key)
		}
	}

	// Sanity: raw query still sees the reserved row (internal keystore path).
	if _, err := q.GetSetting(ctx, WrappedDEKSettingKey); errors.Is(err, sql.ErrNoRows) {
		t.Fatal("reserved row missing from raw query")
	}
}
