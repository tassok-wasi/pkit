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
	"sort"
	"strconv"
	"strings"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

// SettingType describes how a typed setting value is validated.
type SettingType string

const (
	SettingTypeInt    SettingType = "int"
	SettingTypeBool   SettingType = "bool"
	SettingTypeString SettingType = "string"
	SettingTypeEnum   SettingType = "enum"
)

// Typed setting keys. Unknown non-reserved keys remain available as raw
// extensible settings for future UI features.
const (
	SettingCRLDefaultValidityHours = "crl.default_validity_hours"
	SettingCRLAutoGenerateOnRevoke = "crl.auto_generate_on_revoke"
	SettingRenewalWindowDays       = "certificate.renewal_window_days"
	SettingExpiryWarningDays       = "notifications.expiry_warning_days"
	SettingAutoLockMinutes         = "security.auto_lock_minutes"
	SettingRenewalKeyStrategy      = "certificate.renewal_key_strategy"

	SettingBackgroundTickSeconds          = "background.tick_interval_seconds"
	SettingBackgroundCRLRefreshMinutes    = "background.crl_refresh_interval_minutes"
	SettingBackgroundRenewalMinutes       = "background.renewal_interval_minutes"
	SettingBackgroundNotificationsMinutes = "background.notifications_interval_minutes"
	SettingBackgroundBackupMinutes        = "background.backup_interval_minutes"
	SettingBackgroundHealthCheckMinutes   = "background.health_check_interval_minutes"
	SettingBackgroundAutoBackupKeepCount  = "background.auto_backup_keep_count"
	SettingPendingCSRAgeDays              = "notifications.pending_csr_age_days"
)

// SettingDefinition describes a known typed setting.
type SettingDefinition struct {
	Key         string      `json:"key"`
	Type        SettingType `json:"type"`
	Default     string      `json:"default"`
	Description string      `json:"description"`
	Allowed     []string    `json:"allowed,omitempty"`
	allowZero   bool
}

var settingDefinitions = map[string]SettingDefinition{
	SettingCRLDefaultValidityHours: {
		Key:         SettingCRLDefaultValidityHours,
		Type:        SettingTypeInt,
		Default:     "168",
		Description: "Default CRL validity period in hours.",
	},
	SettingCRLAutoGenerateOnRevoke: {
		Key:         SettingCRLAutoGenerateOnRevoke,
		Type:        SettingTypeBool,
		Default:     "false",
		Description: "Automatically generate a new CRL when a certificate is revoked.",
	},
	SettingRenewalWindowDays: {
		Key:         SettingRenewalWindowDays,
		Type:        SettingTypeInt,
		Default:     "30",
		Description: "Days before expiry when a certificate enters the renewal window.",
	},
	SettingExpiryWarningDays: {
		Key:         SettingExpiryWarningDays,
		Type:        SettingTypeInt,
		Default:     "7",
		Description: "Days before expiry to show certificate expiry warnings (0 disables expiry warnings).",
		allowZero:   true,
	},
	SettingAutoLockMinutes: {
		Key:         SettingAutoLockMinutes,
		Type:        SettingTypeInt,
		Default:     "15",
		Description: "Minutes of GUI inactivity before the keystore locks automatically (0 disables auto-lock).",
		allowZero:   true,
	},
	SettingRenewalKeyStrategy: {
		Key:         SettingRenewalKeyStrategy,
		Type:        SettingTypeEnum,
		Default:     "rotate",
		Allowed:     []string{"rotate", "reuse"},
		Description: "Default key strategy for bulk and expiring certificate renewals (rotate or reuse).",
	},
	SettingBackgroundTickSeconds: {
		Key:         SettingBackgroundTickSeconds,
		Type:        SettingTypeInt,
		Default:     "30",
		Description: "Background maintenance loop tick interval in seconds (0 stops the loop until process restart).",
		allowZero:   true,
	},
	SettingBackgroundCRLRefreshMinutes: {
		Key:         SettingBackgroundCRLRefreshMinutes,
		Type:        SettingTypeInt,
		Default:     "60",
		Description: "Minutes between automatic refreshes of expired CRLs (0 disables).",
		allowZero:   true,
	},
	SettingBackgroundRenewalMinutes: {
		Key:         SettingBackgroundRenewalMinutes,
		Type:        SettingTypeInt,
		Default:     "0",
		Description: "Minutes between automatic certificate renewal checks (0 disables, opt-in).",
		allowZero:   true,
	},
	SettingBackgroundNotificationsMinutes: {
		Key:         SettingBackgroundNotificationsMinutes,
		Type:        SettingTypeInt,
		Default:     "15",
		Description: "Minutes between notification scans (0 disables).",
		allowZero:   true,
	},
	SettingBackgroundBackupMinutes: {
		Key:         SettingBackgroundBackupMinutes,
		Type:        SettingTypeInt,
		Default:     "0",
		Description: "Minutes between automatic keystore backups (0 disables, opt-in).",
		allowZero:   true,
	},
	SettingBackgroundHealthCheckMinutes: {
		Key:         SettingBackgroundHealthCheckMinutes,
		Type:        SettingTypeInt,
		Default:     "360",
		Description: "Minutes between periodic health checks (0 disables).",
		allowZero:   true,
	},
	SettingBackgroundAutoBackupKeepCount: {
		Key:         SettingBackgroundAutoBackupKeepCount,
		Type:        SettingTypeInt,
		Default:     "10",
		Description: "Number of newest keystore backups to keep after automatic backup (0 keeps all).",
		allowZero:   true,
	},
	SettingPendingCSRAgeDays: {
		Key:         SettingPendingCSRAgeDays,
		Type:        SettingTypeInt,
		Default:     "7",
		Description: "Days a CSR must remain pending before it triggers a notification (0 disables).",
		allowZero:   true,
	},
}

// SettingDefinitions returns the typed settings catalog sorted by key.
func SettingDefinitions() []SettingDefinition {
	defs := make([]SettingDefinition, 0, len(settingDefinitions))
	for _, def := range settingDefinitions {
		defs = append(defs, def)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Key < defs[j].Key })
	return defs
}

// IsReservedSetting reports whether a key is managed internally by the keystore
// and must not be accessed through the generic settings API.
func IsReservedSetting(key string) bool {
	return key == WrappedDEKSettingKey
}

func validateSettingKey(key string) error {
	if key == "" {
		return pkgerr.Validation("setting key cannot be empty")
	}
	if IsReservedSetting(key) {
		return pkgerr.Validation("setting %q is reserved and managed internally", key)
	}
	return nil
}

func normalizeSettingValue(def SettingDefinition, value string) (string, error) {
	switch def.Type {
	case SettingTypeInt:
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || parsed < 0 || (parsed == 0 && !def.allowZero) {
			if def.allowZero {
				return "", pkgerr.Validation("setting %q must be a non-negative integer", def.Key)
			}
			return "", pkgerr.Validation("setting %q must be a positive integer", def.Key)
		}
		return strconv.FormatInt(parsed, 10), nil
	case SettingTypeBool:
		parsed, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return "", pkgerr.Validation("setting %q must be true or false", def.Key)
		}
		return strconv.FormatBool(parsed), nil
	case SettingTypeString:
		return strings.TrimSpace(value), nil
	case SettingTypeEnum:
		normalized := strings.ToLower(strings.TrimSpace(value))
		for _, allowed := range def.Allowed {
			if normalized == strings.ToLower(allowed) {
				return normalized, nil
			}
		}
		return "", pkgerr.Validation("setting %q must be one of %s", def.Key, strings.Join(def.Allowed, ", "))
	default:
		return value, nil
	}
}

// GetSetting returns a setting value. Reserved internal settings are rejected,
// typed settings fall back to their default when not stored, and unknown keys
// are treated as raw extensible settings.
func (s *Service) GetSetting(ctx context.Context, key string) (string, error) {
	if err := validateSettingKey(key); err != nil {
		return "", err
	}
	setting, err := s.q.GetSetting(ctx, key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if def, ok := settingDefinitions[key]; ok {
				return def.Default, nil
			}
		}
		return "", dbError("setting", err)
	}
	return setting.Value, nil
}

// SetSetting stores a setting value. Known typed settings are validated and
// normalized; unknown non-reserved keys are stored as raw extensible settings.
func (s *Service) SetSetting(ctx context.Context, key, value string) (sqlc.Setting, error) {
	if err := validateSettingKey(key); err != nil {
		return sqlc.Setting{}, err
	}
	if def, ok := settingDefinitions[key]; ok {
		normalized, err := normalizeSettingValue(def, value)
		if err != nil {
			return sqlc.Setting{}, err
		}
		value = normalized
	}
	setting, err := s.q.UpsertSetting(ctx, sqlc.UpsertSettingParams{Key: key, Value: value})
	if err != nil {
		return sqlc.Setting{}, dbError("setting", err)
	}
	s.audit(ctx, AuditEventSettingUpdated, AuditEntitySetting, key, map[string]any{"key": key})
	logger.Debug("setting updated", "key", key)
	return setting, nil
}

// ListSettings returns stored settings plus any missing typed defaults, ordered
// by key. Reserved internal settings are excluded.
func (s *Service) ListSettings(ctx context.Context) ([]sqlc.Setting, error) {
	settings, err := s.q.ListSettings(ctx)
	if err != nil {
		return nil, dbError("settings", err)
	}
	byKey := make(map[string]sqlc.Setting, len(settings)+len(settingDefinitions))
	for _, setting := range settings {
		if IsReservedSetting(setting.Key) {
			continue
		}
		byKey[setting.Key] = setting
	}
	for key, def := range settingDefinitions {
		if _, ok := byKey[key]; !ok {
			byKey[key] = sqlc.Setting{Key: key, Value: def.Default}
		}
	}
	result := make([]sqlc.Setting, 0, len(byKey))
	for _, setting := range byKey {
		result = append(result, setting)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key < result[j].Key })
	return result, nil
}

// DeleteSetting removes a stored setting. Typed settings revert to their
// default value when read afterwards. Reserved settings cannot be deleted.
func (s *Service) DeleteSetting(ctx context.Context, key string) error {
	if err := validateSettingKey(key); err != nil {
		return err
	}
	if _, err := s.q.GetSetting(ctx, key); err != nil {
		return dbError("setting", err)
	}
	if err := s.q.DeleteSetting(ctx, key); err != nil {
		return dbError("setting", err)
	}
	s.audit(ctx, AuditEventSettingDeleted, AuditEntitySetting, key, map[string]any{"key": key})
	return nil
}

// EnsureDefaultSettings inserts missing typed defaults idempotently without
// overwriting existing user overrides.
func (s *Service) EnsureDefaultSettings(ctx context.Context) error {
	for _, def := range SettingDefinitions() {
		if _, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", def.Key, def.Default); err != nil {
			return dbError("setting", err)
		}
	}
	return nil
}
