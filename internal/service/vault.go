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

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

// WrappedDEKSettingKey is the settings table key holding the wrapped DEK
// envelope.
const WrappedDEKSettingKey = "crypto.wrapped_dek"

func validateVaultPassword(password string) error {
	if password == "" {
		return pkgerr.Validation("password cannot be empty")
	}
	return nil
}

// IsVaultInitialized reports whether a wrapped DEK is stored in settings.
func (s *Service) IsVaultInitialized(ctx context.Context) (bool, error) {
	_, err := s.q.GetSetting(ctx, WrappedDEKSettingKey)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, dbError("vault setting", err)
}

// InitializeVault creates a random DEK, wraps it with a KEK derived from
// password using Argon2id, stores the envelope in settings, and activates the
// DEK for the current process.
func (s *Service) InitializeVault(ctx context.Context, password string) error {
	if err := validateVaultPassword(password); err != nil {
		return err
	}

	initialized, err := s.IsVaultInitialized(ctx)
	if err != nil {
		return err
	}
	if initialized {
		return pkgerr.Conflict("vault encryption is already initialized")
	}

	dek, err := crypto.GenerateDEK()
	if err != nil {
		return pkgerr.Internal(err, "failed to generate data encryption key")
	}
	defer clear(dek)

	wrapped, err := crypto.WrapDEK(dek, password)
	if err != nil {
		return pkgerr.Internal(err, "failed to wrap data encryption key")
	}
	// Insert-only: never overwrite an existing wrapped DEK if a concurrent
	// initializer wins the race after the check above.
	result, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", WrappedDEKSettingKey, wrapped)
	if err != nil {
		return dbError("vault setting", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return pkgerr.Internal(err, "failed to confirm vault setting insert")
	}
	if inserted == 0 {
		return pkgerr.Conflict("vault encryption is already initialized")
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		return pkgerr.Internal(err, "failed to activate data encryption key")
	}
	s.audit(ctx, "VAULT_INITIALIZED", "vault", "", nil)
	logger.Debug("vault encryption initialized")
	return nil
}

// UnlockVault derives the KEK from password, unwraps the stored DEK, and
// activates it for the current process.
func (s *Service) UnlockVault(ctx context.Context, password string) error {
	if err := validateVaultPassword(password); err != nil {
		return err
	}

	setting, err := s.q.GetSetting(ctx, WrappedDEKSettingKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return pkgerr.NotFound("vault encryption is not initialized")
		}
		return dbError("vault setting", err)
	}

	dek, err := crypto.UnwrapDEK(setting.Value, password)
	if err != nil {
		return pkgerr.Wrap(pkgerr.KindValidation, err, "failed to unlock vault: invalid password or corrupted key material")
	}
	defer clear(dek)

	if err := crypto.SetActiveDEK(dek); err != nil {
		return pkgerr.Internal(err, "failed to activate data encryption key")
	}
	s.audit(ctx, "VAULT_UNLOCKED", "vault", "", nil)
	return nil
}

// LockVault clears the active DEK from process memory.
func (s *Service) LockVault() {
	crypto.ClearActiveDEK()
}

// ChangeVaultPassword re-wraps the existing DEK with a new KEK derived from
// newPassword. Encrypted data is not re-encrypted because the DEK is unchanged.
func (s *Service) ChangeVaultPassword(ctx context.Context, oldPassword, newPassword string) error {
	if err := validateVaultPassword(oldPassword); err != nil {
		return pkgerr.Validation("current password cannot be empty")
	}
	if err := validateVaultPassword(newPassword); err != nil {
		return pkgerr.Validation("new password cannot be empty")
	}

	setting, err := s.q.GetSetting(ctx, WrappedDEKSettingKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return pkgerr.NotFound("vault encryption is not initialized")
		}
		return dbError("vault setting", err)
	}

	dek, err := crypto.UnwrapDEK(setting.Value, oldPassword)
	if err != nil {
		return pkgerr.Wrap(pkgerr.KindValidation, err, "failed to change vault password: invalid current password or corrupted key material")
	}
	defer clear(dek)

	newWrapped, err := crypto.WrapDEK(dek, newPassword)
	if err != nil {
		return pkgerr.Internal(err, "failed to wrap data encryption key")
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		return pkgerr.Internal(err, "failed to activate data encryption key")
	}

	if _, err := s.q.UpsertSetting(ctx, sqlc.UpsertSettingParams{
		Key:   WrappedDEKSettingKey,
		Value: newWrapped,
	}); err != nil {
		return dbError("vault setting", err)
	}
	s.audit(ctx, "VAULT_PASSWORD_CHANGED", "vault", "", nil)
	logger.Debug("vault password changed")
	return nil
}
