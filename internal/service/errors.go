// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package service

import (
	"database/sql"
	"errors"
	"strings"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
)

// dbError maps raw database errors to the small set of application error kinds
// the GUI and CLI can switch on without parsing strings.
func dbError(entity string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := pkgerr.KindOf(err); ok {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return pkgerr.NotFound("%s not found", entity)
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unique constraint failed"):
		return pkgerr.Wrap(pkgerr.KindConflict, err, "%s already exists or conflicts with an existing record", entity)
	case strings.Contains(msg, "foreign key constraint failed"):
		return pkgerr.Wrap(pkgerr.KindInUse, err, "%s is still referenced and cannot be removed", entity)
	case strings.Contains(msg, "check constraint failed"):
		return pkgerr.Wrap(pkgerr.KindValidation, err, "invalid %s data", entity)
	default:
		return pkgerr.Wrap(pkgerr.KindInternal, err, "failed to access %s", entity)
	}
}

// wrapError wraps an error while preserving its existing pkgerr kind. Errors
// without a kind are classified as internal.
func wrapError(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	if kind, ok := pkgerr.KindOf(err); ok {
		return pkgerr.Wrap(kind, err, format, args...)
	}
	return pkgerr.Wrap(pkgerr.KindInternal, err, format, args...)
}
