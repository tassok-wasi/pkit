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
	"strconv"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/logger"
)

// RunAutoLockLoop periodically checks GUI inactivity and locks the keystore when
// the configured security.auto_lock_minutes timeout has elapsed. It blocks
// until ctx is cancelled. A timeout of 0 disables automatic locking.
func RunAutoLockLoop(ctx context.Context, gui *GUIService, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			svc := gui.service()
			if !svc.IsKeystoreUnlocked() {
				continue
			}
			raw, err := svc.GetSetting(ctx, SettingAutoLockMinutes)
			if err != nil {
				logger.Debug("auto-lock skipped: failed to read setting", "error", err)
				continue
			}
			minutes, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || minutes <= 0 {
				continue
			}
			if gui.checkAutoLock(minutes) {
				logger.Info("keystore auto-locked after inactivity", "minutes", minutes)
			}
		}
	}
}

// checkAutoLock locks the keystore when it has been idle for at least minutes.
// It returns true when this call performed the lock.
func (g *GUIService) checkAutoLock(minutes int) bool {
	if minutes <= 0 || !g.service().IsKeystoreUnlocked() {
		return false
	}
	g.activityMu.Lock()
	idle := time.Since(g.lastActivity) >= time.Duration(minutes)*time.Minute
	if idle {
		g.lastActivity = time.Now()
	}
	g.activityMu.Unlock()
	if idle {
		g.service().LockKeystore()
	}
	return idle
}
