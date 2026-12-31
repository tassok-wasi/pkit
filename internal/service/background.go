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
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/store"
)

// Notification severities.
const (
	NotificationSeverityInfo    = "info"
	NotificationSeverityWarning = "warning"
	NotificationSeverityError   = "error"
)

// Notification is a GUI/CLI-facing warning or error produced by background
// maintenance or on-demand scans. It is ephemeral in memory and never stores
// private-key material or credentials.
type Notification struct {
	Key        string `json:"key"`
	Kind       string `json:"kind"`
	Severity   string `json:"severity"`
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Message    string `json:"message"`
}

// MaintenanceReport summarizes one background maintenance pass.
type MaintenanceReport struct {
	StartedAt     time.Time         `json:"started_at"`
	FinishedAt    time.Time         `json:"finished_at"`
	CRLRefresh    *BulkResult       `json:"crl_refresh,omitempty"`
	Renewal       *BulkResult       `json:"renewal,omitempty"`
	Notifications []Notification    `json:"notifications,omitempty"`
	Backup        *store.BackupInfo `json:"backup,omitempty"`
	Health        *DoctorReport     `json:"health,omitempty"`
	Errors        []string          `json:"errors,omitempty"`
}

// MaintenanceLoopOptions configures RunMaintenanceLoop.
type MaintenanceLoopOptions struct {
	// TickInterval overrides background.tick_interval_seconds when positive.
	TickInterval time.Duration
}

// RunMaintenanceLoop periodically runs due background jobs while the calling
// process/session is alive. It performs an immediate catch-up pass at startup,
// skips private-key jobs while the keystore is locked, and blocks until ctx is
// cancelled.
func RunMaintenanceLoop(ctx context.Context, svc *Service, opts MaintenanceLoopOptions) {
	runMaintenanceLoop(ctx, func() *Service { return svc }, opts)
}

// RunMaintenanceLoopForGUI runs background maintenance against whichever
// database is currently active in the GUI, so switching databases takes effect
// without restarting the process.
func RunMaintenanceLoopForGUI(ctx context.Context, gui *GUIService, opts MaintenanceLoopOptions) {
	runMaintenanceLoop(ctx, gui.service, opts)
}

func runMaintenanceLoop(ctx context.Context, provider func() *Service, opts MaintenanceLoopOptions) {
	svc := provider()
	if svc == nil {
		return
	}
	interval := opts.TickInterval
	if interval <= 0 {
		interval = svc.backgroundDuration(ctx, SettingBackgroundTickSeconds, 30, time.Second)
	}
	if interval <= 0 {
		logger.Info("background maintenance disabled (tick interval is 0)")
		return
	}

	lastRuns := make(map[string]time.Time)
	// Immediate catch-up pass (for example refresh expired CRLs right after
	// opening the GUI or CLI shell instead of waiting one full interval).
	svc.runDueMaintenance(ctx, lastRuns)
	for {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		next := provider()
		if next == nil {
			continue
		}
		if next != svc {
			svc = next
			lastRuns = make(map[string]time.Time)
			// Re-read the tick setting for the newly selected database.
			if opts.TickInterval <= 0 {
				interval = svc.backgroundDuration(ctx, SettingBackgroundTickSeconds, 30, time.Second)
				if interval <= 0 {
					logger.Info("background maintenance stopped (tick interval is 0)")
					return
				}
			}
			svc.runDueMaintenance(ctx, lastRuns)
			continue
		}
		// Re-read the tick setting each cycle so tuning applies without a
		// restart. A zero value stops the loop completely; re-enabling it takes
		// effect after the GUI/session is restarted.
		if opts.TickInterval <= 0 {
			interval = svc.backgroundDuration(ctx, SettingBackgroundTickSeconds, 30, time.Second)
			if interval <= 0 {
				logger.Info("background maintenance stopped (tick interval is 0)")
				return
			}
		}
		svc.runDueMaintenance(ctx, lastRuns)
	}
}

// RunMaintenanceOnce runs all due maintenance jobs immediately using an empty
// last-run state. It is useful for tests and explicit maintenance triggers.
func (s *Service) RunMaintenanceOnce(ctx context.Context) MaintenanceReport {
	return s.runDueMaintenance(ctx, make(map[string]time.Time))
}

func (s *Service) runDueMaintenance(ctx context.Context, lastRuns map[string]time.Time) MaintenanceReport {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()

	report := MaintenanceReport{StartedAt: time.Now().UTC()}
	now := time.Now()
	isDue := func(name string) bool {
		interval := s.backgroundJobInterval(ctx, name)
		if interval <= 0 {
			return false
		}
		last, ok := lastRuns[name]
		if !ok {
			return true
		}
		return now.Sub(last) >= interval
	}
	mark := func(name string) {
		lastRuns[name] = now
	}

	// Periodic health check (read-only, works while locked).
	if isDue("health_check") {
		mark("health_check")
		if health, err := s.Doctor(ctx); err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("health check failed: %v", err))
			s.setHealthNotifications(nil)
			s.addEphemeralNotification(Notification{
				Key: "maintenance_health_error", Kind: "maintenance_error", Severity: NotificationSeverityError,
				EntityType: "keystore", Message: fmt.Sprintf("Periodic health check failed: %v", err),
			})
		} else {
			report.Health = &health
			s.setHealthNotifications(notificationsFromDoctor(health))
			s.clearEphemeralPrefix("maintenance_health_error")
			if !health.OK || len(health.Warnings) > 0 {
				logger.Info("periodic health check completed", "issues", len(health.Issues), "warnings", len(health.Warnings))
			}
		}
	}

	// Automatic CRL refresh (requires unlocked keystore).
	if isDue("crl_refresh") {
		if !s.IsKeystoreUnlocked() {
			logger.Debug("background CRL refresh skipped: keystore is locked")
		} else {
			mark("crl_refresh")
			result, err := s.RegenerateExpiredCRLs(ctx)
			if err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("CRL refresh failed: %v", err))
				s.addEphemeralNotification(Notification{
					Key: "maintenance_crl_refresh_error", Kind: "maintenance_error", Severity: NotificationSeverityError,
					EntityType: "crl", Message: fmt.Sprintf("Periodic CRL refresh failed: %v", err),
				})
			} else {
				report.CRLRefresh = &result
				if result.Failed > 0 {
					s.addEphemeralNotification(Notification{
						Key: "maintenance_crl_refresh_failed", Kind: "maintenance_error", Severity: NotificationSeverityError,
						EntityType: "crl", Message: summarizeBulkFailures("Automatic CRL refresh", result),
					})
				} else {
					s.clearEphemeralPrefix("maintenance_crl_refresh")
				}
				if result.Succeeded > 0 || result.Failed > 0 {
					logger.Info("periodic CRL refresh completed", "regenerated", result.Succeeded, "failed", result.Failed)
				}
			}
		}
	}

	// Opt-in automatic certificate renewal (requires unlocked keystore).
	if isDue("renewal") {
		if !s.IsKeystoreUnlocked() {
			logger.Debug("background certificate renewal skipped: keystore is locked")
		} else {
			mark("renewal")
			result, err := s.RenewExpiringCertificates(ctx, RenewExpiringRequest{})
			if err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("certificate renewal failed: %v", err))
				s.addEphemeralNotification(Notification{
					Key: "maintenance_renewal_error", Kind: "maintenance_error", Severity: NotificationSeverityError,
					EntityType: "certificate", Message: fmt.Sprintf("Automatic certificate renewal failed: %v", err),
				})
			} else {
				report.Renewal = &result
				if result.Failed > 0 {
					s.addEphemeralNotification(Notification{
						Key: "maintenance_renewal_failed", Kind: "maintenance_error", Severity: NotificationSeverityError,
						EntityType: "certificate", Message: summarizeBulkFailures("Automatic certificate renewal", result),
					})
				} else {
					s.clearEphemeralPrefix("maintenance_renewal")
				}
				if result.Succeeded > 0 || result.Failed > 0 {
					logger.Info("periodic certificate renewal completed", "renewed", result.Succeeded, "failed", result.Failed, "skipped", result.Skipped)
				}
			}
		}
	}

	// Opt-in automatic keystore backup (works while locked).
	if isDue("backup") {
		mark("backup")
		info, err := s.BackupNow(ctx, "")
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("automatic backup failed: %v", err))
			s.addEphemeralNotification(Notification{
				Key: "maintenance_backup_error", Kind: "maintenance_error", Severity: NotificationSeverityError,
				EntityType: "keystore", Message: fmt.Sprintf("Automatic keystore backup failed: %v", err),
			})
		} else {
			report.Backup = &info
			s.clearEphemeralPrefix("maintenance_backup_error")
			s.enforceAutoBackupRetention(ctx)
			logger.Info("automatic keystore backup completed", "path", info.Path, "size", info.Size)
		}
	}

	// Notification scan/refresh.
	if isDue("notifications") {
		mark("notifications")
		items, err := s.GetNotifications(ctx)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("notification scan failed: %v", err))
		} else {
			report.Notifications = items
			if len(items) > 0 {
				logger.Info("background notifications available", "count", len(items))
			}
		}
	}

	report.FinishedAt = time.Now().UTC()
	return report
}

func (s *Service) enforceAutoBackupRetention(ctx context.Context) {
	keep, err := s.backgroundInt(ctx, SettingBackgroundAutoBackupKeepCount, 10)
	if err != nil || keep <= 0 {
		return
	}
	backups, err := s.ListBackups(ctx)
	if err != nil || len(backups) <= keep {
		return
	}
	for _, backup := range backups[keep:] {
		if err := s.DeleteBackup(ctx, backup.Path); err != nil {
			logger.Debug("automatic backup retention failed to delete backup", "path", backup.Path, "error", err)
		}
	}
}

func summarizeBulkFailures(prefix string, result BulkResult) string {
	messages := make([]string, 0, 3)
	for _, item := range result.Items {
		if item.Status != BulkStatusFailed {
			continue
		}
		label := item.ID
		if item.Name != "" {
			label = item.Name
		}
		if item.Message != "" {
			messages = append(messages, fmt.Sprintf("%s: %s", label, item.Message))
		} else {
			messages = append(messages, label)
		}
		if len(messages) == 3 {
			break
		}
	}
	detail := strings.Join(messages, "; ")
	if result.Failed > len(messages) {
		detail += fmt.Sprintf("; and %d more", result.Failed-len(messages))
	}
	if detail == "" {
		return fmt.Sprintf("%s failed for %d item(s)", prefix, result.Failed)
	}
	return fmt.Sprintf("%s failed for %d item(s): %s", prefix, result.Failed, detail)
}

func notificationsFromDoctor(report DoctorReport) []Notification {
	out := make([]Notification, 0, len(report.Issues))
	for _, finding := range report.Issues {
		name := finding.Name
		label := finding.Entity
		if finding.EntityID != "" {
			label += " " + finding.EntityID
		}
		if name != "" {
			label += " (" + name + ")"
		}
		out = append(out, Notification{
			Key:        fmt.Sprintf("health:%s:%s:%s", finding.Code, finding.Entity, finding.EntityID),
			Kind:       "health_issue",
			Severity:   NotificationSeverityError,
			EntityType: finding.Entity,
			EntityID:   finding.EntityID,
			Name:       finding.Name,
			Message:    fmt.Sprintf("%s: %s", label, finding.Message),
		})
	}
	return out
}

// GetNotifications returns the current expiry, CRL, pending-CSR, health, and
// maintenance-error notifications. It never requires the keystore to be
// unlocked, and returns an empty list when background notifications are
// disabled.
func (s *Service) GetNotifications(ctx context.Context) ([]Notification, error) {
	if s.backgroundJobInterval(ctx, "notifications") <= 0 {
		return []Notification{}, nil
	}
	items, err := s.computePersistentNotifications(ctx)
	if err != nil {
		return nil, err
	}
	s.notifyMu.Lock()
	items = append(items, s.healthNotifications...)
	items = append(items, s.ephemeralNotify...)
	s.notifyMu.Unlock()
	return mergeNotifications(items), nil
}

func (s *Service) computePersistentNotifications(ctx context.Context) ([]Notification, error) {
	items := make([]Notification, 0)

	warningDays, err := s.backgroundInt(ctx, SettingExpiryWarningDays, 7)
	if err != nil {
		return nil, err
	}
	if warningDays > 0 {
		expiring, err := s.ListExpiringCertificates(ctx, time.Duration(warningDays)*24*time.Hour)
		if err != nil {
			return nil, err
		}
		for _, cert := range expiring {
			days := time.Until(cert.NotAfter).Hours() / 24
			items = append(items, Notification{
				Key:        "certificate_expiring:" + cert.ID,
				Kind:       "certificate_expiring",
				Severity:   NotificationSeverityWarning,
				EntityType: "certificate",
				EntityID:   cert.ID,
				Name:       cert.CommonName,
				Message:    fmt.Sprintf("Certificate %s (%s) expires on %s (%.1f days remaining)", cert.CommonName, cert.ID, cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), days),
			})
		}
	}

	expiredCRLs, err := s.ListExpiredCRLs(ctx)
	if err != nil {
		return nil, err
	}
	for _, crl := range expiredCRLs {
		items = append(items, Notification{
			Key:        "crl_expired:" + crl.ID,
			Kind:       "crl_expired",
			Severity:   NotificationSeverityWarning,
			EntityType: "crl",
			EntityID:   crl.ID,
			Name:       crl.Name,
			Message:    fmt.Sprintf("CRL %s (%s) expired on %s", crl.Name, crl.ID, crl.NextUpdate.UTC().Format("2006-01-02 15:04 UTC")),
		})
	}

	pendingAgeDays, err := s.backgroundInt(ctx, SettingPendingCSRAgeDays, 7)
	if err != nil {
		return nil, err
	}
	if pendingAgeDays > 0 {
		cutoff := time.Now().Add(-time.Duration(pendingAgeDays) * 24 * time.Hour)
		page, err := s.QueryCSRs(ctx, ListCSRsRequest{Status: "PENDING"})
		if err != nil {
			return nil, err
		}
		for _, csr := range page.Items {
			if !csr.CreatedAt.Before(cutoff) {
				continue
			}
			age := int(time.Since(csr.CreatedAt).Hours() / 24)
			items = append(items, Notification{
				Key:        "csr_pending:" + csr.ID,
				Kind:       "csr_pending",
				Severity:   NotificationSeverityWarning,
				EntityType: "csr",
				EntityID:   csr.ID,
				Name:       csr.CommonName,
				Message:    fmt.Sprintf("CSR %s (%s) has been pending for %d days", csr.CommonName, csr.ID, age),
			})
		}
	}
	return items, nil
}

func mergeNotifications(items []Notification) []Notification {
	byKey := make(map[string]Notification, len(items))
	for _, item := range items {
		if item.Key == "" {
			item.Key = item.Kind + ":" + item.EntityType + ":" + item.EntityID + ":" + item.Message
		}
		byKey[item.Key] = item
	}
	out := make([]Notification, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	severityRank := map[string]int{NotificationSeverityError: 0, NotificationSeverityWarning: 1, NotificationSeverityInfo: 2}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank[out[i].Severity], severityRank[out[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (s *Service) setHealthNotifications(items []Notification) {
	s.notifyMu.Lock()
	s.healthNotifications = append([]Notification(nil), items...)
	s.notifyMu.Unlock()
}

func (s *Service) addEphemeralNotification(item Notification) {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	for i := range s.ephemeralNotify {
		if s.ephemeralNotify[i].Key == item.Key {
			s.ephemeralNotify[i] = item
			return
		}
	}
	s.ephemeralNotify = append(s.ephemeralNotify, item)
	if len(s.ephemeralNotify) > 50 {
		s.ephemeralNotify = s.ephemeralNotify[len(s.ephemeralNotify)-50:]
	}
}

func (s *Service) clearEphemeralPrefix(prefix string) {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	kept := s.ephemeralNotify[:0]
	for _, item := range s.ephemeralNotify {
		if strings.HasPrefix(item.Key, prefix) {
			continue
		}
		kept = append(kept, item)
	}
	s.ephemeralNotify = kept
}

func (s *Service) backgroundInt(ctx context.Context, key string, fallback int) (int, error) {
	raw, err := s.GetSetting(ctx, key)
	if err != nil {
		return 0, err
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || parsed < 0 {
		return fallback, nil
	}
	return parsed, nil
}

func (s *Service) backgroundDuration(ctx context.Context, key string, fallback int, unit time.Duration) time.Duration {
	raw, err := s.GetSetting(ctx, key)
	if err != nil {
		return time.Duration(fallback) * unit
	}
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 0 {
		value = fallback
	}
	return time.Duration(value) * unit
}

func (s *Service) backgroundJobInterval(ctx context.Context, job string) time.Duration {
	switch job {
	case "crl_refresh":
		return s.backgroundDuration(ctx, SettingBackgroundCRLRefreshMinutes, 60, time.Minute)
	case "renewal":
		return s.backgroundDuration(ctx, SettingBackgroundRenewalMinutes, 0, time.Minute)
	case "notifications":
		return s.backgroundDuration(ctx, SettingBackgroundNotificationsMinutes, 15, time.Minute)
	case "backup":
		return s.backgroundDuration(ctx, SettingBackgroundBackupMinutes, 0, time.Minute)
	case "health_check":
		return s.backgroundDuration(ctx, SettingBackgroundHealthCheckMinutes, 360, time.Minute)
	default:
		return time.Minute
	}
}
