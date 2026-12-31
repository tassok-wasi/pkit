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
	"crypto/x509"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/guiconfig"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
)

// GUIService is the Wails-facing adapter around Service. It exposes only
// GUI-safe DTO methods plus explicitly privileged export methods, and never
// promotes raw Service methods that return sqlc rows or private-key material.
type GUIService struct {
	svc          atomic.Pointer[Service]
	activityMu   sync.Mutex
	lastActivity time.Time

	switchMu      sync.Mutex
	configPath    string
	defaultDBPath string
	dbMu          sync.Mutex
	dbs           []*sql.DB
}

// GUIOptions configures GUI-only database selection behavior.
type GUIOptions struct {
	ConfigPath    string
	DefaultDBPath string
}

// NewGUIService wraps a Service for GUI bindings.
func NewGUIService(svc *Service) *GUIService {
	return NewGUIServiceWithOptions(svc, GUIOptions{})
}

// NewGUIServiceWithOptions wraps a Service and configures GUI database
// selection persistence and the reset-to-default path.
func NewGUIServiceWithOptions(svc *Service, opts GUIOptions) *GUIService {
	g := &GUIService{
		configPath:    opts.ConfigPath,
		defaultDBPath: opts.DefaultDBPath,
		lastActivity:  time.Now(),
	}
	if g.configPath == "" {
		if path, err := guiconfig.DefaultPath(); err == nil {
			g.configPath = path
		}
	}
	if g.defaultDBPath == "" {
		if path, err := svc.keystoreDBPath(); err == nil {
			g.defaultDBPath = path
		}
	}
	g.svc.Store(svc)
	g.dbs = []*sql.DB{svc.db}
	return g
}

func (g *GUIService) service() *Service {
	return g.svc.Load()
}

func (g *GUIService) touchActivity() {
	g.activityMu.Lock()
	g.lastActivity = time.Now()
	g.activityMu.Unlock()
}

// TouchActivity records recent user interaction for the idle auto-lock timer.
func (g *GUIService) TouchActivity() {
	g.touchActivity()
}

// IsKeystoreUnlocked reports whether the keystore currently has an active DEK.
func (g *GUIService) IsKeystoreUnlocked() bool {
	return g.service().IsKeystoreUnlocked()
}

// SetAuditContext configures audit actor/source attribution for GUI actions.
func (g *GUIService) SetAuditContext(source AuditSource, actor string) {
	g.service().SetAuditContext(source, actor)
}

// AuditCatalog returns the fixed audit event/entity/source vocabulary.
func (g *GUIService) AuditCatalog() AuditCatalog {
	return AuditCatalogValues()
}

// GetNotifications returns current expiry, CRL, pending-CSR, health, and
// maintenance notifications for GUI display.
func (g *GUIService) GetNotifications(ctx context.Context) ([]Notification, error) {
	return g.service().GetNotifications(ctx)
}

// Keystore lifecycle and backups.

func (g *GUIService) IsKeystoreInitialized(ctx context.Context) (bool, error) {
	return g.service().IsKeystoreInitialized(ctx)
}

func (g *GUIService) InitializeKeystore(ctx context.Context, password string) error {
	if err := g.service().InitializeKeystore(ctx, password); err != nil {
		return err
	}
	g.touchActivity()
	return nil
}

func (g *GUIService) UnlockKeystore(ctx context.Context, password string) error {
	if err := g.service().UnlockKeystore(ctx, password); err != nil {
		return err
	}
	g.touchActivity()
	return nil
}

func (g *GUIService) LockKeystore() {
	g.service().LockKeystore()
}

func (g *GUIService) ChangeKeystorePassword(ctx context.Context, oldPassword, newPassword string) error {
	return g.service().ChangeKeystorePassword(ctx, oldPassword, newPassword)
}

func (g *GUIService) KeystoreInfo(ctx context.Context) (KeystoreInfo, error) {
	return g.service().KeystoreInfo(ctx)
}

func (g *GUIService) BackupNow(ctx context.Context, destPath string) (store.BackupInfo, error) {
	return g.service().BackupNow(ctx, destPath)
}

func (g *GUIService) ListBackups(ctx context.Context) ([]store.BackupInfo, error) {
	return g.service().ListBackups(ctx)
}

func (g *GUIService) DeleteBackup(ctx context.Context, backupPath string) error {
	return g.service().DeleteBackup(ctx, backupPath)
}

func (g *GUIService) DeleteBackups(ctx context.Context, backupPaths []string) error {
	return g.service().DeleteBackups(ctx, backupPaths)
}

func (g *GUIService) DeleteAllBackups(ctx context.Context) error {
	return g.service().DeleteAllBackups(ctx)
}

func (g *GUIService) CheckIntegrity(ctx context.Context) error {
	return g.service().CheckIntegrity(ctx)
}

func (g *GUIService) RestoreBackup(ctx context.Context, backupPath string) (RestoreResult, error) {
	return g.service().RestoreBackup(ctx, backupPath)
}

// Keys.

func (g *GUIService) ListKeys(ctx context.Context, req ListKeysRequest) ([]KeySummary, error) {
	return g.service().ListKeys(ctx, req)
}

func (g *GUIService) QueryKeys(ctx context.Context, req ListKeysRequest) (KeyPage, error) {
	return g.service().QueryKeys(ctx, req)
}

func (g *GUIService) GenerateKeyDetail(ctx context.Context, req GenerateKeyRequest) (KeyDetail, error) {
	return g.service().GenerateKeyDetail(ctx, req)
}

func (g *GUIService) ImportKeyDetail(ctx context.Context, req ImportKeyRequest) (KeyDetail, error) {
	return g.service().ImportKeyDetail(ctx, req)
}

func (g *GUIService) BulkDeleteKeys(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkDeleteKeys(ctx, req)
}

func (g *GUIService) GetKeyDetail(ctx context.Context, id string) (KeyDetail, error) {
	return g.service().GetKeyDetail(ctx, id)
}

func (g *GUIService) UpdateKeyStatus(ctx context.Context, id, status string) (KeyDetail, error) {
	return g.service().UpdateKeyStatus(ctx, id, status)
}

func (g *GUIService) VerifyKey(ctx context.Context, id string) error {
	return g.service().VerifyKey(ctx, id)
}

func (g *GUIService) RenameKey(ctx context.Context, id, name string) error {
	return g.service().RenameKey(ctx, id, name)
}

func (g *GUIService) DeleteKey(ctx context.Context, id string) error {
	return g.service().DeleteKey(ctx, id)
}

// ReadKey is a privileged operation returning decrypted private-key PEM. It
// should only be called after explicit user intent.
func (g *GUIService) ReadKey(ctx context.Context, id string) (string, string, error) {
	return g.service().ReadKey(ctx, id)
}

// RenderKey is a privileged export operation and should only be called after
// explicit user intent.
func (g *GUIService) RenderKey(ctx context.Context, req ExportKeyRequest) (export.Artifact, export.Artifact, error) {
	return g.service().RenderKey(ctx, req)
}

// Certificates.

func (g *GUIService) ListCertificates(ctx context.Context, req ListCertificatesRequest) ([]CertificateSummary, error) {
	return g.service().ListCertificates(ctx, req)
}

func (g *GUIService) QueryCertificates(ctx context.Context, req ListCertificatesRequest) (CertificatePage, error) {
	return g.service().QueryCertificates(ctx, req)
}

func (g *GUIService) GetCertificateDetail(ctx context.Context, id string) (CertificateDetail, error) {
	return g.service().GetCertificateDetail(ctx, id)
}

func (g *GUIService) GetCertificateSerialNumber(ctx context.Context, id string) (string, error) {
	return g.service().GetCertificateSerialNumber(ctx, id)
}

func (g *GUIService) IssueCertificateDetail(ctx context.Context, req IssueRequest) (CertificateDetail, error) {
	return g.service().IssueCertificateDetail(ctx, req)
}

func (g *GUIService) ImportCertificateDetail(ctx context.Context, req ImportCertificateRequest) (CertificateDetail, error) {
	return g.service().ImportCertificateDetail(ctx, req)
}

func (g *GUIService) BulkRevokeCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkRevokeCertificates(ctx, req)
}

func (g *GUIService) BulkDeleteCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkDeleteCertificates(ctx, req)
}

func (g *GUIService) BulkRenewCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkRenewCertificates(ctx, req)
}

func (g *GUIService) RenewExpiringCertificates(ctx context.Context, req RenewExpiringRequest) (BulkResult, error) {
	return g.service().RenewExpiringCertificates(ctx, req)
}

func (g *GUIService) RotateCertificateDetail(ctx context.Context, req RotateRequest) (CertificateDetail, error) {
	return g.service().RotateCertificateDetail(ctx, req)
}

func (g *GUIService) RenewCertificate(ctx context.Context, req RenewCertificateRequest) (CertificateDetail, error) {
	return g.service().RenewCertificate(ctx, req)
}

func (g *GUIService) RevokeCertificate(ctx context.Context, id, reason string) error {
	return g.service().RevokeCertificate(ctx, id, reason)
}

func (g *GUIService) DeleteCertificate(ctx context.Context, id string) error {
	return g.service().DeleteCertificate(ctx, id)
}

func (g *GUIService) VerifyCertificateChain(ctx context.Context, id string) ([]*x509.Certificate, error) {
	return g.service().VerifyCertificateChain(ctx, id)
}

func (g *GUIService) ValidateCertificate(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.service().ValidateCertificate(ctx, id)
}

func (g *GUIService) DiffCertificates(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.service().DiffCertificates(ctx, id1, id2)
}

// RenderCertificate, RenderCertificateChain, and RenderCertificateBundle are
// privileged export operations and should only be called after explicit user
// intent.
func (g *GUIService) RenderCertificate(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.service().RenderCertificate(ctx, req)
}

func (g *GUIService) RenderCertificateChain(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.service().RenderCertificateChain(ctx, req)
}

func (g *GUIService) RenderCertificateBundle(ctx context.Context, req ExportBundleRequest) (export.Artifact, error) {
	return g.service().RenderCertificateBundle(ctx, req)
}

// CSRs.

func (g *GUIService) ListCSRs(ctx context.Context, req ListCSRsRequest) ([]CSRSummary, error) {
	return g.service().ListCSRs(ctx, req)
}

func (g *GUIService) QueryCSRs(ctx context.Context, req ListCSRsRequest) (CSRPage, error) {
	return g.service().QueryCSRs(ctx, req)
}

func (g *GUIService) GetCSRDetail(ctx context.Context, id string) (CSRDetail, error) {
	return g.service().GetCSRDetail(ctx, id)
}

func (g *GUIService) GenerateCSRDetail(ctx context.Context, req GenerateCSRRequest) (CSRDetail, error) {
	return g.service().GenerateCSRDetail(ctx, req)
}

func (g *GUIService) ImportCSRDetail(ctx context.Context, csrPEM string) (CSRDetail, error) {
	return g.service().ImportCSRDetail(ctx, csrPEM)
}

func (g *GUIService) BulkRejectCSRs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkRejectCSRs(ctx, req)
}

func (g *GUIService) SignCSRDetail(ctx context.Context, req SignCSRRequest) (CertificateDetail, error) {
	return g.service().SignCSRDetail(ctx, req)
}

func (g *GUIService) VerifyCSR(ctx context.Context, id string) (CSRVerifyResult, error) {
	return g.service().VerifyCSR(ctx, id)
}

func (g *GUIService) ValidateCSR(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.service().ValidateCSR(ctx, id)
}

func (g *GUIService) DiffCSRs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.service().DiffCSRs(ctx, id1, id2)
}

func (g *GUIService) RejectCSR(ctx context.Context, id, reason string) error {
	return g.service().RejectCSR(ctx, id, reason)
}

func (g *GUIService) RenderCSR(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.service().RenderCSR(ctx, req)
}

// CRLs.

func (g *GUIService) ListCRLSummaries(ctx context.Context, req ListCRLsRequest) ([]CRLSummary, error) {
	return g.service().ListCRLSummaries(ctx, req)
}

func (g *GUIService) QueryCRLs(ctx context.Context, req ListCRLsRequest) (CRLPage, error) {
	return g.service().QueryCRLs(ctx, req)
}

func (g *GUIService) GetCRLDetail(ctx context.Context, id string) (CRLDetail, error) {
	return g.service().GetCRLDetail(ctx, id)
}

func (g *GUIService) GenerateCRLDetail(ctx context.Context, req GenerateCRLRequest) (CRLDetail, error) {
	return g.service().GenerateCRLDetail(ctx, req)
}

func (g *GUIService) ImportCRLDetail(ctx context.Context, req ImportCRLRequest) (CRLDetail, error) {
	return g.service().ImportCRLDetail(ctx, req)
}

func (g *GUIService) RegenerateExpiredCRLs(ctx context.Context) (BulkResult, error) {
	return g.service().RegenerateExpiredCRLs(ctx)
}

func (g *GUIService) DeleteCRL(ctx context.Context, id string) error {
	return g.service().DeleteCRL(ctx, id)
}

func (g *GUIService) BulkDeleteCRLs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkDeleteCRLs(ctx, req)
}

func (g *GUIService) VerifyCRL(ctx context.Context, id string) (*x509.RevocationList, error) {
	return g.service().VerifyCRL(ctx, id)
}

func (g *GUIService) ValidateCRL(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.service().ValidateCRL(ctx, id)
}

func (g *GUIService) DiffCRLs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.service().DiffCRLs(ctx, id1, id2)
}

func (g *GUIService) RenderCRL(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.service().RenderCRL(ctx, req)
}

func (g *GUIService) ListExpiredCRLs(ctx context.Context) ([]CRLSummary, error) {
	return g.service().ListExpiredCRLs(ctx)
}

// Templates.

func (g *GUIService) CreateCertificateTemplateDetail(ctx context.Context, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	return g.service().CreateCertificateTemplateDetail(ctx, req)
}

func (g *GUIService) UpdateCertificateTemplateDetail(ctx context.Context, id string, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	return g.service().UpdateCertificateTemplateDetail(ctx, id, req)
}

func (g *GUIService) GetCertificateTemplateDetail(ctx context.Context, id string) (CertificateTemplateDetail, error) {
	return g.service().GetCertificateTemplateDetail(ctx, id)
}

func (g *GUIService) ListCertificateTemplateDetails(ctx context.Context) ([]CertificateTemplateDetail, error) {
	return g.service().ListCertificateTemplateDetails(ctx)
}

func (g *GUIService) DeleteCertificateTemplate(ctx context.Context, id string) error {
	return g.service().DeleteCertificateTemplate(ctx, id)
}

func (g *GUIService) BulkDeleteCertificateTemplates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.service().BulkDeleteCertificateTemplates(ctx, req)
}

// Settings.

func (g *GUIService) GetSetting(ctx context.Context, key string) (string, error) {
	return g.service().GetSetting(ctx, key)
}

func (g *GUIService) GetSettingDetail(ctx context.Context, key string) (SettingDetail, error) {
	return g.service().GetSettingDetail(ctx, key)
}

func (g *GUIService) SetSettingDetail(ctx context.Context, key, value string) (SettingDetail, error) {
	return g.service().SetSettingDetail(ctx, key, value)
}

func (g *GUIService) ListSettingDetails(ctx context.Context) ([]SettingDetail, error) {
	return g.service().ListSettingDetails(ctx)
}

func (g *GUIService) DeleteSetting(ctx context.Context, key string) error {
	return g.service().DeleteSetting(ctx, key)
}

func (g *GUIService) SettingDefinitions() []SettingDefinition {
	return SettingDefinitions()
}

// Audit and scheduling.

func (g *GUIService) QueryAuditEvents(ctx context.Context, filter AuditEventFilter) (AuditEventPage, error) {
	return g.service().QueryAuditEvents(ctx, filter)
}

func (g *GUIService) ListAuditEventDetails(ctx context.Context, limit, offset int) ([]AuditEventDetail, error) {
	return g.service().ListAuditEventDetails(ctx, limit, offset)
}

func (g *GUIService) PruneAuditEvents(ctx context.Context, req AuditRetentionRequest) (int64, error) {
	return g.service().PruneAuditEvents(ctx, req)
}

func (g *GUIService) VerifyAuditChain(ctx context.Context) (AuditChainResult, error) {
	return g.service().VerifyAuditChain(ctx)
}

// ExportAuditEvents is a privileged export operation and should only be called
// after explicit user intent.
func (g *GUIService) ExportAuditEvents(ctx context.Context, filter AuditEventFilter, format string) (export.Artifact, error) {
	return g.service().ExportAuditEvents(ctx, filter, format)
}

// ExportAuditEventsToFile renders audit events and writes the artifact to path,
// recording the export only after the file has been written successfully.
func (g *GUIService) ExportAuditEventsToFile(ctx context.Context, filter AuditEventFilter, format, path string) error {
	artifact, err := g.service().ExportAuditEvents(ctx, filter, format)
	if err != nil {
		return err
	}
	if err := export.Write(path, artifact); err != nil {
		return err
	}
	g.service().RecordExport(ctx, AuditEntityAudit, "", artifact.Format)
	return nil
}

func (g *GUIService) RecordExport(ctx context.Context, entityType AuditEntityType, entityID, format string) {
	g.service().RecordExport(ctx, entityType, entityID, format)
}

// WriteExportArtifact writes a rendered export artifact to a user-chosen path
// and records the export only after the write succeeds.
func (g *GUIService) WriteExportArtifact(ctx context.Context, entityType AuditEntityType, entityID, path string, artifact export.Artifact) error {
	if err := export.Write(path, artifact); err != nil {
		return err
	}
	g.service().RecordExport(ctx, entityType, entityID, artifact.Format)
	return nil
}

func (g *GUIService) ListExpiringCertificates(ctx context.Context, within time.Duration) ([]CertificateSummary, error) {
	return g.service().ListExpiringCertificates(ctx, within)
}
