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
	"sync"
	"time"

	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
)

// GUIService is the Wails-facing adapter around Service. It exposes only
// GUI-safe DTO methods plus explicitly privileged export methods, and never
// promotes raw Service methods that return sqlc rows or private-key material.
type GUIService struct {
	svc          *Service
	activityMu   sync.Mutex
	lastActivity time.Time
}

// NewGUIService wraps a Service for GUI bindings.
func NewGUIService(svc *Service) *GUIService {
	return &GUIService{svc: svc, lastActivity: time.Now()}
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
	return g.svc.IsKeystoreUnlocked()
}

// SetAuditContext configures audit actor/source attribution for GUI actions.
func (g *GUIService) SetAuditContext(source AuditSource, actor string) {
	g.svc.SetAuditContext(source, actor)
}

// AuditCatalog returns the fixed audit event/entity/source vocabulary.
func (g *GUIService) AuditCatalog() AuditCatalog {
	return AuditCatalogValues()
}

// GetNotifications returns current expiry, CRL, pending-CSR, health, and
// maintenance notifications for GUI display.
func (g *GUIService) GetNotifications(ctx context.Context) ([]Notification, error) {
	return g.svc.GetNotifications(ctx)
}

// Keystore lifecycle and backups.

func (g *GUIService) IsKeystoreInitialized(ctx context.Context) (bool, error) {
	return g.svc.IsKeystoreInitialized(ctx)
}

func (g *GUIService) InitializeKeystore(ctx context.Context, password string) error {
	if err := g.svc.InitializeKeystore(ctx, password); err != nil {
		return err
	}
	g.touchActivity()
	return nil
}

func (g *GUIService) UnlockKeystore(ctx context.Context, password string) error {
	if err := g.svc.UnlockKeystore(ctx, password); err != nil {
		return err
	}
	g.touchActivity()
	return nil
}

func (g *GUIService) LockKeystore() {
	g.svc.LockKeystore()
}

func (g *GUIService) ChangeKeystorePassword(ctx context.Context, oldPassword, newPassword string) error {
	return g.svc.ChangeKeystorePassword(ctx, oldPassword, newPassword)
}

func (g *GUIService) KeystoreInfo(ctx context.Context) (KeystoreInfo, error) {
	return g.svc.KeystoreInfo(ctx)
}

func (g *GUIService) BackupNow(ctx context.Context, destPath string) (store.BackupInfo, error) {
	return g.svc.BackupNow(ctx, destPath)
}

func (g *GUIService) ListBackups(ctx context.Context) ([]store.BackupInfo, error) {
	return g.svc.ListBackups(ctx)
}

func (g *GUIService) DeleteBackup(ctx context.Context, backupPath string) error {
	return g.svc.DeleteBackup(ctx, backupPath)
}

func (g *GUIService) DeleteBackups(ctx context.Context, backupPaths []string) error {
	return g.svc.DeleteBackups(ctx, backupPaths)
}

func (g *GUIService) DeleteAllBackups(ctx context.Context) error {
	return g.svc.DeleteAllBackups(ctx)
}

func (g *GUIService) CheckIntegrity(ctx context.Context) error {
	return g.svc.CheckIntegrity(ctx)
}

func (g *GUIService) RestoreBackup(ctx context.Context, backupPath string) (RestoreResult, error) {
	return g.svc.RestoreBackup(ctx, backupPath)
}

// Keys.

func (g *GUIService) ListKeys(ctx context.Context, req ListKeysRequest) ([]KeySummary, error) {
	return g.svc.ListKeys(ctx, req)
}

func (g *GUIService) QueryKeys(ctx context.Context, req ListKeysRequest) (KeyPage, error) {
	return g.svc.QueryKeys(ctx, req)
}

func (g *GUIService) GenerateKeyDetail(ctx context.Context, req GenerateKeyRequest) (KeyDetail, error) {
	return g.svc.GenerateKeyDetail(ctx, req)
}

func (g *GUIService) ImportKeyDetail(ctx context.Context, req ImportKeyRequest) (KeyDetail, error) {
	return g.svc.ImportKeyDetail(ctx, req)
}

func (g *GUIService) BulkDeleteKeys(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkDeleteKeys(ctx, req)
}

func (g *GUIService) GetKeyDetail(ctx context.Context, id string) (KeyDetail, error) {
	return g.svc.GetKeyDetail(ctx, id)
}

func (g *GUIService) UpdateKeyStatus(ctx context.Context, id, status string) (KeyDetail, error) {
	return g.svc.UpdateKeyStatus(ctx, id, status)
}

func (g *GUIService) VerifyKey(ctx context.Context, id string) error {
	return g.svc.VerifyKey(ctx, id)
}

func (g *GUIService) RenameKey(ctx context.Context, id, name string) error {
	return g.svc.RenameKey(ctx, id, name)
}

func (g *GUIService) DeleteKey(ctx context.Context, id string) error {
	return g.svc.DeleteKey(ctx, id)
}

// ReadKey is a privileged operation returning decrypted private-key PEM. It
// should only be called after explicit user intent.
func (g *GUIService) ReadKey(ctx context.Context, id string) (string, string, error) {
	return g.svc.ReadKey(ctx, id)
}

// RenderKey is a privileged export operation and should only be called after
// explicit user intent.
func (g *GUIService) RenderKey(ctx context.Context, req ExportKeyRequest) (export.Artifact, export.Artifact, error) {
	return g.svc.RenderKey(ctx, req)
}

// Certificates.

func (g *GUIService) ListCertificates(ctx context.Context, req ListCertificatesRequest) ([]CertificateSummary, error) {
	return g.svc.ListCertificates(ctx, req)
}

func (g *GUIService) QueryCertificates(ctx context.Context, req ListCertificatesRequest) (CertificatePage, error) {
	return g.svc.QueryCertificates(ctx, req)
}

func (g *GUIService) GetCertificateDetail(ctx context.Context, id string) (CertificateDetail, error) {
	return g.svc.GetCertificateDetail(ctx, id)
}

func (g *GUIService) GetCertificateSerialNumber(ctx context.Context, id string) (string, error) {
	return g.svc.GetCertificateSerialNumber(ctx, id)
}

func (g *GUIService) IssueCertificateDetail(ctx context.Context, req IssueRequest) (CertificateDetail, error) {
	return g.svc.IssueCertificateDetail(ctx, req)
}

func (g *GUIService) ImportCertificateDetail(ctx context.Context, req ImportCertificateRequest) (CertificateDetail, error) {
	return g.svc.ImportCertificateDetail(ctx, req)
}

func (g *GUIService) BulkRevokeCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkRevokeCertificates(ctx, req)
}

func (g *GUIService) BulkDeleteCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkDeleteCertificates(ctx, req)
}

func (g *GUIService) BulkRenewCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkRenewCertificates(ctx, req)
}

func (g *GUIService) RenewExpiringCertificates(ctx context.Context, req RenewExpiringRequest) (BulkResult, error) {
	return g.svc.RenewExpiringCertificates(ctx, req)
}

func (g *GUIService) RotateCertificateDetail(ctx context.Context, req RotateRequest) (CertificateDetail, error) {
	return g.svc.RotateCertificateDetail(ctx, req)
}

func (g *GUIService) RenewCertificate(ctx context.Context, req RenewCertificateRequest) (CertificateDetail, error) {
	return g.svc.RenewCertificate(ctx, req)
}

func (g *GUIService) RevokeCertificate(ctx context.Context, id, reason string) error {
	return g.svc.RevokeCertificate(ctx, id, reason)
}

func (g *GUIService) DeleteCertificate(ctx context.Context, id string) error {
	return g.svc.DeleteCertificate(ctx, id)
}

func (g *GUIService) VerifyCertificateChain(ctx context.Context, id string) ([]*x509.Certificate, error) {
	return g.svc.VerifyCertificateChain(ctx, id)
}

func (g *GUIService) ValidateCertificate(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.svc.ValidateCertificate(ctx, id)
}

func (g *GUIService) DiffCertificates(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.svc.DiffCertificates(ctx, id1, id2)
}

// RenderCertificate, RenderCertificateChain, and RenderCertificateBundle are
// privileged export operations and should only be called after explicit user
// intent.
func (g *GUIService) RenderCertificate(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.svc.RenderCertificate(ctx, req)
}

func (g *GUIService) RenderCertificateChain(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.svc.RenderCertificateChain(ctx, req)
}

func (g *GUIService) RenderCertificateBundle(ctx context.Context, req ExportBundleRequest) (export.Artifact, error) {
	return g.svc.RenderCertificateBundle(ctx, req)
}

// CSRs.

func (g *GUIService) ListCSRs(ctx context.Context, req ListCSRsRequest) ([]CSRSummary, error) {
	return g.svc.ListCSRs(ctx, req)
}

func (g *GUIService) QueryCSRs(ctx context.Context, req ListCSRsRequest) (CSRPage, error) {
	return g.svc.QueryCSRs(ctx, req)
}

func (g *GUIService) GetCSRDetail(ctx context.Context, id string) (CSRDetail, error) {
	return g.svc.GetCSRDetail(ctx, id)
}

func (g *GUIService) GenerateCSRDetail(ctx context.Context, req GenerateCSRRequest) (CSRDetail, error) {
	return g.svc.GenerateCSRDetail(ctx, req)
}

func (g *GUIService) ImportCSRDetail(ctx context.Context, csrPEM string) (CSRDetail, error) {
	return g.svc.ImportCSRDetail(ctx, csrPEM)
}

func (g *GUIService) BulkRejectCSRs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkRejectCSRs(ctx, req)
}

func (g *GUIService) SignCSRDetail(ctx context.Context, req SignCSRRequest) (CertificateDetail, error) {
	return g.svc.SignCSRDetail(ctx, req)
}

func (g *GUIService) VerifyCSR(ctx context.Context, id string) (CSRVerifyResult, error) {
	return g.svc.VerifyCSR(ctx, id)
}

func (g *GUIService) ValidateCSR(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.svc.ValidateCSR(ctx, id)
}

func (g *GUIService) DiffCSRs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.svc.DiffCSRs(ctx, id1, id2)
}

func (g *GUIService) RejectCSR(ctx context.Context, id, reason string) error {
	return g.svc.RejectCSR(ctx, id, reason)
}

func (g *GUIService) RenderCSR(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.svc.RenderCSR(ctx, req)
}

// CRLs.

func (g *GUIService) ListCRLSummaries(ctx context.Context, req ListCRLsRequest) ([]CRLSummary, error) {
	return g.svc.ListCRLSummaries(ctx, req)
}

func (g *GUIService) QueryCRLs(ctx context.Context, req ListCRLsRequest) (CRLPage, error) {
	return g.svc.QueryCRLs(ctx, req)
}

func (g *GUIService) GetCRLDetail(ctx context.Context, id string) (CRLDetail, error) {
	return g.svc.GetCRLDetail(ctx, id)
}

func (g *GUIService) GenerateCRLDetail(ctx context.Context, req GenerateCRLRequest) (CRLDetail, error) {
	return g.svc.GenerateCRLDetail(ctx, req)
}

func (g *GUIService) ImportCRLDetail(ctx context.Context, req ImportCRLRequest) (CRLDetail, error) {
	return g.svc.ImportCRLDetail(ctx, req)
}

func (g *GUIService) RegenerateExpiredCRLs(ctx context.Context) (BulkResult, error) {
	return g.svc.RegenerateExpiredCRLs(ctx)
}

func (g *GUIService) DeleteCRL(ctx context.Context, id string) error {
	return g.svc.DeleteCRL(ctx, id)
}

func (g *GUIService) BulkDeleteCRLs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkDeleteCRLs(ctx, req)
}

func (g *GUIService) VerifyCRL(ctx context.Context, id string) (*x509.RevocationList, error) {
	return g.svc.VerifyCRL(ctx, id)
}

func (g *GUIService) ValidateCRL(ctx context.Context, id string) (pki.ValidationResult, error) {
	return g.svc.ValidateCRL(ctx, id)
}

func (g *GUIService) DiffCRLs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	return g.svc.DiffCRLs(ctx, id1, id2)
}

func (g *GUIService) RenderCRL(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	return g.svc.RenderCRL(ctx, req)
}

func (g *GUIService) ListExpiredCRLs(ctx context.Context) ([]CRLSummary, error) {
	return g.svc.ListExpiredCRLs(ctx)
}

// Templates.

func (g *GUIService) CreateCertificateTemplateDetail(ctx context.Context, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	return g.svc.CreateCertificateTemplateDetail(ctx, req)
}

func (g *GUIService) UpdateCertificateTemplateDetail(ctx context.Context, id string, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	return g.svc.UpdateCertificateTemplateDetail(ctx, id, req)
}

func (g *GUIService) GetCertificateTemplateDetail(ctx context.Context, id string) (CertificateTemplateDetail, error) {
	return g.svc.GetCertificateTemplateDetail(ctx, id)
}

func (g *GUIService) ListCertificateTemplateDetails(ctx context.Context) ([]CertificateTemplateDetail, error) {
	return g.svc.ListCertificateTemplateDetails(ctx)
}

func (g *GUIService) DeleteCertificateTemplate(ctx context.Context, id string) error {
	return g.svc.DeleteCertificateTemplate(ctx, id)
}

func (g *GUIService) BulkDeleteCertificateTemplates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	return g.svc.BulkDeleteCertificateTemplates(ctx, req)
}

// Settings.

func (g *GUIService) GetSetting(ctx context.Context, key string) (string, error) {
	return g.svc.GetSetting(ctx, key)
}

func (g *GUIService) GetSettingDetail(ctx context.Context, key string) (SettingDetail, error) {
	return g.svc.GetSettingDetail(ctx, key)
}

func (g *GUIService) SetSettingDetail(ctx context.Context, key, value string) (SettingDetail, error) {
	return g.svc.SetSettingDetail(ctx, key, value)
}

func (g *GUIService) ListSettingDetails(ctx context.Context) ([]SettingDetail, error) {
	return g.svc.ListSettingDetails(ctx)
}

func (g *GUIService) DeleteSetting(ctx context.Context, key string) error {
	return g.svc.DeleteSetting(ctx, key)
}

func (g *GUIService) SettingDefinitions() []SettingDefinition {
	return SettingDefinitions()
}

// Audit and scheduling.

func (g *GUIService) QueryAuditEvents(ctx context.Context, filter AuditEventFilter) (AuditEventPage, error) {
	return g.svc.QueryAuditEvents(ctx, filter)
}

func (g *GUIService) ListAuditEventDetails(ctx context.Context, limit, offset int) ([]AuditEventDetail, error) {
	return g.svc.ListAuditEventDetails(ctx, limit, offset)
}

func (g *GUIService) PruneAuditEvents(ctx context.Context, req AuditRetentionRequest) (int64, error) {
	return g.svc.PruneAuditEvents(ctx, req)
}

func (g *GUIService) VerifyAuditChain(ctx context.Context) (AuditChainResult, error) {
	return g.svc.VerifyAuditChain(ctx)
}

// ExportAuditEvents is a privileged export operation and should only be called
// after explicit user intent.
func (g *GUIService) ExportAuditEvents(ctx context.Context, filter AuditEventFilter, format string) (export.Artifact, error) {
	return g.svc.ExportAuditEvents(ctx, filter, format)
}

// ExportAuditEventsToFile renders audit events and writes the artifact to path,
// recording the export only after the file has been written successfully.
func (g *GUIService) ExportAuditEventsToFile(ctx context.Context, filter AuditEventFilter, format, path string) error {
	artifact, err := g.svc.ExportAuditEvents(ctx, filter, format)
	if err != nil {
		return err
	}
	if err := export.Write(path, artifact); err != nil {
		return err
	}
	g.svc.RecordExport(ctx, AuditEntityAudit, "", artifact.Format)
	return nil
}

func (g *GUIService) RecordExport(ctx context.Context, entityType AuditEntityType, entityID, format string) {
	g.svc.RecordExport(ctx, entityType, entityID, format)
}

// WriteExportArtifact writes a rendered export artifact to a user-chosen path
// and records the export only after the write succeeds.
func (g *GUIService) WriteExportArtifact(ctx context.Context, entityType AuditEntityType, entityID, path string, artifact export.Artifact) error {
	if err := export.Write(path, artifact); err != nil {
		return err
	}
	g.svc.RecordExport(ctx, entityType, entityID, artifact.Format)
	return nil
}

func (g *GUIService) ListExpiringCertificates(ctx context.Context, within time.Duration) ([]CertificateSummary, error) {
	return g.svc.ListExpiringCertificates(ctx, within)
}
