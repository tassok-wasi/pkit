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
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func importExpiredCRL(t *testing.T, svc *Service, ctx context.Context, rootID string) {
	t.Helper()
	issuerCert, err := svc.GetParsedCertificate(ctx, rootID)
	if err != nil {
		t.Fatalf("GetParsedCertificate: %v", err)
	}
	rootRec, err := svc.GetCertificate(ctx, rootID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	issuerKey, _, err := svc.GetParsedKey(ctx, rootRec.KeyID.String)
	if err != nil {
		t.Fatalf("GetParsedKey: %v", err)
	}
	signer, ok := issuerKey.(stdcrypto.Signer)
	if !ok {
		t.Fatal("issuer key is not a crypto.Signer")
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-2 * time.Hour),
		NextUpdate: time.Now().Add(-1 * time.Hour),
	}, issuerCert, signer)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
	if _, err := svc.ImportCRLDetail(ctx, ImportCRLRequest{CRLPEM: string(crlPEM), IssuerID: rootID}); err != nil {
		t.Fatalf("ImportCRLDetail: %v", err)
	}
}

func TestBackgroundNotifications(t *testing.T) {
	svc, ctx := newIsolatedService(t, "background-notifications")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	issueTestLeaf(t, svc, ctx, root.ID, "expiring-"+suffix+".example.com", "48h")
	importExpiredCRL(t, svc, ctx, root.ID)
	csr, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "old-csr-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail: %v", err)
	}
	if _, err := svc.db.ExecContext(ctx, "UPDATE csrs SET created_at = ? WHERE id = ?", time.Now().Add(-10*24*time.Hour).UTC(), csr.ID); err != nil {
		t.Fatalf("age CSR: %v", err)
	}

	items, err := svc.GetNotifications(ctx)
	if err != nil {
		t.Fatalf("GetNotifications: %v", err)
	}
	kinds := map[string]bool{}
	for _, item := range items {
		kinds[item.Kind] = true
	}
	for _, want := range []string{"certificate_expiring", "crl_expired", "csr_pending"} {
		if !kinds[want] {
			t.Fatalf("notifications missing %q: %+v", want, items)
		}
	}
	if _, err := svc.SetSetting(ctx, SettingBackgroundNotificationsMinutes, "0"); err != nil {
		t.Fatalf("disable notifications: %v", err)
	}
	items, err = svc.GetNotifications(ctx)
	if err != nil || len(items) != 0 {
		t.Fatalf("disabled notifications = %+v, err=%v", items, err)
	}
}

func TestBackgroundAutoRenewalHealthAndBackupJobs(t *testing.T) {
	svc, ctx := newIsolatedService(t, "background-jobs")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf := issueTestLeaf(t, svc, ctx, root.ID, "auto-renew-"+suffix+".example.com", "48h")

	// Auto-renewal is opt-in.
	report := svc.RunMaintenanceOnce(ctx)
	if report.Renewal != nil {
		t.Fatalf("auto-renewal ran while disabled: %+v", report.Renewal)
	}
	afterOptInDisabled, err := svc.GetCertificateDetail(ctx, leaf.ID)
	if err != nil || afterOptInDisabled.IsRevoked {
		t.Fatalf("leaf renewed while auto-renewal disabled: %+v err=%v", afterOptInDisabled, err)
	}
	if _, err := svc.SetSetting(ctx, SettingBackgroundRenewalMinutes, "60"); err != nil {
		t.Fatalf("enable auto renewal: %v", err)
	}
	report = svc.RunMaintenanceOnce(ctx)
	if report.Renewal == nil || report.Renewal.Succeeded < 1 {
		t.Fatalf("auto-renewal report = %+v", report.Renewal)
	}
	oldLeaf, err := svc.GetCertificateDetail(ctx, leaf.ID)
	if err != nil || !oldLeaf.IsRevoked || oldLeaf.SupersededByID == "" {
		t.Fatalf("old leaf not superseded: %+v err=%v", oldLeaf, err)
	}

	// Health check issues become notifications.
	if _, err := svc.SetSetting(ctx, SettingBackgroundRenewalMinutes, "0"); err != nil {
		t.Fatalf("disable auto renewal: %v", err)
	}
	if _, err := svc.db.ExecContext(ctx, "UPDATE audit_events SET details = '{}' WHERE rowid = 1"); err != nil {
		t.Fatalf("corrupt audit: %v", err)
	}
	report = svc.RunMaintenanceOnce(ctx)
	if report.Health == nil || report.Health.OK {
		t.Fatalf("expected failing health report: %+v", report.Health)
	}
	items, err := svc.GetNotifications(ctx)
	if err != nil {
		t.Fatalf("GetNotifications: %v", err)
	}
	foundHealth := false
	for _, item := range items {
		if item.Kind == "health_issue" {
			foundHealth = true
		}
	}
	if !foundHealth {
		t.Fatalf("health findings were not surfaced as notifications: %+v", items)
	}

	// Validation for ticker settings.
	if setting, err := svc.SetSetting(ctx, SettingBackgroundTickSeconds, "0"); err != nil || setting.Value != "0" {
		t.Fatalf("tick 0 setting = %+v, err=%v", setting, err)
	}
	if _, err := svc.SetSetting(ctx, SettingBackgroundTickSeconds, "-1"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("tick -1 err = %v, want validation", err)
	}
	if _, err := svc.SetSetting(ctx, SettingBackgroundTickSeconds, "30"); err != nil {
		t.Fatalf("restore tick setting: %v", err)
	}

	// Automatic backup + retention needs a file-backed database.
	tmpDir := t.TempDir()
	if err := store.InitializeDB(tmpDir); err != nil {
		t.Fatalf("InitializeDB: %v", err)
	}
	dbPath := filepath.Join(tmpDir, "pkit.db")
	conn, err := store.GetConnection(dbPath)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	defer conn.Close()
	fileSvc := New(conn, sqlc.New(conn))
	fileCtx := context.Background()
	if _, err := fileSvc.SetSetting(fileCtx, SettingBackgroundBackupMinutes, "1440"); err != nil {
		t.Fatalf("enable auto backup: %v", err)
	}
	if _, err := fileSvc.SetSetting(fileCtx, SettingBackgroundAutoBackupKeepCount, "2"); err != nil {
		t.Fatalf("set backup keep count: %v", err)
	}
	for i := 0; i < 3; i++ {
		report = fileSvc.RunMaintenanceOnce(fileCtx)
		if report.Backup == nil {
			t.Fatalf("backup run %d did not create backup: %+v", i, report.Errors)
		}
	}
	backups, err := fileSvc.ListBackups(fileCtx)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(backups) != 2 {
		t.Fatalf("backup retention kept %d backups, want 2", len(backups))
	}
	_ = pki.TypeLeaf
}
