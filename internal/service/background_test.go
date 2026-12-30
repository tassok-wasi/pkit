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
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func TestRunCRLRefreshLoopRefreshesAndStops(t *testing.T) {
	svc, ctx := newIsolatedService(t, "background-loop")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	issuerCert, err := svc.GetParsedCertificate(ctx, root.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate: %v", err)
	}
	issuerKey, _, err := svc.GetParsedKey(ctx, root.KeyID)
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
	if _, err := svc.ImportCRLDetail(ctx, ImportCRLRequest{CRLPEM: string(crlPEM), IssuerID: root.ID}); err != nil {
		t.Fatalf("ImportCRLDetail: %v", err)
	}

	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunMaintenanceLoop(loopCtx, svc, MaintenanceLoopOptions{TickInterval: 10 * time.Millisecond})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		latest, err := svc.q.GetLatestCRL(ctx, root.ID)
		if err == nil && latest.CrlNumber >= 2 && latest.NextUpdate.After(time.Now()) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background CRL refresh did not create a fresh CRL")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunMaintenanceLoop did not stop after context cancellation")
	}
}

func TestMaintenanceLoopStopsWhenTickIsZero(t *testing.T) {
	svc, ctx := newIsolatedService(t, "background-zero-tick")
	if _, err := svc.SetSetting(ctx, SettingBackgroundTickSeconds, "0"); err != nil {
		t.Fatalf("SetSetting tick 0: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunMaintenanceLoop(ctx, svc, MaintenanceLoopOptions{})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunMaintenanceLoop did not stop when tick interval is 0")
	}
}
