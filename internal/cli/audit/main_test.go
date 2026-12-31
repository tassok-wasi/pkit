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

package audit

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

var testSvc *service.Service

func TestMain(m *testing.M) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		panic(err)
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		panic(err)
	}
	db, err := testutil.InitializeTestDB("audit-cli-test", store.Schema)
	if err != nil {
		panic(err)
	}
	testSvc = service.New(db, sqlc.New(db))
	code := m.Run()
	_ = db.Close()
	os.Exit(code)
}

func testContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(context.Background(), ui.New(&buf)), &buf
}

func seedAuditEvents(t *testing.T, count int) {
	t.Helper()
	ctx, _ := testContext()
	for i := 0; i < count; i++ {
		testSvc.RecordExport(ctx, service.AuditEntityCertificate, "cert-1", "pem")
	}
}

func TestParseTime(t *testing.T) {
	if got, err := parseTime(""); err != nil || !got.IsZero() {
		t.Fatalf("parseTime empty = %v, %v", got, err)
	}
	if _, err := parseTime("2026-01-02"); err != nil {
		t.Fatalf("parseTime date: %v", err)
	}
	if _, err := parseTime("2026-01-02T03:04:05Z"); err != nil {
		t.Fatalf("parseTime RFC3339: %v", err)
	}
	if _, err := parseTime("not-a-time"); err == nil {
		t.Fatal("parseTime invalid error = nil, want error")
	}
}

func TestListCmd(t *testing.T) {
	seedAuditEvents(t, 2)
	ctx, buf := testContext()

	cmd := ListCmd{JSON: true}
	if err := cmd.Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("CERTIFICATE_EXPORTED")) {
		t.Fatalf("JSON output missing event: %s", buf.String())
	}

	buf.Reset()
	cmd = ListCmd{Limit: 1}
	if err := cmd.Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd table: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("CERTIFICATE_EXPORTED")) {
		t.Fatalf("table output missing event: %s", buf.String())
	}

	buf.Reset()
	cmd = ListCmd{EventType: "NO_SUCH_EVENT"}
	if err := cmd.Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd empty: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("No audit events found")) {
		t.Fatalf("empty output = %s", buf.String())
	}

	if err := (&ListCmd{From: "bad"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid from time error = nil")
	}
	if err := (&ListCmd{To: "bad"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid to time error = nil")
	}
}

func TestExportCmd(t *testing.T) {
	seedAuditEvents(t, 1)
	ctx, buf := testContext()
	dir := t.TempDir()

	if err := (&ExportCmd{Format: "json", Path: dir}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExportCmd json: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Successfully exported audit events")) {
		t.Fatalf("export output = %s", buf.String())
	}

	buf.Reset()
	if err := (&ExportCmd{Format: "csv", Path: dir}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExportCmd csv: %v", err)
	}
	if err := (&ExportCmd{Format: "xml", Path: dir}).Run(ctx, testSvc); err == nil {
		t.Fatal("unsupported export format error = nil")
	}
	if err := (&ExportCmd{From: "bad"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid from time error = nil")
	}
	if err := (&ExportCmd{To: "bad"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid to time error = nil")
	}
}

func TestVerifyCmd(t *testing.T) {
	seedAuditEvents(t, 1)
	ctx, buf := testContext()

	if err := (&VerifyCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("VerifyCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Audit chain valid")) {
		t.Fatalf("verify output = %s", buf.String())
	}

	buf.Reset()
	if err := (&VerifyCmd{JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("VerifyCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"valid": true`)) {
		t.Fatalf("verify JSON output = %s", buf.String())
	}
}

func TestPruneCmd(t *testing.T) {
	seedAuditEvents(t, 3)
	ctx, buf := testContext()

	if err := (&PruneCmd{KeepLatest: 1}).Run(ctx, testSvc); err == nil {
		t.Fatal("PruneCmd without --yes error = nil, want confirmation error")
	}
	if err := (&PruneCmd{KeepLatest: 1, Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("PruneCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Pruned")) {
		t.Fatalf("prune output = %s", buf.String())
	}
}
