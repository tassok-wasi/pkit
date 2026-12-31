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

package settings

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
	db, err := testutil.InitializeTestDB("settings-cli-test", store.Schema)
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

func TestListCmd(t *testing.T) {
	ctx, buf := testContext()
	if err := (&ListCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("certificate.renewal_window_days")) {
		t.Fatalf("list output missing setting: %s", buf.String())
	}
	buf.Reset()
	if err := (&ListCmd{JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("certificate.renewal_window_days")) {
		t.Fatalf("list JSON missing setting: %s", buf.String())
	}
}

func TestGetSetDeleteCmds(t *testing.T) {
	ctx, buf := testContext()
	if err := (&SetCmd{Key: "certificate.renewal_window_days", Value: "45"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("SetCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("updated to 45")) {
		t.Fatalf("set output = %s", buf.String())
	}

	buf.Reset()
	if err := (&GetCmd{Key: "certificate.renewal_window_days"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("GetCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("45")) {
		t.Fatalf("get output = %s", buf.String())
	}

	buf.Reset()
	if err := (&GetCmd{Key: "certificate.renewal_window_days", JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("GetCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"value": "45"`)) {
		t.Fatalf("get JSON output = %s", buf.String())
	}

	if err := (&SetCmd{Key: "certificate.renewal_window_days", Value: "not-a-number"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid setting value error = nil")
	}
	if err := (&GetCmd{Key: "missing.key"}).Run(ctx, testSvc); err == nil {
		t.Fatal("missing setting error = nil")
	}

	buf.Reset()
	if err := (&DeleteCmd{Key: "certificate.renewal_window_days"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("DeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("deleted")) {
		t.Fatalf("delete output = %s", buf.String())
	}
	if err := (&DeleteCmd{Key: "missing.key"}).Run(ctx, testSvc); err == nil {
		t.Fatal("delete missing setting error = nil")
	}
}

func TestDefinitionsCmd(t *testing.T) {
	ctx, buf := testContext()
	if err := (&DefinitionsCmd{}).Run(ctx); err != nil {
		t.Fatalf("DefinitionsCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("certificate.renewal_window_days")) {
		t.Fatalf("definitions output = %s", buf.String())
	}
	buf.Reset()
	if err := (&DefinitionsCmd{JSON: true}).Run(ctx); err != nil {
		t.Fatalf("DefinitionsCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("certificate.renewal_window_days")) {
		t.Fatalf("definitions JSON output = %s", buf.String())
	}
}
