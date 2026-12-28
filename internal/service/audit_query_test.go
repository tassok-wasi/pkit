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
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func TestQueryAuditEventsAndPrune(t *testing.T) {
	db, err := testutil.InitializeTestDB(fmt.Sprintf("audit-query-test-%d", time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()
	svc := New(db, sqlc.New(db))
	ctx := context.Background()

	svc.SetAuditContext("gui", "alice")
	if _, err := svc.SetSetting(ctx, "test.one", "1"); err != nil {
		t.Fatalf("SetSetting one: %v", err)
	}
	svc.SetAuditContext("cli", "bob")
	if _, err := svc.SetSetting(ctx, "test.two", "2"); err != nil {
		t.Fatalf("SetSetting two: %v", err)
	}

	page, err := svc.QueryAuditEvents(ctx, AuditEventFilter{Source: "gui"})
	if err != nil {
		t.Fatalf("QueryAuditEvents source: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Actor != "alice" || page.Items[0].Source != "gui" {
		t.Fatalf("source filter result = %+v", page)
	}
	if page.Items[0].Details["key"] != "test.one" {
		t.Fatalf("decoded details = %+v", page.Items[0].Details)
	}

	page, err = svc.QueryAuditEvents(ctx, AuditEventFilter{EventType: "SETTING_UPDATED", EntityID: "test.two"})
	if err != nil {
		t.Fatalf("QueryAuditEvents entity filter: %v", err)
	}
	if page.Total != 1 || page.Items[0].Actor != "bob" {
		t.Fatalf("entity filter result = %+v", page)
	}

	page, err = svc.QueryAuditEvents(ctx, AuditEventFilter{EventType: "SETTING_UPDATED", Limit: 1, Offset: 0})
	if err != nil {
		t.Fatalf("QueryAuditEvents pagination: %v", err)
	}
	if page.Total != 2 || len(page.Items) != 1 || page.Limit != 1 || page.Offset != 0 {
		t.Fatalf("pagination result = %+v", page)
	}

	page, err = svc.QueryAuditEvents(ctx, AuditEventFilter{From: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatalf("QueryAuditEvents future from: %v", err)
	}
	if page.Total != 0 {
		t.Fatalf("future from total = %d, want 0", page.Total)
	}
	if _, err := svc.QueryAuditEvents(ctx, AuditEventFilter{
		From: time.Now().Add(time.Hour),
		To:   time.Now().Add(-time.Hour),
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("invalid time range kind error = %v", err)
	}

	svc.SetAuditContext("system", "system")
	if _, err := svc.SetSetting(ctx, "test.three", "3"); err != nil {
		t.Fatalf("SetSetting three: %v", err)
	}
	if _, err := svc.SetSetting(ctx, "test.four", "4"); err != nil {
		t.Fatalf("SetSetting four: %v", err)
	}

	deleted, err := svc.PruneAuditEvents(ctx, AuditRetentionRequest{KeepLatest: 2})
	if err != nil {
		t.Fatalf("PruneAuditEvents keep latest: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want 2", deleted)
	}
	all, err := svc.QueryAuditEvents(ctx, AuditEventFilter{})
	if err != nil {
		t.Fatalf("QueryAuditEvents after prune: %v", err)
	}
	// Two kept events plus the prune event itself.
	if all.Total != 3 {
		t.Fatalf("total after keep latest = %d, want 3", all.Total)
	}

	if _, err := db.Exec(`UPDATE audit_events SET occurred_at = datetime('now', '-10 days')`); err != nil {
		t.Fatalf("age audit events: %v", err)
	}
	deleted, err = svc.PruneAuditEvents(ctx, AuditRetentionRequest{KeepDays: 5})
	if err != nil {
		t.Fatalf("PruneAuditEvents keep days: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("deleted by days = %d, want 3", deleted)
	}
	if _, err := svc.PruneAuditEvents(ctx, AuditRetentionRequest{}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("empty retention kind error = %v", err)
	}
	if _, err := svc.PruneAuditEvents(ctx, AuditRetentionRequest{KeepDays: -1}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("negative retention kind error = %v", err)
	}
}
