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
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/export"
)

// computeAuditHash computes the SHA-256 hash chained from prevHash over the
// event's immutable content fields using unambiguous length-prefixed encoding.
func computeAuditHash(prevHash, eventType, entityType, entityID, actor, source, details string) string {
	h := sha256.New()
	for _, part := range []string{prevHash, eventType, entityType, entityID, actor, source, details} {
		_, _ = fmt.Fprintf(h, "%d:%s|", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AuditChainResult reports the outcome of verifying the audit hash chain.
type AuditChainResult struct {
	Valid      bool   `json:"valid"`
	Total      int    `json:"total"`
	Hashed     int    `json:"hashed"`
	BrokenAtID string `json:"broken_at_id,omitempty"`
	Message    string `json:"message,omitempty"`
}

// VerifyAuditChain walks every audit event in insertion order and validates the
// prev_hash/event_hash chain.
func (s *Service) VerifyAuditChain(ctx context.Context) (AuditChainResult, error) {
	events, err := s.q.ListAllAuditEventsAsc(ctx)
	if err != nil {
		return AuditChainResult{}, dbError("audit events", err)
	}
	result := AuditChainResult{Valid: true, Total: len(events)}
	expectedPrev := ""
	for _, rec := range events {
		prevHash := rec.PrevHash.String
		eventHash := rec.EventHash.String
		expectedHash := computeAuditHash(expectedPrev, rec.EventType, rec.EntityType.String, rec.EntityID.String, rec.Actor.String, rec.Source.String, rec.Details.String)
		if prevHash != expectedPrev {
			result.Valid = false
			result.BrokenAtID = rec.ID
			result.Message = "previous hash does not match the preceding audit event"
			return result, nil
		}
		if eventHash != expectedHash {
			result.Valid = false
			result.BrokenAtID = rec.ID
			result.Message = "audit event hash does not match its content"
			return result, nil
		}
		result.Hashed++
		expectedPrev = eventHash
	}
	return result, nil
}

// reanchorAuditChain resets the hash prefix of the oldest remaining hashed
// event after a deliberate prune so the surviving chain verifies from its new
// starting point.
func (s *Service) reanchorAuditChain(ctx context.Context) error {
	events, err := s.q.ListAllAuditEventsAsc(ctx)
	if err != nil {
		return dbError("audit events", err)
	}
	for _, rec := range events {
		if rec.EventHash.String == "" {
			continue
		}
		if rec.PrevHash.String == "" {
			return nil
		}
		eventHash := computeAuditHash("", rec.EventType, rec.EntityType.String, rec.EntityID.String, rec.Actor.String, rec.Source.String, rec.Details.String)
		if _, err := s.db.ExecContext(ctx,
			"UPDATE audit_events SET prev_hash = ?, event_hash = ? WHERE id = ?",
			sql.NullString{}, sql.NullString{String: eventHash, Valid: true}, rec.ID,
		); err != nil {
			return dbError("audit events", err)
		}
		return nil
	}
	return nil
}

// ExportAuditEvents renders matching audit events as a JSON or CSV artifact.
func (s *Service) ExportAuditEvents(ctx context.Context, filter AuditEventFilter, format string) (export.Artifact, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "json"
	}
	page, err := s.QueryAuditEvents(ctx, filter)
	if err != nil {
		return export.Artifact{}, err
	}
	stamp := time.Now().UTC().Format("20060102_150405")
	switch format {
	case "json":
		content, err := json.MarshalIndent(page.Items, "", "  ")
		if err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to encode audit events as JSON")
		}
		content = append(content, '\n')
		return export.Artifact{
			Filename: fmt.Sprintf("audit_events_%s.json", stamp),
			Content:  content,
			Mode:     0o644,
			Format:   format,
			MimeType: "application/json",
		}, nil
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		if err := w.Write([]string{"id", "occurred_at", "event_type", "entity_type", "entity_id", "actor", "source", "details", "prev_hash", "event_hash"}); err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to encode audit events as CSV")
		}
		for _, event := range page.Items {
			details := event.DetailsRaw
			if len(event.Details) > 0 {
				if encoded, err := json.Marshal(event.Details); err == nil {
					details = string(encoded)
				}
			}
			if err := w.Write([]string{
				event.ID,
				event.OccurredAt.UTC().Format(time.RFC3339),
				event.EventType,
				event.EntityType,
				event.EntityID,
				event.Actor,
				event.Source,
				details,
				event.PrevHash,
				event.EventHash,
			}); err != nil {
				return export.Artifact{}, pkgerr.Internal(err, "failed to encode audit events as CSV")
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to encode audit events as CSV")
		}
		return export.Artifact{
			Filename: fmt.Sprintf("audit_events_%s.csv", stamp),
			Content:  buf.Bytes(),
			Mode:     0o644,
			Format:   format,
			MimeType: "text/csv",
		}, nil
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported audit export format %q: expected 'json' or 'csv'", format)
	}
}
