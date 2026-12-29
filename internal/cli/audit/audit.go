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

package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/service"
)

type AuditCmd struct {
	List   ListCmd   `cmd:"" help:"List and filter audit events."`
	Export ExportCmd `cmd:"" help:"Export filtered audit events as JSON or CSV."`
	Verify VerifyCmd `cmd:"" help:"Verify the audit event hash chain for tampering."`
	Prune  PruneCmd  `cmd:"" help:"Delete old audit events according to an explicit retention policy."`
}

type ListCmd struct {
	EventType  string `name:"event-type" help:"Filter by event type."`
	EntityType string `name:"entity-type" help:"Filter by entity type."`
	EntityID   string `name:"entity-id" help:"Filter by entity ID."`
	Actor      string `name:"actor" help:"Filter by actor."`
	Source     string `name:"source" help:"Filter by source (cli, gui, system)."`
	From       string `name:"from" help:"Only events at or after this time (YYYY-MM-DD or RFC3339)."`
	To         string `name:"to" help:"Only events at or before this time (YYYY-MM-DD or RFC3339)."`
	Limit      int    `name:"limit" short:"l" help:"Maximum number of events to display."`
	Offset     int    `name:"offset" short:"o" help:"Number of initial events to skip."`
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid time %q: use YYYY-MM-DD or RFC3339", value)
}

func (c *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	from, err := parseTime(c.From)
	if err != nil {
		return err
	}
	to, err := parseTime(c.To)
	if err != nil {
		return err
	}
	page, err := svc.QueryAuditEvents(ctx, service.AuditEventFilter{
		EventType:  c.EventType,
		EntityType: c.EntityType,
		EntityID:   c.EntityID,
		Actor:      c.Actor,
		Source:     c.Source,
		From:       from,
		To:         to,
		Limit:      c.Limit,
		Offset:     c.Offset,
	})
	if err != nil {
		return err
	}
	if len(page.Items) == 0 {
		fmt.Printf("No audit events found (total: %d).\n", page.Total)
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "TIME\tEVENT\tENTITY\tID\tACTOR\tSOURCE\tDETAILS")
	fmt.Fprintln(w, "----\t-----\t------\t--\t-----\t------\t-------")
	for _, event := range page.Items {
		details := event.DetailsRaw
		if len(event.Details) > 0 {
			if encoded, err := json.Marshal(event.Details); err == nil {
				details = string(encoded)
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			event.OccurredAt.Format("2006-01-02 15:04:05"),
			event.EventType, event.EntityType, event.EntityID,
			event.Actor, event.Source, details)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("\nShowing %d of %d event(s).\n", len(page.Items), page.Total)
	return nil
}

type ExportCmd struct {
	EventType  string `name:"event-type" help:"Filter by event type."`
	EntityType string `name:"entity-type" help:"Filter by entity type."`
	EntityID   string `name:"entity-id" help:"Filter by entity ID."`
	Actor      string `name:"actor" help:"Filter by actor."`
	Source     string `name:"source" help:"Filter by source (cli, gui, system)."`
	From       string `name:"from" help:"Only events at or after this time (YYYY-MM-DD or RFC3339)."`
	To         string `name:"to" help:"Only events at or before this time (YYYY-MM-DD or RFC3339)."`
	Limit      int    `name:"limit" short:"l" help:"Maximum number of events to export (0 exports all matches)."`
	Offset     int    `name:"offset" short:"o" help:"Number of initial events to skip."`
	Format     string `name:"format" short:"f" default:"json" enum:"json,csv" help:"Export format."`
	Path       string `name:"path" short:"p" help:"Destination directory or file path for the exported events."`
}

func (c *ExportCmd) Run(ctx context.Context, svc *service.Service) error {
	from, err := parseTime(c.From)
	if err != nil {
		return err
	}
	to, err := parseTime(c.To)
	if err != nil {
		return err
	}
	artifact, err := svc.ExportAuditEvents(ctx, service.AuditEventFilter{
		EventType:  c.EventType,
		EntityType: c.EntityType,
		EntityID:   c.EntityID,
		Actor:      c.Actor,
		Source:     c.Source,
		From:       from,
		To:         to,
		Limit:      c.Limit,
		Offset:     c.Offset,
	}, c.Format)
	if err != nil {
		return err
	}
	exportPath, err := export.ResolvePath(c.Path, artifact.Filename)
	if err != nil {
		return err
	}
	if err := export.Write(exportPath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityAudit, "", artifact.Format)
	fmt.Printf("Successfully exported audit events to: %s\n", exportPath)
	return nil
}

type VerifyCmd struct{}

func (c *VerifyCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.VerifyAuditChain(ctx)
	if err != nil {
		return err
	}
	if result.Valid {
		fmt.Printf("Audit chain valid: %d event(s) verified.\n", result.Total)
		return nil
	}
	return fmt.Errorf("audit chain invalid at event %s: %s", result.BrokenAtID, result.Message)
}

type PruneCmd struct {
	KeepDays   int `name:"keep-days" help:"Delete events older than this many days."`
	KeepLatest int `name:"keep-latest" help:"Keep only this many most recent events."`
}

func (c *PruneCmd) Run(ctx context.Context, svc *service.Service) error {
	deleted, err := svc.PruneAuditEvents(ctx, service.AuditRetentionRequest{
		KeepDays:   c.KeepDays,
		KeepLatest: c.KeepLatest,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Pruned %d audit event(s).\n", deleted)
	return nil
}
