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

package cli

import (
	"context"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type DoctorCmd struct {
	JSON bool `name:"json" short:"j" help:"Output the health report in JSON format."`
}

func (c *DoctorCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	report, err := svc.Doctor(ctx)
	if err != nil {
		return err
	}
	if c.JSON {
		if err := p.JSON(report); err != nil {
			return err
		}
		if !report.OK {
			return fmt.Errorf("doctor found %d issue(s)", len(report.Issues))
		}
		return nil
	}

	p.Title("pkit Doctor Report")
	p.KVBlock([]ui.KV{
		{Key: "Certificates", Value: fmt.Sprintf("%d", report.Summary.Certificates)},
		{Key: "Keys", Value: fmt.Sprintf("%d", report.Summary.Keys)},
		{Key: "CRLs", Value: fmt.Sprintf("%d", report.Summary.CRLs)},
		{Key: "Pending CSRs", Value: fmt.Sprintf("%d", report.Summary.PendingCSRs)},
		{Key: "Expired certificates", Value: fmt.Sprintf("%d", report.Summary.ExpiredCertificates)},
		{Key: "Expiring certificates", Value: fmt.Sprintf("%d", report.Summary.ExpiringCertificates)},
		{Key: "Expired CRLs", Value: fmt.Sprintf("%d", report.Summary.ExpiredCRLs)},
		{Key: "Audit events", Value: fmt.Sprintf("%d", report.Summary.AuditEvents)},
	}, "")
	p.Println()
	if len(report.Issues) > 0 {
		p.Section("Issues")
		for _, finding := range report.Issues {
			entity := finding.Entity
			if finding.EntityID != "" {
				entity += " " + finding.EntityID
			}
			if finding.Name != "" {
				entity += " (" + finding.Name + ")"
			}
			p.Error("[%s] %s: %s", finding.Code, entity, finding.Message)
		}
	}
	if len(report.Warnings) > 0 {
		p.Section("Warnings")
		for _, finding := range report.Warnings {
			entity := finding.Entity
			if finding.EntityID != "" {
				entity += " " + finding.EntityID
			}
			if finding.Name != "" {
				entity += " (" + finding.Name + ")"
			}
			p.Warn("[%s] %s: %s", finding.Code, entity, finding.Message)
		}
	}
	if report.OK {
		if len(report.Warnings) == 0 {
			p.Success("No health or compliance issues found.")
		} else {
			p.Success("No health or compliance issues found (%d warning(s)).", len(report.Warnings))
		}
		return nil
	}
	return fmt.Errorf("doctor found %d issue(s) and %d warning(s)", len(report.Issues), len(report.Warnings))
}
