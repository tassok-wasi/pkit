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

package crl

import (
	"context"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type InspectCmd struct {
	ID   string `arg:"" help:"ID of the CRL to inspect."`
	JSON bool   `name:"json" short:"j" help:"Output CRL details in JSON format."`
}

func (ic *InspectCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	if ic.JSON {
		detail, err := svc.GetCRLDetail(ctx, ic.ID)
		if err != nil {
			return err
		}
		return p.JSON(detail)
	}

	crlRecord, err := svc.GetCRL(ctx, ic.ID)
	if err != nil {
		return err
	}

	parsedCRL, err := svc.GetParsedCRL(ctx, ic.ID)
	if err != nil {
		return err
	}

	p.Title("CRL Document Inspection")
	p.Println()
	p.KVBlock([]ui.KV{
		{Key: "DB Record Name", Value: crlRecord.Name},
		{Key: "CRL Number", Value: parsedCRL.Number.String()},
		{Key: "Signature Algo", Value: parsedCRL.SignatureAlgorithm.String()},
		{Key: "This Update", Value: ui.FormatTime(parsedCRL.ThisUpdate)},
		{Key: "Next Update", Value: ui.FormatTime(parsedCRL.NextUpdate), ValueStyle: ui.ExpiryStyle(parsedCRL.NextUpdate)},
		{Key: "Revoked Count", Value: fmt.Sprintf("%d", len(parsedCRL.RevokedCertificateEntries))},
	}, "")
	p.Println()

	p.Section("Revoked Certificates List")
	if len(parsedCRL.RevokedCertificateEntries) == 0 {
		p.Hint("  (No entries found inside this CRL document)")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(parsedCRL.RevokedCertificateEntries))
	for _, rc := range parsedCRL.RevokedCertificateEntries {
		reasonCodeStr := "Unspecified"
		invalidity := ""
		for _, ext := range rc.Extensions {
			if ext.Id.Equal([]int{2, 5, 29, 21}) && len(ext.Value) == 3 {
				reasonCodeStr = fmt.Sprintf("%d", ext.Value[2])
			}
			if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 24}) {
				var parsed time.Time
				if rest, err := asn1.UnmarshalWithParams(ext.Value, &parsed, "generalized"); err == nil && len(rest) == 0 {
					invalidity = ui.FormatTime(parsed)
				}
			}
		}
		rows = append(rows, []ui.Cell{
			ui.Plain(fmt.Sprintf("%X", rc.SerialNumber)),
			ui.Plain(ui.FormatTime(rc.RevocationTime)),
			ui.Plain(reasonCodeStr),
			ui.Plain(invalidity),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "Serial Number (Hex)"},
			{Header: "Revocation Time"},
			{Header: "Reason Code"},
			{Header: "Invalidity Date"},
		},
		Rows: rows,
	})
	return nil
}
