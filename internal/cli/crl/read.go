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
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ReadCmd struct {
	ID string `arg:"" help:"ID of the CRL to display."`
}

func (rc *ReadCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	crl, err := svc.GetCRL(ctx, rc.ID)
	if err != nil {
		return err
	}

	p.Section("Database Record Metadata")
	p.KVBlock([]ui.KV{
		{Key: "ID", Value: crl.ID},
		{Key: "Name", Value: crl.Name},
		{Key: "CRL Number", Value: fmt.Sprintf("%d", crl.CrlNumber)},
		{Key: "Issuer ID", Value: crl.IssuerID},
		{Key: "This Update", Value: ui.FormatTime(crl.ThisUpdate)},
		{Key: "Next Update", Value: ui.FormatTime(crl.NextUpdate), ValueStyle: ui.ExpiryStyle(crl.NextUpdate)},
		{Key: "Created At", Value: ui.FormatTime(crl.CreatedAt)},
	}, "  ")

	p.Println()
	p.Section("Raw PEM Data")
	p.Println(crl.CrlPem)
	return nil
}
