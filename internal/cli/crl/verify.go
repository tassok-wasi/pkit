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
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type VerifyCmd struct {
	ID   string `arg:"" help:"ID of the CRL to verify."`
	JSON bool   `name:"json" short:"j" help:"Output verification result in JSON format."`
}

type verifyOutput struct {
	ID              string    `json:"id"`
	SignatureValid  bool      `json:"signature_valid"`
	Expired         bool      `json:"expired"`
	NextUpdate      time.Time `json:"next_update"`
	ValidityMessage string    `json:"validity_message"`
}

func (vc *VerifyCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	parsedCRL, err := svc.VerifyCRL(ctx, vc.ID)
	if err != nil {
		return err
	}

	now := time.Now()
	expired := now.After(parsedCRL.NextUpdate)
	if vc.JSON {
		msg := "Current"
		if expired {
			msg = "Expired"
		}
		return p.JSON(verifyOutput{
			ID:              vc.ID,
			SignatureValid:  true,
			Expired:         expired,
			NextUpdate:      parsedCRL.NextUpdate,
			ValidityMessage: msg,
		})
	}

	p.Success("Cryptographic Signature: Valid (Signed securely by the Issuer)")
	if expired {
		p.Warn("Validity Warning: This CRL is EXPIRED!")
		p.Hint("Next Update was scheduled for: %s", ui.FormatTime(parsedCRL.NextUpdate))
	} else {
		p.Success("Validity Status: Current (Expires on: %s)", ui.FormatTime(parsedCRL.NextUpdate))
	}
	return nil
}
