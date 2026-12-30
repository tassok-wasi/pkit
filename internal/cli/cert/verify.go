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

package cert

import (
	"context"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type VerifyCmd struct {
	ID   string `arg:"" help:"ID of the certificate to verify."`
	JSON bool   `name:"json" short:"j" help:"Output verification result in JSON format."`
}

type verifiedCert struct {
	CommonName   string    `json:"common_name"`
	SerialNumber string    `json:"serial_number"`
	Issuer       string    `json:"issuer"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	IsCA         bool      `json:"is_ca"`
}

type verifyOutput struct {
	ID    string         `json:"id"`
	Valid bool           `json:"valid"`
	Chain []verifiedCert `json:"chain"`
}

func (vc *VerifyCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	chain, err := svc.VerifyCertificateChain(ctx, vc.ID)
	if err != nil {
		return err
	}

	if vc.JSON {
		out := verifyOutput{ID: vc.ID, Valid: true}
		for _, cert := range chain {
			out.Chain = append(out.Chain, verifiedCert{
				CommonName:   cert.Subject.CommonName,
				SerialNumber: cert.SerialNumber.Text(16),
				Issuer:       cert.Issuer.String(),
				NotBefore:    cert.NotBefore,
				NotAfter:     cert.NotAfter,
				IsCA:         cert.IsCA,
			})
		}
		return p.JSON(out)
	}

	p.Info("Building and verifying trust chain...")
	for i := 1; i < len(chain); i++ {
		p.Success("Verified signature by: %s", chain[i].Subject.CommonName)
	}

	rootCert := chain[len(chain)-1]
	p.Success("Root Anchor Found: %s", rootCert.Subject.CommonName)
	p.Println()
	p.Success("Certificate chain successfully verified against a trusted local root anchor!")
	return nil
}
