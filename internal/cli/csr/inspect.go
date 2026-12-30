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

package csr

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"strings"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type InspectCmd struct {
	ID   string `arg:"" help:"ID of the CSR to inspect."`
	JSON bool   `name:"json" short:"j" help:"Output CSR details in JSON format."`
}

func (ic *InspectCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	if ic.JSON {
		detail, err := svc.GetCSRDetail(ctx, ic.ID)
		if err != nil {
			return err
		}
		return p.JSON(detail)
	}

	dbCsr, err := svc.GetCSR(ctx, ic.ID)
	if err != nil {
		return err
	}

	csr, err := svc.GetParsedCSR(ctx, ic.ID)
	if err != nil {
		return err
	}

	keyInfo := "Unknown"
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		keyInfo = fmt.Sprintf("RSA (%d bits)", pub.N.BitLen())
	case *ecdsa.PublicKey:
		keyInfo = fmt.Sprintf("ECDSA (%s)", pub.Curve.Params().Name)
	case ed25519.PublicKey:
		keyInfo = "Ed25519"
	default:
		keyInfo = fmt.Sprintf("%T", pub)
	}

	p.Title("CSR Inspection Report")
	p.Println()

	pairs := []ui.KV{
		{Key: "ID", Value: dbCsr.ID},
		{Key: "Status", Value: dbCsr.Status, ValueStyle: ui.StatusStyle(dbCsr.Status)},
		{Key: "Common Name (CN)", Value: csr.Subject.CommonName},
	}
	if len(csr.Subject.Organization) > 0 {
		pairs = append(pairs, ui.KV{Key: "Organization (O)", Value: strings.Join(csr.Subject.Organization, ", ")})
	}
	if len(csr.Subject.OrganizationalUnit) > 0 {
		pairs = append(pairs, ui.KV{Key: "Organizational Unit (OU)", Value: strings.Join(csr.Subject.OrganizationalUnit, ", ")})
	}
	if len(csr.Subject.Country) > 0 {
		pairs = append(pairs, ui.KV{Key: "Country (C)", Value: strings.Join(csr.Subject.Country, ", ")})
	}
	pairs = append(pairs,
		ui.KV{Key: "Public Key", Value: keyInfo},
		ui.KV{Key: "Signature Algorithm", Value: csr.SignatureAlgorithm.String()},
	)
	if len(csr.DNSNames) > 0 {
		pairs = append(pairs, ui.KV{Key: "DNS SANs", Value: strings.Join(csr.DNSNames, ", ")})
	}
	if len(csr.IPAddresses) > 0 {
		ips := make([]string, len(csr.IPAddresses))
		for i, ip := range csr.IPAddresses {
			ips[i] = ip.String()
		}
		pairs = append(pairs, ui.KV{Key: "IP SANs", Value: strings.Join(ips, ", ")})
	}
	if len(csr.EmailAddresses) > 0 {
		pairs = append(pairs, ui.KV{Key: "Email SANs", Value: strings.Join(csr.EmailAddresses, ", ")})
	}
	if dbCsr.CertificateID.Valid {
		serialNumber, err := svc.GetCertificateSerialNumber(ctx, dbCsr.CertificateID.String)
		if err != nil {
			return fmt.Errorf("failed to get Certificate Serial Number from db: %w", err)
		}
		if serialNumber != "" {
			pairs = append(pairs, ui.KV{Key: "Signed Cert Serial", Value: serialNumber})
		}
	}
	p.KVBlock(pairs, "")
	return nil
}
