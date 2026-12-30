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
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type VerifyCmd struct {
	ID   string `arg:"" help:"ID of the CSR to verify."`
	JSON bool   `name:"json" short:"j" help:"Output verification result in JSON format."`
}

type verifyOutput struct {
	ID          string   `json:"id"`
	Valid       bool     `json:"valid"`
	CommonName  string   `json:"common_name"`
	DNSNames    []string `json:"dns_names"`
	IPAddresses []string `json:"ip_addresses"`
	KeyType     string   `json:"key_type"`
	Status      string   `json:"status"`
	Issues      []string `json:"issues"`
}

func (vc *VerifyCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	csrRecord, err := svc.GetCSR(ctx, vc.ID)
	if err != nil {
		return err
	}

	result, err := svc.VerifyCSR(ctx, vc.ID)
	if err != nil {
		return err
	}

	if vc.JSON {
		ips := make([]string, 0, len(result.CSR.IPAddresses))
		for _, ip := range result.CSR.IPAddresses {
			ips = append(ips, ip.String())
		}
		dns := result.CSR.DNSNames
		if dns == nil {
			dns = []string{}
		}
		issues := result.Issues
		if issues == nil {
			issues = []string{}
		}
		if err := p.JSON(verifyOutput{
			ID:          csrRecord.ID,
			Valid:       len(result.Issues) == 0,
			CommonName:  result.CSR.Subject.CommonName,
			DNSNames:    dns,
			IPAddresses: ips,
			KeyType:     result.KeyDetail,
			Status:      csrRecord.Status,
			Issues:      issues,
		}); err != nil {
			return err
		}
		if len(result.Issues) > 0 {
			return fmt.Errorf("CSR verification failed")
		}
		return nil
	}

	p.Section("CSR Verification")
	p.KVBlock([]ui.KV{
		{Key: "CSR ID", Value: csrRecord.ID},
		{Key: "Common Name", Value: result.CSR.Subject.CommonName},
		{Key: "DNS Names (SANs)", Value: fmt.Sprintf("%v", result.CSR.DNSNames)},
		{Key: "IP Addresses", Value: fmt.Sprintf("%v", result.CSR.IPAddresses)},
		{Key: "Key Type", Value: result.KeyDetail},
		{Key: "Status", Value: csrRecord.Status, ValueStyle: ui.StatusStyle(csrRecord.Status)},
	}, "  ")

	if len(result.Issues) > 0 {
		p.Println()
		p.Error("Verification Failed with the following issues:")
		for _, issue := range result.Issues {
			p.Printf("  %s\n", p.StyleText("- "+issue, ui.Error))
		}
		return fmt.Errorf("CSR verification failed")
	}

	p.Println()
	p.Success("CSR passed all integrity and policy checks!")
	return nil
}
