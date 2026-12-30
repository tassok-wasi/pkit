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
	"fmt"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

func parseOptionalTime(value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return &t, nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return &t, nil
	}
	return nil, fmt.Errorf("invalid time %q: use YYYY-MM-DD or RFC3339", value)
}

type RevokeCmd struct {
	ID             string `arg:"" help:"ID of the certificate to revoke."`
	Reason         string `name:"reason" short:"r" required:"" enum:"unspecified,key-compromise,ca-compromise,affiliation-changed,superseded,cessation-of-operation,certificate-hold,privilege-withdrawn,a-a-compromise" help:"Revocation reason code for the certificate."`
	InvalidityDate string `name:"invalidity-date" help:"Invalidity date to embed in CRL entries (YYYY-MM-DD or RFC3339)."`
	Yes            bool   `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (rc *RevokeCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Revoke certificate %s (%s)?", rc.ID, rc.Reason), rc.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	invalidity, err := parseOptionalTime(rc.InvalidityDate)
	if err != nil {
		return err
	}
	if err := svc.RevokeCertificateWithOptions(ctx, rc.ID, service.RevokeOptions{Reason: rc.Reason, InvalidityDate: invalidity}); err != nil {
		return err
	}

	p.Success("Certificate %s revoked.", rc.ID)

	return nil
}
