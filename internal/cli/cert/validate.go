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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ValidateCmd struct {
	ID   string `arg:"" help:"ID of the certificate to validate."`
	JSON bool   `name:"json" short:"j" help:"Output validation result in JSON format."`
}

type validateOutput struct {
	ID       string   `json:"id"`
	Valid    bool     `json:"valid"`
	Warnings []string `json:"warnings"`
	Issues   []string `json:"issues"`
}

func (vc *ValidateCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	cert, err := svc.GetParsedCertificate(ctx, vc.ID)
	if err != nil {
		return err
	}

	result, err := svc.ValidateCertificate(ctx, vc.ID)
	if err != nil {
		return err
	}

	if vc.JSON {
		warnings := result.Warnings
		if warnings == nil {
			warnings = []string{}
		}
		issues := result.Issues
		if issues == nil {
			issues = []string{}
		}
		if err := p.JSON(validateOutput{ID: vc.ID, Valid: len(result.Issues) == 0, Warnings: warnings, Issues: issues}); err != nil {
			return err
		}
		if len(result.Issues) > 0 {
			return fmt.Errorf("certificate validation failed with %d error(s)", len(result.Issues))
		}
		return nil
	}

	p.Title("Validating Certificate ID %s [%s]...", vc.ID, cert.Subject.CommonName)
	if len(result.Warnings) > 0 {
		p.Warn("Warnings:")
		for _, w := range result.Warnings {
			p.Printf("  %s\n", p.StyleText("- "+w, ui.Warning))
		}
	}

	if len(result.Issues) > 0 {
		p.Error("Validation Failed:")
		for _, issue := range result.Issues {
			p.Printf("  %s\n", p.StyleText("- "+issue, ui.Error))
		}
		return fmt.Errorf("certificate validation failed with %d error(s)", len(result.Issues))
	}

	p.Success("All certificate sanity checks passed!")
	return nil
}
