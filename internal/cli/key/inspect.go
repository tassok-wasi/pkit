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

package key

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/hex"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/util"
)

type InspectCmd struct {
	ID       string `arg:"" help:"ID of the key pair to inspect."`
	Validate bool   `name:"validate" short:"v" help:"Verify the mathematical integrity and validity of the private key."`
	JSON     bool   `name:"json" short:"j" help:"Output key details in JSON format."`
}

type keyValidation struct {
	Valid   bool   `json:"valid"`
	Message string `json:"message"`
}

type inspectJSONOutput struct {
	service.KeyDetail
	Validation *keyValidation `json:"validation,omitempty"`
}

func (ic *InspectCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	key, err := svc.GetKey(ctx, ic.ID)
	if err != nil {
		return err
	}

	if ic.JSON {
		detail, err := svc.GetKeyDetail(ctx, ic.ID)
		if err != nil {
			return err
		}
		out := inspectJSONOutput{KeyDetail: detail}
		if ic.Validate {
			privateKey, publicKey, err := svc.GetParsedKey(ctx, ic.ID)
			if err != nil {
				return err
			}
			validation := validateKeyMaterial(privateKey, publicKey)
			out.Validation = &validation
		}
		return p.JSON(out)
	}

	privateKey, publicKey, err := svc.GetParsedKey(ctx, ic.ID)
	if err != nil {
		return err
	}

	p.Title("Key Inspection Report — %s", key.Name)
	p.Println()
	p.KVBlock([]ui.KV{{Key: "Status", Value: key.Status, ValueStyle: ui.StatusStyle(key.Status)}}, "")
	p.Rule()

	p.Section("Private Key")
	p.KVBlock(inspectPrivateKeyPairs(privateKey, ic.Validate), "  ")
	p.Rule()

	p.Section("Public Key")
	p.KVBlock(inspectPublicKeyPairs(publicKey, ic.Validate), "  ")
	p.Rule()

	return nil
}

func validateKeyMaterial(privateKey, publicKey any) keyValidation {
	switch k := privateKey.(type) {
	case *rsa.PrivateKey:
		if err := k.Validate(); err != nil {
			return keyValidation{Valid: false, Message: err.Error()}
		}
		return keyValidation{Valid: true, Message: "Mathematically sound"}
	case *ecdsa.PrivateKey:
		if _, err := k.ECDH(); err != nil {
			return keyValidation{Valid: false, Message: err.Error()}
		}
	case ed25519.PrivateKey:
		// Ed25519 private keys are validated by construction.
	default:
		return keyValidation{Valid: false, Message: fmt.Sprintf("unknown private key type %T", k)}
	}
	switch k := publicKey.(type) {
	case *ecdsa.PublicKey:
		if _, err := k.ECDH(); err != nil {
			return keyValidation{Valid: false, Message: err.Error()}
		}
	}
	return keyValidation{Valid: true, Message: "Key material is valid"}
}

func inspectPrivateKeyPairs(key any, validate bool) []ui.KV {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pairs := []ui.KV{
			{Key: "Algorithm", Value: "RSA"},
			{Key: "Modulus Size", Value: fmt.Sprintf("%d-bit", k.Size()*8)},
			{Key: "Public Exponent (e)", Value: fmt.Sprintf("%d (0x%x)", k.E, k.E)},
			{Key: "Modulus Fingerprint", Value: util.TruncateHex(k.N.Bytes()) + "..."},
			{Key: "Prime P Size", Value: fmt.Sprintf("%d bits", len(k.Primes[0].Bytes())*8)},
			{Key: "Prime Q Size", Value: fmt.Sprintf("%d bits", len(k.Primes[1].Bytes())*8)},
		}
		if validate {
			if err := k.Validate(); err != nil {
				pairs = append(pairs, ui.KV{Key: "Validation Failed", Value: err.Error(), ValueStyle: ui.Error})
			} else {
				pairs = append(pairs, ui.KV{Key: "Validation Status", Value: "Mathematically sound", ValueStyle: ui.Success})
			}
		}
		return pairs

	case *ecdsa.PrivateKey:
		pairs := []ui.KV{
			{Key: "Algorithm", Value: "ECDSA"},
			{Key: "Curve", Value: k.Params().Name},
			{Key: "Order (N)", Value: util.TruncateHex(k.Params().N.Bytes()) + "..."},
			{Key: "Private Scalar (D)", Value: "[hidden]"},
		}
		if validate {
			if _, err := k.ECDH(); err == nil {
				pairs = append(pairs, ui.KV{Key: "Validation Status", Value: "Curve point valid", ValueStyle: ui.Success})
			} else {
				pairs = append(pairs, ui.KV{Key: "Validation Failed", Value: err.Error(), ValueStyle: ui.Error})
			}
		}
		return pairs

	case ed25519.PrivateKey:
		return []ui.KV{
			{Key: "Algorithm", Value: "Ed25519"},
			{Key: "Seed", Value: util.TruncateHex(k.Seed()) + "..."},
			{Key: "Public Key (derived)", Value: hex.EncodeToString(k.Public().(ed25519.PublicKey))},
		}

	default:
		return []ui.KV{{Key: "Unknown type", Value: fmt.Sprintf("%T", k)}}
	}
}

func inspectPublicKeyPairs(key any, validate bool) []ui.KV {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return []ui.KV{
			{Key: "Algorithm", Value: "RSA"},
			{Key: "Modulus Size", Value: fmt.Sprintf("%d-bit", k.Size()*8)},
			{Key: "Public Exponent (e)", Value: fmt.Sprintf("%d (0x%x)", k.E, k.E)},
			{Key: "Modulus Fingerprint", Value: util.TruncateHex(k.N.Bytes()) + "..."},
		}

	case *ecdsa.PublicKey:
		pairs := []ui.KV{
			{Key: "Algorithm", Value: "ECDSA"},
			{Key: "Curve", Value: k.Params().Name},
		}
		if pubBytes, err := k.Bytes(); err == nil {
			pairs = append(pairs, ui.KV{Key: "Uncompressed Point", Value: util.TruncateHex(pubBytes) + "..."})
		}
		if validate {
			if _, err := k.ECDH(); err == nil {
				pairs = append(pairs, ui.KV{Key: "Validation Status", Value: "Curve point valid", ValueStyle: ui.Success})
			} else {
				pairs = append(pairs, ui.KV{Key: "Validation Failed", Value: err.Error(), ValueStyle: ui.Error})
			}
		}
		return pairs

	case ed25519.PublicKey:
		pairs := []ui.KV{
			{Key: "Algorithm", Value: "Ed25519"},
			{Key: "Public Point", Value: hex.EncodeToString(k)},
		}
		if validate {
			pairs = append(pairs, ui.KV{Key: "Validation Status", Value: "Ed25519 public keys are always valid by construction", ValueStyle: ui.Success})
		}
		return pairs

	default:
		return []ui.KV{{Key: "Unknown type", Value: fmt.Sprintf("%T", k)}}
	}
}
