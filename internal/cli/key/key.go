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

type KeyCmd struct {
	Generate   GenerateCmd   `cmd:"" help:"Generate a new cryptographic key pair."`
	Import     ImportCmd     `cmd:"" help:"Import an existing PEM private key into the keystore."`
	BulkDelete BulkDeleteCmd `cmd:"" name:"bulk-delete" help:"Delete multiple key pairs by ID."`
	List       ListCmd       `cmd:"" help:"List cryptographic key pairs stored in the database."`
	Read       ReadCmd       `cmd:"" help:"Display the raw PEM encoded data of a key pair."`
	Verify     VerifyCmd     `cmd:"" help:"Verify the cryptographic integrity and match of a key pair against a certificate."`
	Inspect    InspectCmd    `cmd:"" help:"Inspect detailed technical specifications and mathematical validity of a key pair."`
	Rename     RenameCmd     `cmd:"" help:"Rename an existing cryptographic key pair."`
	Status     StatusCmd     `cmd:"" help:"Update a key's lifecycle status (ACTIVE, COMPROMISED, ARCHIVED, DESTROYED)."`
	Delete     DeleteCmd     `cmd:"" help:"Delete an existing cryptographic key pair."`
	Export     ExportCmd     `cmd:"" help:"Export key pairs to PEM, DER, or passphrase-encrypted PKCS#8 files."`
}
