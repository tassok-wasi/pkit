# pkit - PKI Lifecycle Management Toolkit

`pkit` is a local Public Key Infrastructure (PKI) lifecycle management toolkit, available as a CLI and a Wails desktop GUI. It provides comprehensive management of cryptographic keys, X.509 certificates, Certificate Signing Requests (CSRs), and Certificate Revocation Lists (CRLs) with a SQLite-backed persistent database and password-protected envelope encryption.

---

## Features

- **Key Management:** Generate, import, inspect, list, export, and verify cryptographic key pairs (RSA, ECDSA, Ed25519); lifecycle statuses and bulk deletion
- **Certificate Management:** Generate Root CAs, Intermediate CAs, and Leaf certificates; import existing certificates; inspect, validate, verify chains, renew, rotate, revoke, and delete certificates (single or bulk); CDP and AIA/OCSP/CDP URL extensions
- **CSR Management:** Generate, import, inspect, sign, reject, validate, verify, and export Certificate Signing Requests (with bulk rejection)
- **CRL Management:** Generate, import, inspect, verify, diff, and export Certificate Revocation Lists; automatic CRL generation on revocation; regenerate expired CRLs
- **Templates & Settings:** Reusable certificate templates (subject, SANs, usages, validity, path length, CDP/AIA URLs), typed settings, and configurable CRL automation
- **Lifecycle Automation:** Bulk renewal of certificates inside the renewal window, refresh of expired CRLs, and a periodic GUI background CRL refresh
- **Audit Log:** Hash-chained tamper-evident audit events with filtering, pruning, JSON/CSV export, and chain verification
- **Keystore & Backups:** Password-protected envelope encryption with keystore backup, restore, integrity check, and password change
- **Secure Storage:** Private keys are encrypted using AES-256-GCM with a data encryption key (DEK) that is wrapped with an Argon2id-derived key and stored in the database settings table
- **Export Formats:** PEM, DER, PKCS#12, and PKCS#7 support
- **Desktop GUI:** React + Wails desktop app covering keys, certificates, CSRs, CRLs, templates, backups, audit, settings, and overview

---

## Installation

```bash
go install github.com/tassok-wasi/pkit@latest
```

---

## Getting Started

### 1. Initialize the Application

```bash
pkit init
```

This creates the database (`~/.pkit/pkit.db`), asks for a keystore password, and generates a random data encryption key (DEK). The DEK is wrapped with a key derived from your password using Argon2id and stored in the `settings` table. The password itself is never stored. Commands prompt for the password to unwrap the DEK; set `PKIT_PASSWORD` to supply it non-interactively.

### Database Location

Native CLI and desktop builds default to `~/.pkit/pkit.db`. Override the location explicitly with global flags or environment variables:

```bash
pkit --db /path/to/pkit.db key list
pkit --home /path/to/data key list      # uses <home>/pkit.db
pkit --profile lab key list             # uses <home>/profiles/lab/pkit.db
PKIT_DB=/path/to/pkit.db pkit key list
```

The desktop GUI also has a **Database → Change** control on the keystore screen. It can open an existing database or create a new one at a chosen path, and remembers the selection in the GUI config directory (`~/.config/pkit/gui.json` on Linux). CLI flags and `PKIT_*` variables still take precedence when launching the GUI.

Flatpak builds default to `$XDG_DATA_HOME/pkit/pkit.db` (`~/.var/app/io.github.tassok_wasi.pkit/data/pkit/pkit.db`). The Flatpak manifest intentionally does not grant access to the host home directory. To share the native CLI database with the Flatpak GUI, grant the directory outside the app (not in the manifest), restart the app, then choose that path in the GUI:

```bash
flatpak override --user --filesystem=~/.pkit:create io.github.tassok_wasi.pkit
```

Then select `~/.pkit/pkit.db` (or `/home/<user>/.pkit/pkit.db`).

### Interactive Session and Headless Usage

Run `pkit` with no arguments (or `pkit shell`) to unlock the keystore once and enter an interactive session. Type `help` to list commands, `help <command>` for details, `unlock`/`lock` to manage the active keystore key, and `exit` or `quit` to leave.

For scripts and headless use, run one-shot commands with `PKIT_PASSWORD`:

```bash
PKIT_PASSWORD=secret pkit key list
PKIT_PASSWORD=secret pkit keystore backup
```

Change the keystore password non-interactively with `PKIT_PASSWORD` and `PKIT_NEW_PASSWORD`. Additional command groups cover keystore backups/restore/integrity (`pkit keystore`), settings (`pkit settings`), certificate templates (`pkit template`), and audit events (`pkit audit`).

### 2. Generate a Key Pair

Before creating certificates, you need a cryptographic key pair:

```bash
pkit key generate --type ed25519 --name "Root CA Key"
```

**Available key types:** `rsa-2048`, `rsa-4096`, `ecdsa-256`, `ecdsa-384`, `ecdsa-521`, `ed25519`

---

## Key Management (`pkit key`)

### List Keys

```bash
pkit key list
pkit key list --limit 10 --offset 5   # Pagination
```

### Inspect a Key

```bash
pkit key inspect 3f2a9c1b7d4e          # Basic info
pkit key inspect 3f2a9c1b7d4e --validate # With cryptographic validation
```

### Export a Key Pair

```bash
# PEM format (decrypted)
pkit key export 3f2a9c1b7d4e --path ./mykey --format pem

# DER format
pkit key export 3f2a9c1b7d4e --path ./mykey --format der

# Passphrase-encrypted PKCS#8 (standard PBES2, compatible with OpenSSL)
pkit key export 3f2a9c1b7d4e --path ./mykey --format pem --encrypt --passphrase "secret"
```

### Import a Key Pair

```bash
# Unencrypted PEM: PKCS#8, PKCS#1 (RSA), or SEC1 (EC)
pkit key import ./ca-key.pem --name "External CA Key"
pkit key import ./ca-key.pem --name "External CA Key" --type rsa-4096

# Standard passphrase-encrypted PKCS#8 PEM
pkit key import ./encrypted-key.pem --name "Imported Encrypted Key" --passphrase "secret"
```

### Export a Passphrase-Encrypted Key

```bash
pkit key export 3f2a9c1b7d4e --path ./mykey --format pem --encrypt --passphrase "secret"
pkit key export 3f2a9c1b7d4e --path ./mykey --format der --encrypt --passphrase "secret"
```

`--encrypt` emits a standard PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC)
`ENCRYPTED PRIVATE KEY` PKCS#8 artifact, decryptable with OpenSSL and other PKI
tools using the same passphrase. It can also be re-imported into pkit with
`pkit key import --passphrase ...`. The GUI key export dialog exposes the same
encryption option, and key import accepts passphrase-encrypted PKCS#8 keys.

### Delete a Key

```bash
pkit key delete 3f2a9c1b7d4e
pkit key bulk-delete 3f2a9c1b7d4e 5a6b7c8d9e0f
```

---

## Certificate Management (`pkit cert`)

### Generate Certificates

`--kid` is optional. When omitted, a key pair is generated automatically and
named after the certificate common name (for example, `example_root_ca_key`).
Use `--key-type` to choose its algorithm (default: `ed25519`).

#### Root CA (Self-Signed)

```bash
pkit cert generate ca \
  --cn "Example Root CA" \
  --org "Example Corp" \
  --c US \
  --ttl 10y \
  --ku cert-sign,crl-sign
```

**Key Usage (--ku) options:** `digital-signature`, `content-commitment`, `key-encipherment`, `data-encipherment`, `key-agreement`, `cert-sign`, `crl-sign`, `encipher-only`, `decipher-only`

#### Intermediate CA

```bash
pkit cert generate ica \
  --cn "Example Intermediate CA" \
  --org "Example Corp" \
  --ttl 5y \
  --ku cert-sign,crl-sign \
  --eku server-auth,client-auth \
  --path-len 0 \
  --iss 7c1d2e3f4a5b \
  --kid 5a6b7c8d9e0f
```

**Extended Key Usage (--eku) options:** `any`, `server-auth`, `client-auth`, `code-signing`, `email-protection`, `time-stamping`, `ocsp-signing`

#### Leaf Certificate

```bash
pkit cert generate leaf \
  --cn "api.example.com" \
  --org "Example Corp" \
  --ttl 1y \
  --dns api.example.com,www.example.com \
  --ip 192.168.1.100 \
  --uri https://example.com \
  --ku digital-signature,key-encipherment \
  --eku server-auth,client-auth \
  --iss 1a2b3c4d5e6f \
  --kid 5a6b7c8d9e0f
```

### List Certificates

```bash
pkit cert list
pkit cert list --status ACTIVE --type LEAF
pkit cert list --limit 20 --offset 10
```

### Read Raw PEM Data

```bash
pkit cert read 7c1d2e3f4a5b
```

### Inspect Certificate Details

```bash
pkit cert inspect 7c1d2e3f4a5b            # Basic inspection
pkit cert inspect 7c1d2e3f4a5b --fingerprint        # Show SHA-1/SHA-256 fingerprints
pkit cert inspect 7c1d2e3f4a5b --key-usages         # Show key usage flags
pkit cert inspect 7c1d2e3f4a5b --extensions         # Show extended key usage
pkit cert inspect 7c1d2e3f4a5b --json               # JSON output
```

### Compare Two Certificates

```bash
pkit cert diff 7c1d2e3f4a5b 1a2b3c4d5e6f
```

### Validate Certificate (Sanity Checks)

```bash
pkit cert validate 7c1d2e3f4a5b
```

### Verify Certificate Chain

```bash
pkit cert verify 7c1d2e3f4a5b
```

### Revoke a Certificate

```bash
pkit cert revoke 7c1d2e3f4a5b --reason key-compromise
```

**Reason options:** `unspecified`, `key-compromise`, `ca-compromise`, `affiliation-changed`, `superseded`, `cessation-of-operation`, `certificate-hold`, `privilege-withdrawn`, `a-a-compromise`

### Rotate a Certificate (Replace with New Key)

```bash
pkit cert rotate 7c1d2e3f4a5b
```

Omit `--kid` to generate the replacement key automatically (`--key-type` selects
the algorithm); provide `--kid` to reuse an existing key pair.

### Export Certificates

```bash
# Single certificate (PEM)
pkit cert export leaf 7c1d2e3f4a5b --path ./cert --format pem

# Single certificate (DER)
pkit cert export leaf 7c1d2e3f4a5b --path ./cert --format der

# Full chain (PEM)
pkit cert export chain 1 --path ./chain --format pem

# Full chain (PKCS#7)
pkit cert export chain 1 --path ./chain --format pkcs7

# CA trust chain only, excluding the leaf
pkit cert export chain 1 --path ./trust --format pem --trust

# Explicitly export the full chain including the leaf (default)
pkit cert export chain 1 --path ./chain --format pem --full

# PKCS#12 bundle (with private key)
pkit cert export bundle 1 --path ./bundle --format pkcs12 --pass-phrase "secret"
```

### Import a Certificate

```bash
pkit cert import ./ca.crt
pkit cert import ./leaf.crt --kid 5a6b7c8d9e0f --iss 7c1d2e3f4a5b
```

### Bulk Operations and Lifecycle Automation

```bash
pkit cert renew-expiring --within-days 30
pkit cert bulk-renew 7c1d2e3f4a5b 1a2b3c4d5e6f
pkit cert bulk-revoke 7c1d2e3f4a5b --reason superseded
pkit cert bulk-delete 7c1d2e3f4a5b 1a2b3c4d5e6f
```

### CRL Distribution Points and AIA Extensions

`cert generate ca|ica|leaf` and `csr sign` accept `--cdp` (CRL Distribution Points), `--ocsp` (OCSP responder URL), and `--ca-issuer` (CA Issuer URL). Templates accept the same defaults via `pkit template create|update --cdp ... --ocsp ... --ca-issuer ...`. Only absolute `http(s)` URLs are accepted.

### Delete a Certificate

```bash
pkit cert delete 7c1d2e3f4a5b
```

---

## CSR Management (`pkit csr`)

### Generate a CSR

```bash
pkit csr generate \
  --cn "app.example.com" \
  --org "Example Corp" \
  --dns app.example.com,api.example.com \
  --ip 10.0.0.1 \
  --type ed25519
```

`--kid` is optional; when omitted a key pair is generated using `--type` and
named after the CSR common name.

### List CSRs

```bash
pkit csr list
pkit csr list --status PENDING
pkit csr list --limit 10
```

### Read Raw CSR PEM

```bash
pkit csr read 2b3c4d5e6f70
```

### Inspect CSR Details

```bash
pkit csr inspect 2b3c4d5e6f70
```

### Verify CSR (Self-Signature & Key Integrity)

```bash
pkit csr verify 2b3c4d5e6f70
```

### Sign a CSR

```bash
pkit csr sign 2b3c4d5e6f70 \
  --iss 1a2b3c4d5e6f \
  --type LEAF \
  --ttl 1y \
  --ku digital-signature,key-encipherment \
  --eku server-auth,client-auth
```

### Export a CSR

```bash
# PEM format
pkit csr export 2b3c4d5e6f70 --path ./csr --format pem

# DER format
pkit csr export 2b3c4d5e6f70 --path ./csr --format der
```

### Reject CSRs (single or bulk)

```bash
pkit csr reject 2b3c4d5e6f70 --reason "incomplete subject"
pkit csr bulk-reject 2b3c4d5e6f70 3c4d5e6f7081 --reason "batch cleanup"
```

---

## CRL Management (`pkit crl`)

### Generate a CRL

```bash
pkit crl generate --iss 1a2b3c4d5e6f --ttl 168h
```

### List CRLs

```bash
pkit crl list --iss 1a2b3c4d5e6f
pkit crl list --iss 1a2b3c4d5e6f --limit 10 --offset 5
```

### Read Raw CRL PEM

```bash
pkit crl read 4d5e6f708192
```

### Inspect CRL Details

```bash
pkit crl inspect 4d5e6f708192
```

### Verify CRL Signature

```bash
pkit crl verify 4d5e6f708192
```

### Validate CRL (Sanity Checks)

```bash
pkit crl validate 4d5e6f708192
```

### Compare Two CRLs

```bash
pkit crl diff 4d5e6f708192 3f2a9c1b7d4e
```

### Export a CRL

```bash
# PEM format
pkit crl export 4d5e6f708192 --path ./crl --format pem

# DER format
pkit crl export 4d5e6f708192 --path ./crl --format der
```

### Import and Refresh CRLs

```bash
pkit crl import ./issuer.crl --iss 1a2b3c4d5e6f
pkit crl regenerate-expired
pkit crl delete 4d5e6f708192
pkit crl bulk-delete 4d5e6f708192 5e6f708192a3
```

Imported CRLs are signature-verified against the issuer before storage.

---

## Certificate Templates and Settings

```bash
pkit template create --name leaf-web --type LEAF --validity-hours 8760 \
  --ku digital-signature --eku server-auth \
  --cdp https://pki.example.test/ca.crl \
  --ocsp https://ocsp.example.test \
  --ca-issuer https://pki.example.test/ca.crt

pkit cert generate leaf --cn api.example.test --iss 1a2b3c4d5e6f --template <template-id>
pkit template bulk-delete <template-id> <template-id>

pkit settings list
pkit settings set crl.auto_generate_on_revoke true
pkit settings set certificate.renewal_window_days 30
pkit settings set security.auto_lock_minutes 15   # 0 disables GUI idle auto-lock
```

---

## Audit Log

Audit events are hash-chained (`prev_hash`/`event_hash`) so edits, insertions, or deletions are detectable.

```bash
pkit audit list --event-type CERTIFICATE_ISSUED
pkit audit verify
pkit audit export --path ./audit --format json
pkit audit export --format csv --event-type KEY_CREATED --path ./audit.csv
pkit audit prune --keep-days 90 --keep-latest 1000
```

---

## Keystore and Backups

```bash
pkit keystore info
pkit keystore backup --path ~/pkit-backups
pkit keystore backups
pkit keystore restore ./pkit-backups/pkit-<timestamp>.db
pkit keystore check
pkit keystore change-password
```

---

## Desktop GUI

The Wails desktop app (`task dev` / `task build`) exposes the same service layer through `GUIService`: keys (including import and bulk delete), certificates (issue with templates/CDP/AIA, import, renew-expiring, bulk renew/revoke/delete), CSRs (generate/import/sign/reject/bulk-reject), CRLs (generate/import/refresh expired), templates, backups, audit (filter/export/verify chain/prune), and settings. A background task in the app periodically regenerates expired CRLs while the keystore is unlocked, and an auto-lock worker clears the in-memory DEK after `security.auto_lock_minutes` minutes of GUI inactivity (default 15, `0` disables).

---

## Database Schema

`pkit` uses SQLite with the following tables:

- `keys` - Cryptographic key pairs (private keys stored encrypted)
- `certificates`, `certificate_sans` - X.509 certificates and their SANs
- `csrs`, `csr_sans` - Certificate Signing Requests and their SANs
- `crls`, `crl_entries` - Certificate Revocation Lists and their revoked entries
- `certificate_templates`, `certificate_template_sans` - Reusable issuance templates
- `settings` - Typed settings and the wrapped keystore DEK
- `audit_events` - Hash-chained audit history

---

## Global Flags

| Flag     | Description               |
| -------- | ------------------------- |
| `--help` | Show help for any command |

---

## Security Notes

- **Private keys are encrypted** using AES-256-GCM with a random 32-byte DEK before being stored in the database
- **Envelope encryption** wraps the DEK with an Argon2id-derived key. Only the wrapped DEK (salt, KDF parameters, and ciphertext) is stored in the `settings` table; no password or password hash is persisted
- **Password changes** re-wrap the existing DEK with a new key, so stored encrypted data does not need to be re-encrypted
- **Sensitive files** are written with `0600` permissions
- **Database** uses WAL journal mode and foreign key constraints

---

## License

Apache License 2.0. See `LICENSE` for details.

---

## Author

Tassok Imam Wasi
