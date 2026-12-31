# pkit

A local PKI lifecycle management toolkit, available as a CLI and a Wails desktop GUI. Both share the same SQLite database and service layer, so you can manage keys, X.509 certificates, CSRs, and CRLs from either interface.

Everything runs locally. No remote CA or online service is involved.

## Features

- **Keys** — generate, import, inspect, export, verify, and delete RSA, ECDSA, and Ed25519 key pairs.
- **Certificates** — issue root CAs, intermediate CAs, and leaf certificates; import, inspect, validate, verify chains, renew, rotate, revoke, and export.
- **CSRs** — generate, import, sign, reject, validate, and export.
- **CRLs** — generate, import, verify, diff, refresh, and export; optional automatic generation on revocation.
- **Templates & settings** — reusable certificate templates and typed settings for issuance and CRL automation.
- **Audit log** — hash-chained, tamper-evident events with filtering, pruning, export, and chain verification.
- **Keystore** — encrypted storage with backup, restore, integrity checks, and password changes.
- **Export formats** — PEM, DER, PKCS#12, and PKCS#7.

## Installation

```bash
go install github.com/tassok-wasi/pkit@latest
```

## Getting Started

Initialize the database and keystore from the CLI:

```bash
pkit init
```

This creates `~/.pkit/pkit.db`, prompts for a keystore password, and generates a data encryption key (DEK). The DEK is wrapped with an Argon2id-derived key; your password is never stored.

You can then use either the CLI or the desktop GUI against the same database.

## Desktop GUI

The Wails desktop app exposes the same features as the CLI: keys, certificates, CSRs, CRLs, templates, backups, audit, settings, and an overview.

GUI-specific behavior:

- **Database selection** — the keystore screen has a **Database → Change** control to open an existing database or create a new one at a chosen path. The choice is remembered in `~/.config/pkit/gui.json` on Linux. CLI flags and `PKIT_*` variables still take precedence when launching the GUI.
- **Flatpak** — Flatpak builds default to `$XDG_DATA_HOME/pkit/pkit.db` and do not have access to the host home directory. To share a native database with the Flatpak GUI, grant access and select the path in the GUI:

  ```bash
  flatpak override --user --filesystem=~/.pkit:create io.github.tassok_wasi.pkit
  ```

- **Background CRL refresh** — while the keystore is unlocked, the app periodically regenerates expired CRLs.
- **Auto-lock** — the in-memory key is cleared after `security.auto_lock_minutes` of inactivity (default 15, `0` disables).

Run or build the app from the repository:

```bash
task dev      # run in development
task build    # build the app
```

## CLI

### Interactive Shell and Headless Use

Run `pkit` with no arguments (or `pkit shell`) to unlock once and enter an interactive session. Type `help` for commands, `help <command>` for details, `unlock`/`lock` to manage the active keystore key, and `exit` or `quit` to leave.

For scripts and headless use, pass the password via `PKIT_PASSWORD`:

```bash
PKIT_PASSWORD=secret pkit key list
PKIT_PASSWORD=secret pkit keystore backup
```

For non-interactive password changes, set `PKIT_PASSWORD` and `PKIT_NEW_PASSWORD`.

### Database Location

Native CLI builds default to `~/.pkit/pkit.db`. Override it with flags or environment variables:

```bash
pkit --db /path/to/pkit.db key list
pkit --home /path/to/data key list      # <home>/pkit.db
pkit --profile lab key list             # <home>/profiles/lab/pkit.db
PKIT_DB=/path/to/pkit.db pkit key list
```

### Commands

Run `pkit <command> --help` for full flags and options.

#### Keys (`pkit key`)

```bash
pkit key generate --type ed25519 --name "Root CA Key"
pkit key list
pkit key inspect <id>
pkit key import ./ca-key.pem --name "External CA Key"
pkit key export <id> --path ./mykey --format pem
pkit key export <id> --path ./mykey --format pem --encrypt --passphrase "secret"
pkit key delete <id>
```

Key types: `rsa-2048`, `rsa-4096`, `ecdsa-256`, `ecdsa-384`, `ecdsa-521`, `ed25519`. `--encrypt` produces a standard PBES2-encrypted PKCS#8 key that OpenSSL and pkit can both read.

#### Certificates (`pkit cert`)

`--kid` is optional. When omitted, pkit generates a key pair named after the certificate common name; `--key-type` selects the algorithm (default `ed25519`).

```bash
pkit cert generate ca --cn "Example Root CA" --ttl 10y --ku cert-sign,crl-sign
pkit cert generate ica --cn "Example Intermediate CA" --ttl 5y \
  --ku cert-sign,crl-sign --iss <ca-id>
pkit cert generate leaf --cn api.example.com --ttl 1y \
  --dns api.example.com,www.example.com --ip 192.168.1.100 \
  --ku digital-signature,key-encipherment --eku server-auth --iss <ca-id>

pkit cert list
pkit cert inspect <id>
pkit cert validate <id>
pkit cert verify <id>
pkit cert revoke <id> --reason key-compromise
pkit cert rotate <id>
pkit cert export leaf <id> --path ./cert --format pem
pkit cert export chain <ca-id> --path ./chain --format pkcs7
pkit cert export bundle <ca-id> --path ./bundle --format pkcs12 --pass-phrase "secret"
pkit cert import ./leaf.crt
```

Bulk and lifecycle operations:

```bash
pkit cert renew-expiring --within-days 30
pkit cert bulk-renew <id> <id>
pkit cert bulk-revoke <id> --reason superseded
pkit cert bulk-delete <id> <id>
```

`cert generate` and `csr sign` accept `--cdp`, `--ocsp`, and `--ca-issuer` for CRL distribution and AIA extensions. Templates accept the same defaults.

#### CSRs (`pkit csr`)

```bash
pkit csr generate --cn app.example.com --dns app.example.com --type ed25519
pkit csr list --status PENDING
pkit csr inspect <id>
pkit csr verify <id>
pkit csr sign <id> --iss <ca-id> --type LEAF --ttl 1y \
  --ku digital-signature --eku server-auth
pkit csr reject <id> --reason "incomplete subject"
pkit csr bulk-reject <id> <id> --reason "batch cleanup"
pkit csr export <id> --path ./csr --format pem
```

#### CRLs (`pkit crl`)

```bash
pkit crl generate --iss <ca-id> --ttl 168h
pkit crl list --iss <ca-id>
pkit crl inspect <id>
pkit crl verify <id>
pkit crl validate <id>
pkit crl diff <id> <id>
pkit crl export <id> --path ./crl --format pem
pkit crl import ./issuer.crl --iss <ca-id>
pkit crl regenerate-expired
```

Imported CRLs are signature-verified against the issuer before storage.

#### Templates, Settings, Audit, and Keystore

```bash
pkit template create --name leaf-web --type LEAF --validity-hours 8760 \
  --ku digital-signature --eku server-auth
pkit cert generate leaf --cn api.example.test --iss <ca-id> --template <template-id>

pkit settings list
pkit settings set crl.auto_generate_on_revoke true
pkit settings set certificate.renewal_window_days 30
pkit settings set security.auto_lock_minutes 15

pkit audit list --event-type CERTIFICATE_ISSUED
pkit audit verify
pkit audit export --path ./audit --format json
pkit audit prune --keep-days 90 --keep-latest 1000

pkit keystore info
pkit keystore backup --path ~/pkit-backups
pkit keystore restore ./pkit-backups/pkit-<timestamp>.db
pkit keystore check
pkit keystore change-password
```

## Security

- Private keys are encrypted with AES-256-GCM using a random 32-byte DEK before storage.
- The DEK is wrapped with an Argon2id-derived key; only the wrapped DEK is stored in `settings`. No password or password hash is persisted.
- Password changes re-wrap the existing DEK, so stored data does not need re-encryption.
- Sensitive files are written with `0600` permissions.
- SQLite uses WAL mode and foreign key constraints.

## License

Apache License 2.0. See `LICENSE` for details.
