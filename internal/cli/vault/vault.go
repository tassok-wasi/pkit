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

package vault

type VaultCmd struct {
	Info             InfoCmd             `cmd:"" help:"Show vault database and encryption status."`
	ChangePassword   ChangePasswordCmd   `cmd:"" name:"change-password" help:"Change the vault master password."`
	Backup           BackupCmd           `cmd:"" help:"Create a backup of the vault database."`
	Backups          BackupsCmd          `cmd:"" help:"List available vault backups."`
	Restore          RestoreCmd          `cmd:"" help:"Restore the vault from a backup file (locks the vault)."`
	DeleteBackup     DeleteBackupCmd     `cmd:"" name:"delete-backup" help:"Delete one or more vault backup files."`
	DeleteAllBackups DeleteAllBackupsCmd `cmd:"" name:"delete-all-backups" help:"Delete all vault backup files."`
	Check            CheckCmd            `cmd:"" help:"Run SQLite integrity and foreign-key checks on the vault database."`
}
