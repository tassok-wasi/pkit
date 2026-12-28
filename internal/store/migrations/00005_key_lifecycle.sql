-- +goose Up
ALTER TABLE keys ADD COLUMN key_type TEXT;
ALTER TABLE keys ADD COLUMN key_size INTEGER;
ALTER TABLE keys ADD COLUMN curve TEXT;
ALTER TABLE keys ADD COLUMN public_key_fingerprint TEXT;
ALTER TABLE keys ADD COLUMN status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'COMPROMISED', 'ARCHIVED', 'DESTROYED'));
ALTER TABLE keys ADD COLUMN status_changed_at DATETIME;

UPDATE keys SET key_type = algorithm WHERE key_type IS NULL OR key_type = '';
UPDATE keys SET status_changed_at = created_at WHERE status_changed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);

-- +goose Down
DROP INDEX IF EXISTS idx_keys_status;
ALTER TABLE keys DROP COLUMN status_changed_at;
ALTER TABLE keys DROP COLUMN status;
ALTER TABLE keys DROP COLUMN public_key_fingerprint;
ALTER TABLE keys DROP COLUMN curve;
ALTER TABLE keys DROP COLUMN key_size;
ALTER TABLE keys DROP COLUMN key_type;
