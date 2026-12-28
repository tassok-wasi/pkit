-- +goose Up
ALTER TABLE certificates ADD COLUMN template_id TEXT REFERENCES certificate_templates(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_certs_template ON certificates(template_id);

-- +goose Down
DROP INDEX IF EXISTS idx_certs_template;
ALTER TABLE certificates DROP COLUMN template_id;
