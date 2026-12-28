-- +goose Up
ALTER TABLE audit_events ADD COLUMN actor TEXT;
ALTER TABLE audit_events ADD COLUMN source TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor);
CREATE INDEX IF NOT EXISTS idx_audit_source ON audit_events(source);

-- +goose Down
DROP INDEX IF EXISTS idx_audit_source;
DROP INDEX IF EXISTS idx_audit_actor;
DROP INDEX IF EXISTS idx_audit_event_type;
ALTER TABLE audit_events DROP COLUMN source;
ALTER TABLE audit_events DROP COLUMN actor;
