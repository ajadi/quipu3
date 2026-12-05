-- The original expires_at column remains the bounded action-grant deadline.
-- Migrated rows default to ordinary grants. A device registration can only
-- be created with the two reported-note actions, never added after issuance.
ALTER TABLE client_grants ADD COLUMN device_kind TEXT NOT NULL DEFAULT ''
    CHECK(device_kind IN ('','codex','claude') AND (device_kind='' OR
        (actions='["intake","read"]' AND expires_at=issued_at+1)));
ALTER TABLE client_grants ADD COLUMN valid_until INTEGER GENERATED ALWAYS AS
    (CASE WHEN device_kind='' THEN expires_at ELSE 253402300799000000 END) VIRTUAL;
CREATE TRIGGER client_device_kind_immutable BEFORE UPDATE OF device_kind ON client_grants
WHEN new.device_kind<>old.device_kind BEGIN
    SELECT RAISE(ABORT,'device enrollment is immutable');
END;
CREATE INDEX client_devices_active_project ON client_grants(owner_principal,project_scope,grant_id)
WHERE device_kind<>'' AND revoked_at IS NULL;
