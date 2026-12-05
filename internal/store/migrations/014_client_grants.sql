-- TASK-142: owner-issued, single-project client credentials. The secret is
-- never stored: secret_hash is SHA-256 of 32 random bytes. Grant and receipt
-- audit survive revocation and are never execution capabilities.
CREATE TABLE client_grants (
    grant_id TEXT PRIMARY KEY NOT NULL CHECK(length(grant_id)=36),
    client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 32),
    owner_principal TEXT NOT NULL CHECK(length(owner_principal) BETWEEN 1 AND 512),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%'),
    actions TEXT NOT NULL CHECK(json_valid(actions) AND json_type(actions)='array' AND length(actions)<=64),
    secret_hash TEXT NOT NULL CHECK(length(secret_hash)=64 AND secret_hash NOT GLOB '*[^0-9a-f]*'),
    policy_revision INTEGER NOT NULL CHECK(policy_revision>0),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=86400000000),
    revoked_at INTEGER CHECK(revoked_at IS NULL OR revoked_at>=issued_at)
) STRICT;
CREATE UNIQUE INDEX client_grants_one_active_client ON client_grants(owner_principal,client_id) WHERE revoked_at IS NULL;
CREATE TRIGGER client_grants_initial BEFORE INSERT ON client_grants WHEN new.revision<>1 OR new.revoked_at IS NOT NULL BEGIN
    SELECT RAISE(ABORT,'client grant must begin active at revision one');
END;
CREATE TRIGGER client_grants_revoke_only BEFORE UPDATE ON client_grants WHEN
    new.grant_id<>old.grant_id OR new.client_id<>old.client_id OR
    new.owner_principal<>old.owner_principal OR new.project_scope<>old.project_scope OR
    new.actions<>old.actions OR new.secret_hash<>old.secret_hash OR
    new.policy_revision<>old.policy_revision OR new.policy_epoch<>old.policy_epoch OR
    new.issued_at<>old.issued_at OR new.expires_at<>old.expires_at OR
    old.revoked_at IS NOT NULL OR new.revoked_at IS NULL OR new.revision<>old.revision+1
BEGIN
    SELECT RAISE(ABORT,'client grant may only be revoked once');
END;
CREATE TRIGGER client_grants_required BEFORE DELETE ON client_grants BEGIN
    SELECT RAISE(ABORT,'client grant is historical');
END;
CREATE TABLE client_grant_events (
    grant_id TEXT NOT NULL REFERENCES client_grants(grant_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    kind TEXT NOT NULL CHECK(kind IN ('issued','revoked')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 512),
    occurred_at INTEGER NOT NULL,
    PRIMARY KEY(grant_id,revision)
) STRICT;
CREATE TRIGGER client_grant_events_immutable BEFORE UPDATE ON client_grant_events BEGIN
    SELECT RAISE(ABORT,'client grant event is immutable');
END;
CREATE TRIGGER client_grant_events_required BEFORE DELETE ON client_grant_events BEGIN
    SELECT RAISE(ABORT,'client grant event is historical');
END;
CREATE TABLE client_attribution (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES intake_events(receipt_id),
    grant_id TEXT NOT NULL REFERENCES client_grants(grant_id),
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 32),
    owner_principal TEXT NOT NULL CHECK(length(owner_principal) BETWEEN 1 AND 512),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%'),
    action TEXT NOT NULL CHECK(action IN ('intake','result','state')),
    policy_revision INTEGER NOT NULL CHECK(policy_revision>0),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    admitted_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER client_attribution_source BEFORE INSERT ON client_attribution WHEN
    (SELECT source_namespace FROM intake_events WHERE receipt_id=new.receipt_id)<>'client:'||new.grant_id OR
    (SELECT scopes FROM intake_events WHERE receipt_id=new.receipt_id)<>json_array(new.project_scope) OR
    new.client_id<>(SELECT client_id FROM client_grants WHERE grant_id=new.grant_id) OR
    new.owner_principal<>(SELECT owner_principal FROM client_grants WHERE grant_id=new.grant_id) OR
    new.project_scope<>(SELECT project_scope FROM client_grants WHERE grant_id=new.grant_id) OR
    new.policy_revision<>(SELECT policy_revision FROM client_grants WHERE grant_id=new.grant_id) OR
    new.policy_epoch<>(SELECT policy_epoch FROM client_grants WHERE grant_id=new.grant_id)
BEGIN
    SELECT RAISE(ABORT,'client attribution must match authenticated grant and event');
END;
CREATE TRIGGER client_attribution_immutable BEFORE UPDATE ON client_attribution BEGIN
    SELECT RAISE(ABORT,'client attribution is immutable');
END;
CREATE TRIGGER client_attribution_required BEFORE DELETE ON client_attribution BEGIN
    SELECT RAISE(ABORT,'client attribution requires an explicit retention policy');
END;
