-- Selection metadata is bounded and retained independently of queue cleanup.
CREATE TABLE consolidation_selections (
 principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 128),
 selection_id TEXT NOT NULL CHECK(length(selection_id) BETWEEN 1 AND 128),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
 namespace TEXT NOT NULL CHECK(length(namespace)=64),
 selector TEXT NOT NULL CHECK(json_valid(selector) AND length(CAST(selector AS BLOB))<=2048),
 request TEXT NOT NULL CHECK(json_valid(request) AND length(CAST(request AS BLOB))<=32768),
 receipt TEXT NOT NULL CHECK(json_valid(receipt) AND length(CAST(receipt AS BLOB))<=32768),
 receipt_digest TEXT NOT NULL CHECK(length(receipt_digest)=64),
 PRIMARY KEY(principal,selection_id)
) STRICT;
CREATE TABLE consolidation_group_heads (
 principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 128),
 namespace TEXT NOT NULL CHECK(length(namespace)=64),
 group_id TEXT NOT NULL CHECK(length(group_id) BETWEEN 1 AND 128),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
 consolidation_id TEXT NOT NULL,
 PRIMARY KEY(principal,namespace,group_id),
 FOREIGN KEY(principal,consolidation_id) REFERENCES consolidation_plans(principal,consolidation_id)
) STRICT;
CREATE TRIGGER consolidation_selection_quota BEFORE INSERT ON consolidation_selections BEGIN
 SELECT CASE WHEN (SELECT count(*) FROM consolidation_selections)>=10000 OR
 (SELECT count(*) FROM consolidation_selections WHERE principal=NEW.principal)>=1000
 THEN RAISE(ABORT,'consolidation selection capacity') END;
END;
CREATE TRIGGER consolidation_group_quota BEFORE INSERT ON consolidation_group_heads
 WHEN NOT EXISTS(SELECT 1 FROM consolidation_group_heads WHERE principal=NEW.principal AND namespace=NEW.namespace AND group_id=NEW.group_id) BEGIN
 SELECT CASE WHEN (SELECT count(*) FROM consolidation_group_heads)>=10000 OR
 (SELECT count(*) FROM consolidation_group_heads WHERE principal=NEW.principal)>=1000
 THEN RAISE(ABORT,'consolidation group capacity') END;
END;
CREATE TRIGGER consolidation_selection_immutable BEFORE UPDATE ON consolidation_selections BEGIN
 SELECT RAISE(ABORT,'consolidation selection is immutable');
END;
CREATE TRIGGER consolidation_selection_required BEFORE DELETE ON consolidation_selections BEGIN
 SELECT RAISE(ABORT,'consolidation selections require an explicit retention policy');
END;
CREATE TRIGGER consolidation_group_identity BEFORE UPDATE OF principal,namespace,group_id ON consolidation_group_heads BEGIN
 SELECT RAISE(ABORT,'consolidation group identity is immutable');
END;
CREATE TRIGGER consolidation_group_required BEFORE DELETE ON consolidation_group_heads BEGIN
 SELECT RAISE(ABORT,'consolidation groups require an explicit retention policy');
END;
