-- TASK-143: trusted state inverses retain ordinary identity guards.
-- Only a current accepted withdrawal batch may publish a compensation identity.
DROP TRIGGER state_intake_identity_insert_only;
CREATE TRIGGER state_intake_identity_insert_only BEFORE INSERT ON state_intake_identities
WHEN EXISTS(SELECT 1 FROM state_intake_identities WHERE receipt_id=new.receipt_id OR sequence=new.sequence)
    OR NOT EXISTS(SELECT 1 FROM intake_events e
        JOIN state_authority a ON a.receipt_id=e.receipt_id
        JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state'
        LEFT JOIN state_effects f ON f.receipt_id=e.receipt_id
        WHERE e.receipt_id=new.receipt_id AND e.rowid=new.sequence AND o.sequence=e.rowid
            AND (e.event_type='state.change/1' OR (e.event_type='state.compensation/1'
                AND e.payload_state='original' AND e.event_id=e.receipt_id
                AND EXISTS(SELECT 1 FROM solo_commands c
                    JOIN solo_preview_effects x ON x.preview_id=c.preview_id
                    JOIN solo_preview_seals z ON z.preview_id=c.preview_id
                    JOIN solo_targets t ON t.target_ref_id=x.target_ref_id
                    JOIN solo_session_effects se ON se.session_id=x.session_id AND se.ordinal=x.session_effect_ordinal
                    JOIN solo_payloads p ON p.payload_id=x.payload_id
                    JOIN solo_support_barriers b ON b.command_id=c.command_id
                        AND b.target_ref_id=x.target_ref_id AND b.revision=x.target_revision
                    JOIN solo_command_steps s ON s.command_id=c.command_id
                    WHERE c.command_id=json_extract(e.envelope,'$.payload.command_id')
                        AND c.preview_id=json_extract(e.envelope,'$.payload.preview_id')
                        AND c.operation='withdraw.apply' AND c.principal=a.principal
                        AND c.project_scope=new.project_scope AND e.source_namespace='solo:'||c.command_id
                        AND x.ordinal=json_extract(e.envelope,'$.payload.effect_ordinal')
                        AND x.disposition='apply' AND x.inverse_kind='state'
                        AND t.target_kind='state' AND t.project_scope=new.project_scope
                        AND t.state_kind=new.kind AND t.entity_id=new.entity_id
                        AND se.origin_kind='intake' AND se.origin_id=json_extract(e.envelope,'$.payload.original_receipt_id')
                        AND s.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id)
                        AND s.state IN ('barrier_committed','running') AND s.policy_epoch=a.policy_epoch
                        AND x.ordinal>=s.next_effect_ordinal AND x.ordinal-s.next_effect_ordinal<16
                        AND p.payload_state='present' AND p.content_digest=x.payload_digest
                        AND json_extract(e.envelope,'$.payload.expected_revision')=new.revision-1
                        AND new.revision>x.expected_head
                        AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r
                            WHERE r.command_id=c.command_id AND r.effect_ordinal=x.ordinal))))
            AND e.fingerprint=new.fingerprint
            AND a.fingerprint=e.fingerprint AND a.project_scope=new.project_scope
            AND a.admitted_at=e.observed_at AND a.admitted_at>0
            AND (f.receipt_id IS NULL OR (f.sequence=e.rowid AND f.project_scope=new.project_scope
                AND f.kind=new.kind AND f.entity_id=new.entity_id AND f.revision=new.revision AND f.fingerprint=e.fingerprint))
            AND ((e.payload_state='original' AND json_extract(e.envelope,'$.payload.kind') IS new.kind
                AND json_extract(e.envelope,'$.payload.entity_id') IS new.entity_id
                AND json_extract(e.envelope,'$.payload.revision') IS new.revision
                AND 'project:'||json_extract(e.envelope,'$.context_hints.project') IS new.project_scope)
            OR (e.payload_state='receipt' AND f.receipt_id IS NOT NULL
                AND NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=e.receipt_id AND delivered_at IS NULL)
                AND EXISTS(SELECT 1 FROM source_retention_receipts r
                    JOIN state_retention_checkpoints c ON c.horizon_sequence=r.state_horizon
                    WHERE r.evidence_id=e.receipt_id AND r.operation='delete' AND r.state_horizon>=e.rowid
                        AND e.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id)))))
BEGIN SELECT RAISE(ABORT,'State intake identity is unbound'); END;
