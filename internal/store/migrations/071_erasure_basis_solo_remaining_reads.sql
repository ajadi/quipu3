-- Native inverse equality seeks for Solo capture payload/session/target reads.
-- Each payload column is independently sought; no OR expression/table scan.
-- Coordinator assigned migration071; this draft is not embedded or activated.
CREATE INDEX erasure_basis_session_label ON solo_sessions(label_payload_id,session_id);
CREATE INDEX erasure_basis_admission_payload ON solo_session_admissions(origin_payload_id,admission_id);
CREATE INDEX erasure_basis_consumer_result ON solo_session_consumer_receipts(result_payload_id,admission_id,consumer);
CREATE INDEX erasure_basis_command_request ON solo_commands(request_payload_id,command_id);
CREATE INDEX erasure_basis_effect_fields ON solo_session_effects(exact_fields_payload_id,session_id,ordinal);
CREATE INDEX erasure_basis_effect_before ON solo_session_effects(before_payload_id,session_id,ordinal);
CREATE INDEX erasure_basis_effect_after ON solo_session_effects(after_payload_id,session_id,ordinal);
CREATE INDEX erasure_basis_preview_selector ON solo_previews(selector_payload_id,preview_id);
CREATE INDEX erasure_basis_preview_witness ON solo_previews(witness_payload_id,preview_id);
CREATE INDEX erasure_basis_preview_coverage ON solo_preview_seals(coverage_payload_id,preview_id);
CREATE INDEX erasure_basis_step_postcondition ON solo_command_steps(postcondition_payload_id,command_id,step);
CREATE INDEX erasure_basis_step_result ON solo_command_steps(result_payload_id,command_id,step);
CREATE INDEX erasure_basis_compensation_result ON solo_compensation_receipts(result_payload_id,command_id,effect_ordinal);
CREATE INDEX erasure_basis_barrier_reason ON solo_support_barriers(reason_payload_id,command_id,target_ref_id,revision);
CREATE INDEX erasure_basis_integrity_witness ON solo_integrity_jobs(witness_payload_id,job_id);
CREATE INDEX erasure_basis_integrity_range ON solo_integrity_steps(range_payload_id,job_id,step);
CREATE INDEX erasure_basis_integrity_findings ON solo_integrity_steps(findings_payload_id,job_id,step);
CREATE INDEX erasure_basis_restore_reason ON solo_restore_dispositions(reason_payload_id,disposition_command_id);
CREATE INDEX erasure_basis_restore_uncertainty ON solo_restore_dispositions(uncertainty_payload_id,disposition_command_id);
CREATE INDEX erasure_basis_phase_command ON solo_session_phases(command_id,session_id,revision);
CREATE INDEX erasure_basis_preview_target ON solo_preview_effects(target_ref_id,preview_id,ordinal);
CREATE INDEX erasure_basis_compensation_target ON solo_compensation_receipts(target_ref_id,command_id,effect_ordinal);
