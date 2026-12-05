-- Indexed receipt-to-Solo redaction readers; no authority or data changes.
CREATE INDEX erasure_basis_solo_redaction_receipt ON solo_payload_redactions(receipt_id,payload_id);
