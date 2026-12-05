-- Disposition of an authenticated reported note after its Evidence and Assertion
-- have been verified. Historical acknowledgements retain their original meaning.
ALTER TABLE intake_outbox ADD COLUMN note_disposition TEXT CHECK (
    note_disposition IS NULL OR
    (delivered_at IS NOT NULL AND leased_until IS NULL AND
     ((consumer='state' AND note_disposition='ignored_non_state') OR
      (consumer='memory_policy' AND note_disposition='reported_evidence_only')))
);
-- Match a rotated grant's event ID without enumerating the client's grant history.
CREATE INDEX reported_note_event_id ON intake_events(event_id, source_namespace)
WHERE event_type='client.note/2';
