package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Each record is a complete semantic fact, never a fragment of JSON bytes.
// Principal and command identity travel through admission with every fact.
type supersessionCaptureRecord struct {
	Version   int             `json:"format_version"`
	Principal string          `json:"principal"`
	CommandID string          `json:"command_id"`
	Stage     string          `json:"stage"`
	ObjectID  string          `json:"object_id"`
	Field     string          `json:"field"`
	Ordinal   int             `json:"ordinal"`
	Value     json.RawMessage `json:"value"`
	Index     int             `json:"record_index"`
}

type supersessionRecordCounts struct {
	Objects      int `json:"objects"`
	Memberships  int `json:"memberships"`
	Sources      int `json:"sources"`
	Restrictions int `json:"restrictions"`
	Endpoints    int `json:"endpoints"`
}

func supersessionClosureCounts(objects []supersessionDisclosureCapture) supersessionRecordCounts {
	c := supersessionRecordCounts{Objects: len(objects)}
	for _, o := range objects {
		c.Memberships += len(o.Memberships)
		c.Sources += len(o.Guard.Sources)
		c.Restrictions += len(o.Guard.Restrictions)
		c.Endpoints += len(o.Guard.Endpoints)
	}
	return c
}

type supersessionRecordHeader struct {
	Witness supersessionCapture      `json:"witness"`
	Before  supersessionRecordCounts `json:"before_counts"`
	Result  supersessionRecordCounts `json:"result_counts"`
}
type supersessionRecordObject struct {
	Object supersessionDisclosureCapture `json:"object"`
	Counts supersessionRecordCounts      `json:"counts"`
}

func supersessionCaptureRecords(w *supersessionCapture) ([]supersessionCaptureRecord, error) {
	var records []supersessionCaptureRecord
	add := func(stage, object, field string, ordinal int, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return supersessionCaptureUnavailable()
		}
		record := supersessionCaptureRecord{1, w.Principal, w.Receipt.CommandID, stage, object, field, ordinal, raw, len(records)}
		encoded, err := json.Marshal(record)
		if err != nil || len(encoded) > domain.MaxContentBytes {
			return supersessionCaptureUnavailable()
		}
		records = append(records, record)
		return nil
	}
	header := *w
	header.BeforeClosure, header.ResultClosure = nil, nil
	if err := add("command", "", "header", 0, supersessionRecordHeader{header, supersessionClosureCounts(w.BeforeClosure), supersessionClosureCounts(w.ResultClosure)}); err != nil {
		return nil, err
	}
	for _, stage := range []struct {
		name    string
		objects []supersessionDisclosureCapture
	}{{"before", w.BeforeClosure}, {"result", w.ResultClosure}} {
		for index, object := range stage.objects {
			head := object
			head.Memberships = object.Memberships[:0]
			head.Guard.Sources = object.Guard.Sources[:0]
			head.Guard.Restrictions = object.Guard.Restrictions[:0]
			head.Guard.Endpoints = object.Guard.Endpoints[:0]
			if err := add(stage.name, object.ID, "object", index, supersessionRecordObject{head, supersessionClosureCounts([]supersessionDisclosureCapture{object})}); err != nil {
				return nil, err
			}
			for ordinal, value := range object.Memberships {
				if err := add(stage.name, object.ID, "membership", ordinal, value); err != nil {
					return nil, err
				}
			}
			for ordinal, value := range object.Guard.Sources {
				if err := add(stage.name, object.ID, "source", ordinal, value); err != nil {
					return nil, err
				}
			}
			for ordinal, value := range object.Guard.Restrictions {
				if err := add(stage.name, object.ID, "restriction", ordinal, value); err != nil {
					return nil, err
				}
			}
			for ordinal, value := range object.Guard.Endpoints {
				if err := add(stage.name, object.ID, "endpoint", ordinal, value); err != nil {
					return nil, err
				}
			}
		}
	}
	return records, nil
}

func admitSupersessionCaptureRecords(ctx context.Context, admit scopepolicy.Admission, w *supersessionCapture) error {
	records, err := supersessionCaptureRecords(w)
	if err != nil {
		return err
	}
	for _, record := range records {
		if err := admitAuthorization(ctx, admit, record); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return supersessionCaptureUnavailable()
	}
	return admitAuthorization(ctx, admit, struct {
		Principal     string `json:"principal"`
		CommandID     string `json:"command_id"`
		OldEvent      string `json:"old_event"`
		NewEvent      string `json:"new_event"`
		RelationEvent string `json:"relation_event"`
		Count         int    `json:"record_count"`
		Digest        string `json:"witness_sha256"`
	}{w.Principal, w.Receipt.CommandID, w.Old.EventID, w.New.EventID, w.EdgeEvent, len(records), supersessionCaptureDigest(raw)})
}

func insertSupersessionCaptureRecords(ctx context.Context, tx *sql.Tx, w *supersessionCapture) error {
	records, err := supersessionCaptureRecords(w)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return supersessionCaptureUnavailable()
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO supersession_history_record_sets(principal,command_id,old_event,new_event,relation_event,record_count,witness_sha256) VALUES(?,?,?,?,?,?,?)`, w.Principal, w.Receipt.CommandID, w.Old.EventID, w.New.EventID, w.EdgeEvent, len(records), supersessionCaptureDigest(raw)); err != nil {
		return err
	}
	for index, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			return supersessionCaptureUnavailable()
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO supersession_history_records(principal,command_id,record_index,record) VALUES(?,?,?,?)`, w.Principal, w.Receipt.CommandID, index, string(encoded)); err != nil {
			return err
		}
	}
	return nil
}

func loadSupersessionCaptureRecords(ctx context.Context, tx *sql.Tx, command supersessionCommand) (*supersessionCapture, error) {
	var format sql.NullInt64
	if tx.QueryRowContext(ctx, `SELECT history_record_version FROM supersession_commands WHERE principal=? AND command_id=?`, command.Principal, command.Receipt.CommandID).Scan(&format) != nil || !format.Valid || format.Int64 != 1 {
		return nil, supersessionCaptureUnavailable()
	}
	var count int
	var digest, oldEvent, newEvent, edgeEvent string
	err := tx.QueryRowContext(ctx, `SELECT record_count,witness_sha256,old_event,new_event,relation_event FROM supersession_history_record_sets WHERE principal=? AND command_id=?`, command.Principal, command.Receipt.CommandID).Scan(&count, &digest, &oldEvent, &newEvent, &edgeEvent)
	if err != nil || count < 1 || oldEvent != command.OldEvent || newEvent != command.NewEvent || edgeEvent != command.EdgeEvent {
		return nil, supersessionCaptureUnavailable()
	}
	rows, err := tx.QueryContext(ctx, `SELECT record_index,record FROM supersession_history_records WHERE principal=? AND command_id=? ORDER BY record_index`, command.Principal, command.Receipt.CommandID)
	if err != nil {
		return nil, supersessionCaptureUnavailable()
	}
	defer rows.Close()
	var w supersessionCapture
	var declared supersessionRecordHeader
	var declaredObjects []supersessionRecordObject
	var actual []string
	var object *supersessionDisclosureCapture
	stage := ""
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var index int
		var raw string
		if rows.Scan(&index, &raw) != nil || index != len(actual) || index >= count || len(raw) > domain.MaxContentBytes {
			return nil, supersessionCaptureUnavailable()
		}
		var record supersessionCaptureRecord
		if json.Unmarshal([]byte(raw), &record) != nil || record.Version != 1 || record.Principal != command.Principal || record.CommandID != command.Receipt.CommandID {
			return nil, supersessionCaptureUnavailable()
		}
		actual = append(actual, raw)
		if index == 0 {
			if record.Stage != "command" || record.Field != "header" || json.Unmarshal(record.Value, &declared) != nil || len(declared.Witness.BeforeClosure) != 0 || len(declared.Witness.ResultClosure) != 0 || len(declared.Witness.RequestFingerprint) != 64 || (command.Fingerprint != "" && declared.Witness.RequestFingerprint != command.Fingerprint) {
				return nil, supersessionCaptureUnavailable()
			}
			w = declared.Witness
			continue
		}
		if record.Stage != "before" && record.Stage != "result" {
			return nil, supersessionCaptureUnavailable()
		}
		if record.Field == "object" {
			var declaredObject supersessionRecordObject
			if json.Unmarshal(record.Value, &declaredObject) != nil {
				return nil, supersessionCaptureUnavailable()
			}
			head := declaredObject.Object
			declaredObjects = append(declaredObjects, declaredObject)
			if head.ID != record.ObjectID || len(head.Memberships)+len(head.Guard.Sources)+len(head.Guard.Restrictions)+len(head.Guard.Endpoints) != 0 {
				return nil, supersessionCaptureUnavailable()
			}
			if record.Stage == "before" {
				if len(w.BeforeClosure) >= scopepolicy.MaxEntries {
					return nil, supersessionCaptureUnavailable()
				}
				w.BeforeClosure = append(w.BeforeClosure, head)
				object = &w.BeforeClosure[len(w.BeforeClosure)-1]
			} else {
				if len(w.ResultClosure) >= scopepolicy.MaxEntries {
					return nil, supersessionCaptureUnavailable()
				}
				w.ResultClosure = append(w.ResultClosure, head)
				object = &w.ResultClosure[len(w.ResultClosure)-1]
			}
			stage = record.Stage
			continue
		}
		if object == nil || object.ID != record.ObjectID || stage != record.Stage {
			return nil, supersessionCaptureUnavailable()
		}
		switch record.Field {
		case "membership":
			var value scopepolicy.Membership
			if json.Unmarshal(record.Value, &value) != nil {
				return nil, supersessionCaptureUnavailable()
			}
			if len(object.Memberships) >= scopepolicy.MaxEntries {
				return nil, supersessionCaptureUnavailable()
			}
			object.Memberships = append(object.Memberships, value)
		case "source":
			var value scopepolicy.Source
			if json.Unmarshal(record.Value, &value) != nil {
				return nil, supersessionCaptureUnavailable()
			}
			if len(object.Guard.Sources) >= 256 {
				return nil, supersessionCaptureUnavailable()
			}
			object.Guard.Sources = append(object.Guard.Sources, value)
		case "restriction", "endpoint":
			var value string
			if json.Unmarshal(record.Value, &value) != nil {
				return nil, supersessionCaptureUnavailable()
			}
			if record.Field == "restriction" {
				if len(object.Guard.Restrictions) >= scopepolicy.MaxEntries {
					return nil, supersessionCaptureUnavailable()
				}
				object.Guard.Restrictions = append(object.Guard.Restrictions, value)
			} else {
				if len(object.Guard.Endpoints) >= 2 {
					return nil, supersessionCaptureUnavailable()
				}
				object.Guard.Endpoints = append(object.Guard.Endpoints, value)
			}
		default:
			return nil, supersessionCaptureUnavailable()
		}
	}
	if rows.Err() != nil || len(actual) != count {
		return nil, supersessionCaptureUnavailable()
	}
	if declared.Before != supersessionClosureCounts(w.BeforeClosure) || declared.Result != supersessionClosureCounts(w.ResultClosure) {
		return nil, supersessionCaptureUnavailable()
	}
	objectIndex := 0
	for _, closure := range [][]supersessionDisclosureCapture{w.BeforeClosure, w.ResultClosure} {
		for _, o := range closure {
			if declaredObjects[objectIndex].Counts != supersessionClosureCounts([]supersessionDisclosureCapture{o}) {
				return nil, supersessionCaptureUnavailable()
			}
			objectIndex++
		}
	}
	canonical, err := supersessionCaptureRecords(&w)
	if err != nil || len(canonical) != len(actual) {
		return nil, supersessionCaptureUnavailable()
	}
	for index, record := range canonical {
		raw, err := json.Marshal(record)
		if err != nil || string(raw) != actual[index] {
			return nil, supersessionCaptureUnavailable()
		}
	}
	raw, err := json.Marshal(w)
	if err != nil || supersessionCaptureDigest(raw) != digest {
		return nil, supersessionCaptureUnavailable()
	}
	w.normalized = true
	return &w, nil
}
