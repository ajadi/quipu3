package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

// Device labels are host-side display metadata. They are not part of a grant,
// token, access package, attribution or authorization decision and never
// cross the device protocol; the technical client ID stays the identity. One
// private file beside the database maps active grant IDs to labels.
const (
	labelSchema     = "quipu-solo-device-labels/v1"
	labelSuffix     = ".device-labels.json"
	maxLabelRunes   = 64
	maxLabelBytes   = 256
	maxLabelEntries = 256
	// 256 entries of at most 64 JSON-escaped code points (6 bytes each) and an
	// indented UUID key stay below this bound.
	maxLabelFile = 128 << 10
	// A generated ID collides with an active grant only by chance; the store's
	// conflict refusal is retried with fresh randomness this many times.
	generatedIDAttempts = 3
	labelWriteAttempts  = 3
)

type labelFile struct {
	Schema string            `json:"schema"`
	Labels map[string]string `json:"labels"`
}

var errLabelRule = domain.Invalid("device label must have 1 to 64 characters and at most 256 UTF-8 bytes after trimming surrounding spaces, and no control or format characters other than the zero-width joiner and non-joiner")

// errLabelFile never names a label. The file is preserved, never replaced.
var errLabelFile = domain.Fail("not_available", "the device label file is unreadable, oversized or not private; repair or remove it")

// cleanLabel trims surrounding Unicode white space and returns the label, or
// refuses it. Letters of every script, digits, spaces, punctuation and emoji
// are allowed. Cc and Cf (CR, LF, TAB, NUL, bidi embeddings, overrides,
// isolates and marks, zero-width space, soft hyphen, BOM, tag characters) are
// not, so a label can never start a new INI line or reorder text. The only
// Cf exceptions are U+200C ZERO WIDTH NON-JOINER, required to spell Persian
// and other scripts, and U+200D ZERO WIDTH JOINER, used by emoji sequences
// such as family and profession emoji: neither moves text or breaks a line.
func cleanLabel(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errLabelRule
	}
	label := strings.TrimSpace(raw)
	if label == "" || len(label) > maxLabelBytes || utf8.RuneCountInString(label) > maxLabelRunes {
		return "", errLabelRule
	}
	for _, r := range label {
		// Valid UTF-8 cannot hold surrogate code points; keep the rule explicit.
		joiner := r == '\U0000200C' || r == '\U0000200D'
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) && !joiner || (r >= 0xd800 && r <= 0xdfff) {
			return "", errLabelRule
		}
	}
	return label, nil
}

// generatedClientID returns KIND-HEX12 from 48 random bits. It is never
// derived from the label and matches the store pattern ^[a-z][a-z0-9-]{0,31}$
// because the caller has already restricted kind to codex or claude.
func generatedClientID(kind string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return kind + "-" + hex.EncodeToString(b[:]), nil
}

// newClientID is replaced only by tests that force a store conflict.
var newClientID = generatedClientID

func conflict(err error) bool {
	var e *domain.Error
	return errors.As(err, &e) && e.Code == "conflict"
}

// labelPath names the label file of exactly this database, for example
// DATA/owner/data/core.db.device-labels.json in a Solo data folder.
func labelPath(database string) (string, error) {
	if !filepath.IsAbs(database) || strings.HasPrefix(database, `\\`) {
		return "", errLabelFile
	}
	database = filepath.Clean(database)
	return filepath.Join(filepath.Dir(database), filepath.Base(database)+labelSuffix), nil
}

// readLabels returns the labels and the exact file image. A missing file is
// no labels (nil image). Any other state is errLabelFile and must be kept.
func readLabels(path string) (map[string]string, []byte, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil, nil
	} else if err != nil {
		return nil, nil, errLabelFile
	}
	raw, err := remoteconn.SecureRead(path, maxLabelFile)
	if err != nil || store.VerifyLocalPrivateFile(path) != nil {
		return nil, nil, errLabelFile
	}
	var f labelFile
	if domain.DecodeExactJSON(raw, &f, maxLabelFile) != nil || f.Schema != labelSchema || f.Labels == nil || len(f.Labels) > maxLabelEntries {
		return nil, nil, errLabelFile
	}
	for id, label := range f.Labels {
		if clean, e := cleanLabel(label); domain.ValidateID(id) != nil || id != strings.ToLower(id) || e != nil || clean != label {
			return nil, nil, errLabelFile
		}
	}
	return f.Labels, raw, nil
}

func encodeLabels(labels map[string]string) ([]byte, error) {
	if len(labels) > maxLabelEntries {
		return nil, domain.Invalid("at most 256 active devices can have labels")
	}
	b, err := json.MarshalIndent(labelFile{Schema: labelSchema, Labels: labels}, "", "  ")
	if err != nil || len(b) >= maxLabelFile {
		return nil, domain.Invalid("device labels exceed their file bound")
	}
	return append(b, '\n'), nil
}

// publishLabels creates a new owner-only file without replacing anything, or
// replaces exactly the image previous through a private temporary in the same
// directory. The replaced file passed the private-file check when previous was
// read; the caller reads the result back through the same check.
func publishLabels(path string, previous []byte, labels map[string]string) error {
	b, err := encodeLabels(labels)
	if err != nil {
		return err
	}
	if previous == nil {
		return remoteconn.WritePrivateAtomic(path, b)
	}
	if err = store.EnsureLocalPrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return remoteconn.WriteMetadata(path, b, previous)
}

// rewriteLabels applies edit with optimistic concurrency: a replacement is
// published only over the exact image edit saw, and a concurrent change is
// retried a bounded number of times. A file that cannot be read is never
// replaced. edit returns nil to leave the file unchanged.
func rewriteLabels(path string, edit func(map[string]string) (map[string]string, error)) error {
	for range labelWriteAttempts {
		current, image, err := readLabels(path)
		if err != nil {
			return err
		}
		next, err := edit(maps.Clone(current))
		if err != nil || next == nil {
			return err
		}
		if err = publishLabels(path, image, next); err == nil {
			return nil
		}
		var e *domain.Error
		if errors.As(err, &e) && e.Code == "invalid_argument" {
			return err
		}
		if _, now, e := readLabels(path); e != nil || bytes.Equal(now, image) {
			return domain.Fail("not_available", "the device label file could not be written")
		}
	}
	return domain.Fail("not_available", "device labels changed concurrently; try again")
}

// setLabel records (label != "") or clears the label of one active grant. The
// file is read before the live list, so an entry that another command wrote
// after its grant became active is still active here and survives. Entries of
// grants that are no longer active in this store are dropped on every write.
func setLabel(ctx context.Context, c setup.Config, path, id, label string) error {
	err := rewriteLabels(path, func(current map[string]string) (map[string]string, error) {
		devices, err := activeDevices(ctx, c)
		if err != nil {
			return nil, err
		}
		next := map[string]string{}
		found := false
		for _, d := range devices {
			found = found || d.ID == id
			if v, ok := current[d.ID]; ok {
				next[d.ID] = v
			}
		}
		if !found {
			return nil, domain.Fail("policy_rejected", "no active device in this project has this grant ID")
		}
		if label == "" {
			delete(next, id)
		} else {
			next[id] = label
		}
		if maps.Equal(next, current) {
			return nil, nil
		}
		return next, nil
	})
	if err != nil {
		return err
	}
	if got, _, e := readLabels(path); e != nil || got[id] != label {
		return domain.Fail("not_available", "the saved device label could not be verified")
	}
	return nil
}

// dropLabel removes the entry of a grant that was just revoked. It needs no
// list: a revoked grant never becomes active again.
func dropLabel(path, id string) error {
	err := rewriteLabels(path, func(current map[string]string) (map[string]string, error) {
		if _, ok := current[id]; !ok {
			return nil, nil
		}
		delete(current, id)
		return current, nil
	})
	if err != nil {
		return err
	}
	if got, _, e := readLabels(path); e != nil || got[id] != "" {
		return domain.Fail("not_available", "the removed device label could not be verified")
	}
	return nil
}
