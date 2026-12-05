package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
)

var cutoverTargetJournalMagic = []byte{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7}

type cutoverTargetRecoveryFile struct {
	Identity cutoverTargetIdentity
	Size     int64
	SHA256   string
}

type cutoverTargetRecovery struct {
	Target, Journal cutoverTargetRecoveryFile
	Hot             bool
	OriginalPages   uint32
}

// The rollback journal does not encode its database inode. Its provenance must
// come from the prior SQLiteStarted receipt, exact pinned target and protected
// namespace with trusted/quiescent privileged writers. This bounded format check
// only excludes unsupported recovery shapes; SQLite alone replays journal pages.
// In particular, a super-journal can name other databases, outside our authority.
func cutoverTargetJournalShape(file io.ReaderAt, size int64) (bool, error) {
	if size < 0 || size > cutoverTargetMaxBytes {
		return false, errCutoverTarget
	}
	if size >= 8 {
		var tail [8]byte
		if _, err := file.ReadAt(tail[:], size-8); err != nil || bytes.Equal(tail[:], cutoverTargetJournalMagic) {
			return false, errCutoverTarget
		}
	}
	if size == 0 {
		return false, nil
	}
	var header [28]byte
	n := min(size, int64(len(header)))
	if _, err := file.ReadAt(header[:n], 0); err != nil {
		return false, errCutoverTarget
	}
	// SQLite ignores a zero initial header. It may remain after a pre-spill
	// process death, or interruption of a completed rollback's invalidation.
	if bytes.Equal(header[:min(n, 8)], make([]byte, min(n, 8))) {
		return false, nil
	}
	if n != int64(len(header)) || !bytes.Equal(header[:8], cutoverTargetJournalMagic) {
		return false, errCutoverTarget
	}
	pages := int64(binary.BigEndian.Uint32(header[16:20]))
	sector := int64(binary.BigEndian.Uint32(header[20:24]))
	page := int64(binary.BigEndian.Uint32(header[24:28]))
	if page < 512 || page > 65536 || page&(page-1) != 0 || sector < 512 || sector > 65536 || sector&(sector-1) != 0 || size < sector || pages > cutoverTargetMaxBytes/page {
		return false, errCutoverTarget
	}
	count := int64(binary.BigEndian.Uint32(header[8:12]))
	if count != 0xffffffff && count > (size-sector)/(page+8) {
		return false, errCutoverTarget
	}
	return true, nil
}

func cutoverTargetRecoveryHash(ctx context.Context, file io.ReaderAt, size int64) (string, error) {
	if size < 0 || size > cutoverTargetMaxBytes {
		return "", errCutoverTarget
	}
	hash := sha256.New()
	var buffer [64 << 10]byte
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := min(int64(len(buffer)), size-offset)
		if _, err := file.ReadAt(buffer[:n], offset); err != nil {
			return "", errCutoverTarget
		}
		_, _ = hash.Write(buffer[:n])
		offset += n
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
