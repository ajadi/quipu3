package store

import "errors"

// Missing or inconsistent normalized source images refuse native mutation.
var errErasureBasisSourceProjection = errors.New("erasure basis source projection mismatch")
