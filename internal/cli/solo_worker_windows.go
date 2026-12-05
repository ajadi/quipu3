package cli

import (
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// The package build links the digests of the hardened worker and of its build
// receipt into quipu3 (-ldflags -X, tooling/solo-package). On Windows a file's
// owner and ACL do not show how it was built, so trust comes from these pins:
// the worker layer hashes the receipt and the worker image against them,
// under a held handle, immediately before every launch. A quipu3 built without
// the pins serves everything except integrity steps.
var (
	soloWorkerSHA256        string
	soloWorkerReceiptSHA256 string
)

const soloWorkerReceiptName = "quipu-solo-integrity.receipt.json"

func soloServeWorkerTrust(cfg *soloworker.Config) error {
	if soloWorkerSHA256 == "" || soloWorkerReceiptSHA256 == "" {
		return domain.Fail("not_available", "this build pins no trusted integrity worker")
	}
	cfg.BuildProof = &soloworker.BuildProof{
		ReceiptPath:   filepath.Join(filepath.Dir(cfg.Executable), soloWorkerReceiptName),
		ReceiptSHA256: soloWorkerReceiptSHA256,
		WorkerSHA256:  soloWorkerSHA256,
	}
	return nil
}
