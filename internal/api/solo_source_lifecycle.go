package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// applySoloSourceLifecycle is correct kind source_lifecycle (FRESH-3): the
// owner ends (expire) or withdraws (retract) the current version of an
// Assertion, such as a reported note. It calls the existing owner-only
// ApplySourceLifecycle unchanged, so authority, WritePolicy admission, the
// current-version CAS and the receipt ledger are those of the Go API; the
// envelope command_id is that ledger's command identity, so repeating the same
// command returns the first receipt and changed arguments conflict.
func (s *AuthorizedService) applySoloSourceLifecycle(ctx context.Context, selector scopepolicy.Selector, commandID string, args domain.SoloSourceLifecycle) (domain.SourceLifecycleReceipt, error) {
	request, err := args.Request(commandID)
	if err != nil {
		return domain.SourceLifecycleReceipt{}, err
	}
	return s.ApplySourceLifecycle(ctx, &selector, request)
}
