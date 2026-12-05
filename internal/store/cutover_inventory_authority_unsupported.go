//go:build (!linux || !amd64) && !windows

package store

import "context"

func prepareCutoverInventoryAuthority(ctx context.Context, spec cutoverInventoryAuthoritySpec) (*cutoverInventoryAuthorityScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errCutoverFenceUnsupported
}
