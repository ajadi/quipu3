//go:build (!linux || !amd64) && !windows

package store

import "context"

func (cutoverLocalAuthoritySource) WithCurrent(ctx context.Context, _ func(string, cutoverAuthorityPolicy) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errCutoverFenceUnsupported
}
