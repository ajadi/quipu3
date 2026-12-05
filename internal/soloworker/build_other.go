//go:build !windows

package soloworker

import "context"

func verifyWorkerBuild(ctx context.Context, _ Config) (func(), error) {
	return func() {}, ctx.Err()
}
