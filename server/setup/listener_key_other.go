//go:build !windows

package setup

import "os"

func listenerKeyIsPrivate(_ *os.File, info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0
}
