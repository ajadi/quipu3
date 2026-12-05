//go:build !windows && !linux

package solosettings

import "errors"

func moveNew(string, string) error {
	return errors.New("Solo settings publication is unsupported on this OS")
}
