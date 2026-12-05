//go:build !windows

package winservice

import "errors"

func Run([]string) error { return errors.New("E_SERVICE_PLATFORM") }
