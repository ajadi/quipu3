//go:build !linux

package solohost

func detachedHostDiagnostics() func() { return func() {} }
