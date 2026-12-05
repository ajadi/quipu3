//go:build !windows

package store

func cutoverLocalAuthorityRoot() string { return cutoverAuthorityRoot }
