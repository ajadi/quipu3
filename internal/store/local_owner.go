package store

import "github.com/ajadi/quipu3/internal/domain"

// Local owner of the packaged stdio server (TASK-144, 144a): the OS user who
// runs the process and privately owns the store files. No owner row is stored;
// whoever could rewrite one could take the file itself. VerifyLocalOwner
// proves ownership from the file system and the exclusive owner lease, and
// refuses with not_available naming the path and the reason.

// LocalPrincipal returns the fixed principal of the running process, derived
// only from its OS identity: never from requests, environment or arguments.
func LocalPrincipal() (string, error) { return localPrincipal() }

// VerifyLocalOwner checks that principal is this process's OS identity, that
// it privately owns the store directory and files, and that this Store holds
// the exclusive owner lease.
func (s *Store) VerifyLocalOwner(principal string) error {
	if s == nil || s.path == "" {
		return domain.Fail("not_available", "local owner verification requires an open store")
	}
	if err := s.OwnerLeaseHeld(); err != nil {
		return err
	}
	current, err := localPrincipal()
	if err != nil {
		return err
	}
	if principal != current {
		return domain.Fail("not_available", "local owner principal does not match this process")
	}
	return verifyLocalOwnerFiles(s.path)
}

// OwnerLeaseHeld reports whether this Store still holds the open lock file of
// its exclusive owner lease (OpenOwned). The OS lock is not revocable while
// the file stays open, so this detects a closed lease, not a stolen one.
func (s *Store) OwnerLeaseHeld() error {
	if s == nil || s.owner == nil || s.owner.file == nil {
		return domain.Fail("policy_rejected", "the exclusive store owner lease is not held")
	}
	if _, err := s.owner.file.Stat(); err != nil {
		return domain.Fail("policy_rejected", "the exclusive store owner lease file is unavailable")
	}
	return nil
}

func localOwnerRefusal(path, reason string) error {
	return domain.Fail("not_available", "store path "+path+" is not privately owned by this OS user: "+reason)
}
