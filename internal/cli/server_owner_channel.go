package cli

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// ServerOwnerBinding reads configuration without opening the live database.
// Authority comes from the serving Core and the private-channel proof, never
// from these fields. An explicit DB override cannot redirect this local channel.
func ServerOwnerBinding(project, database string) (core, scope string, err error) {
	loc, err := resolve(project, "project", database, false)
	if err != nil {
		return "", "", err
	}
	bound, e := filepath.Abs(loc.connection.Database)
	if e != nil || loc.connection.Mode != "local" || loc.newConfig != nil || loc.dbPath != filepath.Clean(bound) {
		return "", "", domain.Invalid("live management requires the existing local binding")
	}
	return loc.connection.CoreID, "project:" + loc.scope.ProjectID, nil
}

func DialServerOwner(ctx context.Context, core string) (net.Conn, error) {
	if domain.ValidateID(core) != nil {
		return nil, domain.Invalid("invalid Core identity")
	}
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return nil, err
	}
	return soloAttachDial(ctx, root, core+".admin")
}

type serverOwnerChannel struct {
	channel *soloAttachServer
	cancel  context.CancelFunc
	done    chan struct{}
	once    sync.Once
}

func (c *serverOwnerChannel) Close() error {
	c.once.Do(func() { c.cancel(); c.channel.close(); <-c.done })
	return nil
}

// ListenServerOwner reuses Solo's exact private-directory challenge proof,
// framing and session bounds, but on a distinct owner-control socket. Its
// callback is installed only by the separate server binary. No TCP listener,
// bearer credential, caller-selected principal or owner MCP tool is involved.
func ListenServerOwner(ctx context.Context, owner *ServerOwner, use func(context.Context, io.ReadWriter)) (io.Closer, error) {
	if owner == nil || owner.Store == nil || use == nil {
		return nil, domain.Invalid("local owner control requires an owned Core")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return nil, err
	}
	if err = owner.Store.VerifyLocalOwner(principal); err != nil {
		return nil, err
	}
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return nil, err
	}
	s, err := soloAttachListen(root, owner.Store.Identity()+".admin", nil)
	if err != nil {
		return nil, err
	}
	serving, cancel := context.WithCancel(ctx)
	c := &serverOwnerChannel{channel: s, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(c.done)
		stop := context.AfterFunc(serving, func() { s.listener.Close() })
		defer stop()
		for {
			conn, err := s.listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			admit := !s.closed && s.pending < soloAttachPending
			if admit {
				s.pending++
				s.conns[conn] = struct{}{}
				s.wait.Add(1)
			}
			s.mu.Unlock()
			if !admit {
				conn.Close()
				continue
			}
			go func() {
				defer s.wait.Done()
				defer conn.Close()
				defer func() { s.mu.Lock(); s.pending--; delete(s.conns, conn); s.mu.Unlock() }()
				if owner.Store.VerifyLocalOwner(principal) != nil || s.prove(conn) != nil || owner.Store.VerifyLocalOwner(principal) != nil {
					return
				}
				request, finish := context.WithTimeout(serving, 10*time.Second)
				defer finish()
				if conn.SetDeadline(time.Now().Add(10*time.Second)) != nil {
					return
				}
				use(request, conn)
			}()
		}
	}()
	return c, nil
}
