package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
)

// The local channel of solo-serve (TASK-146, 146a). A store has one owning
// process; further clients of the same owner attach to it instead of being
// refused. The channel is a Unix-domain socket beside the owner leases, or
// a Windows user-owned pipe when the socket address exceeds the OS limit.
//
// Authority. The local owner is whoever can add a file to that directory:
// that ability already lets a process hold or fake the exclusive owner lease
// (store.LocalOwnerRoot). An attaching client therefore proves exactly this:
// the server names a fresh random file, the client creates it there, and the
// server finds it. A process that can only reach or read the socket attaches
// to nothing. No request field, environment value or peer claim takes part.
//
// An attached session is the same local owner as the serving process, over
// its own MCP server and publication fence; the server's wire ends at the
// socket, and the attached process is the client's side of it.

const (
	soloAttachHandshake = 5 * time.Second
	soloAttachLine      = 256
	// Sessions are few (one per client of one owner); the bounds only keep a
	// process that cannot prove itself from holding the server's resources.
	soloAttachSessions = 16
	soloAttachPending  = 8
	// One frame to a client that reads at all is written far sooner.
	soloAttachWrite = 30 * time.Second
	// A socket address holds about a hundred bytes on both platforms.
	soloAttachPath = 100
)

func soloAttachSocket(root, identity string) string {
	return filepath.Join(root, identity+".sock")
}

func soloAttachProof(root, identity, challenge string) string {
	return filepath.Join(root, identity+".attach-"+challenge)
}

type soloAttachHello struct {
	Channel   int    `json:"quipu_local"`
	Challenge string `json:"challenge"`
}

type soloAttachReply struct {
	Proof    string `json:"proof,omitempty"`
	Attached bool   `json:"attached,omitempty"`
}

// soloAttachReadLine reads one short line byte by byte: nothing after the
// newline may be consumed, since the MCP stream follows on the same socket.
func soloAttachReadLine(r io.Reader, v any) error {
	line := make([]byte, 0, soloAttachLine)
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] == '\n' {
			return json.Unmarshal(line, v)
		}
		if len(line) == soloAttachLine {
			return errors.New("local channel line is too long")
		}
		line = append(line, b[0])
	}
}

func soloAttachWriteLine(w io.Writer, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// soloAttachServer accepts attached sessions for the process that holds the
// owner lease of identity.
type soloAttachServer struct {
	root, identity string
	listener       net.Listener
	service        *api.AuthorizedService
	// skill is offered by every attached session, as by the serving one;
	// set before serve, never after.
	skill *memmcp.Skill

	mu       sync.Mutex
	pending  int
	sessions int
	conns    map[net.Conn]struct{}
	closed   bool
	wait     sync.WaitGroup
}

// soloAttachListen opens the channel. The caller holds the owner lease, so a
// socket file left under this name belongs to no live server.
func soloAttachListen(root, identity string, service *api.AuthorizedService) (*soloAttachServer, error) {
	path := soloAttachSocket(root, identity)
	if len(path) > soloAttachPath && runtime.GOOS != "windows" {
		return nil, domain.Fail("not_available", "the home directory path is too long for a local channel")
	}
	if len(path) <= soloAttachPath {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, domain.Fail("not_available", "the local channel of a previous server cannot be removed")
		}
	}
	// Proof files of handshakes a previous server did not finish.
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), identity+".attach-") || strings.HasPrefix(entry.Name(), identity+".pipe-server.attach-") {
				os.Remove(filepath.Join(root, entry.Name()))
			}
		}
	}
	var listener net.Listener
	var err error
	if len(path) > soloAttachPath {
		listener, err = listenLongSoloPath(path)
	} else {
		listener, err = net.Listen("unix", path)
	}
	if err != nil {
		return nil, domain.Fail("not_available", "the local channel cannot be opened")
	}
	return &soloAttachServer{root: root, identity: identity, listener: listener, service: service, conns: map[net.Conn]struct{}{}}, nil
}

// serve accepts sessions until ctx ends or the listener closes.
func (s *soloAttachServer) serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { s.listener.Close() })
	defer stop()
	for {
		conn, err := s.listener.Accept()
		if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
			return
		}
		if err != nil {
			// Out of descriptors, for one: the channel stays for later clients.
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		s.mu.Lock()
		admit := !s.closed && s.pending < soloAttachPending && s.sessions < soloAttachSessions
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
		go s.session(ctx, conn)
	}
}

func (s *soloAttachServer) session(ctx context.Context, conn net.Conn) {
	defer s.wait.Done()
	attached := false
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		if attached {
			s.sessions--
		} else {
			s.pending--
		}
		s.mu.Unlock()
	}()
	if s.prove(conn) != nil {
		return
	}
	s.mu.Lock()
	s.pending--
	s.sessions++
	attached = true
	s.mu.Unlock()
	// Each session has its own MCP server over the one authorized service:
	// its own publication fence, request lifetimes, tasks and owner-confirmation
	// key, and the same skill.
	server, err := memmcp.NewAuthorizedOptions(s.service, memmcp.AuthorizedOptions{Skill: s.skill, Tasks: true, OwnerConfirmation: true})
	if err != nil {
		return
	}
	// The session ends with its client (EOF) or with the serving process.
	stream := soloAttachStream{conn}
	_ = server.Run(ctx, stream, stream)
}

// soloAttachStream bounds every write to an attached client. A protected
// response is written while the Core's authority is held for reading; a
// client that stopped reading must lose its session, not hold the store
// against every other client.
type soloAttachStream struct{ net.Conn }

func (s soloAttachStream) Write(p []byte) (int, error) {
	if err := s.Conn.SetWriteDeadline(time.Now().Add(soloAttachWrite)); err != nil {
		return 0, err
	}
	return s.Conn.Write(p)
}

// The named-pipe namespace sits outside the owner directory. Before asking
// the client for proof, prove this server can also create a file there.
func (s *soloAttachServer) prove(conn net.Conn) error {
	if len(soloAttachSocket(s.root, s.identity)) > soloAttachPath {
		if err := conn.SetDeadline(time.Now().Add(soloAttachHandshake)); err != nil {
			return err
		}
		if err := soloAttachProve(conn, s.root, s.identity+".pipe-server"); err != nil {
			return err
		}
	}
	return verifySoloPeer(conn, s.root, s.identity)
}

// verifySoloPeer requires the peer to create the fresh file of this challenge.
func verifySoloPeer(conn net.Conn, root, identity string) error {
	if err := conn.SetDeadline(time.Now().Add(soloAttachHandshake)); err != nil {
		return err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	challenge := hex.EncodeToString(nonce[:])
	proof := soloAttachProof(root, identity, challenge)
	// Whatever happens, no proof file of this challenge outlives it.
	defer os.Remove(proof)
	if err := soloAttachWriteLine(conn, soloAttachHello{Channel: 1, Challenge: challenge}); err != nil {
		return err
	}
	var reply soloAttachReply
	if err := soloAttachReadLine(conn, &reply); err != nil {
		return err
	}
	info, err := os.Lstat(proof)
	if reply.Proof != "created" || err != nil || !info.Mode().IsRegular() {
		return errors.New("local ownership was not proven")
	}
	if err = soloAttachWriteLine(conn, soloAttachReply{Attached: true}); err != nil {
		return err
	}
	return conn.SetDeadline(time.Time{})
}

// close ends every session and removes the channel.
func (s *soloAttachServer) close() {
	s.mu.Lock()
	s.closed = true
	for conn := range s.conns {
		conn.Close()
	}
	s.mu.Unlock()
	s.listener.Close()
	s.wait.Wait()
}

// soloAttachDial attaches to the server that holds the owner lease of
// identity and returns the MCP stream. root must come from
// store.LocalOwnerRoot: the socket in it was created by a local owner.
func soloAttachDial(ctx context.Context, root, identity string) (net.Conn, error) {
	unavailable := domain.Fail("not_available", "the local core that owns this identity accepts no local clients")
	path := soloAttachSocket(root, identity)
	ctx, cancel := context.WithTimeout(ctx, soloAttachHandshake)
	defer cancel()
	var conn net.Conn
	var err error
	if len(path) > soloAttachPath {
		conn, err = dialLongSoloPath(ctx, path)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "unix", path)
	}
	if err != nil {
		return nil, unavailable
	}
	if len(path) > soloAttachPath {
		err = verifySoloPeer(conn, root, identity+".pipe-server")
	}
	if err == nil {
		err = conn.SetDeadline(time.Now().Add(soloAttachHandshake))
	}
	if err == nil {
		err = soloAttachProve(conn, root, identity)
	}
	if err == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err != nil {
		conn.Close()
		return nil, unavailable
	}
	return conn, nil
}

// soloAttachProve runs the client side: create the file the server named.
func soloAttachProve(conn net.Conn, root, identity string) error {
	var hello soloAttachHello
	if err := soloAttachReadLine(conn, &hello); err != nil {
		return err
	}
	nonce, err := hex.DecodeString(hello.Challenge)
	if hello.Channel != 1 || err != nil || len(nonce) != 32 || hex.EncodeToString(nonce) != hello.Challenge {
		return errors.New("unsupported local channel")
	}
	proof := soloAttachProof(root, identity, hello.Challenge)
	file, err := os.OpenFile(proof, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	file.Close()
	defer os.Remove(proof)
	if err = soloAttachWriteLine(conn, soloAttachReply{Proof: "created"}); err != nil {
		return err
	}
	var reply soloAttachReply
	if err = soloAttachReadLine(conn, &reply); err != nil {
		return err
	}
	if !reply.Attached {
		return errors.New("local ownership was not accepted")
	}
	return nil
}
