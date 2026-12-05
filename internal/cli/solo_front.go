package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloFront is the client's side of an attached solo-serve process
// (TASK-146, 146a): it relays the client's MCP frames to the serving process
// and, when that process stops, moves the session to the next one.
//
// A stdio client starts its server once and cannot be told to start another,
// so the session must survive the serving process: the first client to leave
// takes the owner lease with it. The front keeps what a new server needs to
// know (the client's initialize exchange) and replays it. A call that was
// waiting for its answer when the server stopped is answered with an error
// that says its outcome is unknown: it is never repeated on the client's
// behalf, because the first attempt may have been applied.
type soloFront struct {
	out   io.Writer
	outMu sync.Mutex

	mu          sync.Mutex
	initialize  []byte            // the client's initialize request
	initialized []byte            // its notifications/initialized
	calls       map[string][]byte // client requests waiting for a response, by raw id
	replayed    map[string]int    // responses to drop: answers to a replayed initialize
	asked       map[string]bool   // requests of the current server waiting for the client
}

// soloFrontLimit bounds one frame from the client, as the server's own
// reader does; a server frame is bounded by the server.
const soloFrontLimit = 1024 * 1024

const soloFrontLost = "the serving quipu3 process stopped before answering; the call may or may not have been applied"

type soloFrontRefusal struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   soloFrontError  `json:"error"`
}

type soloFrontError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type soloFrontHead struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

func soloFrontID(head soloFrontHead) (string, bool) {
	id := string(bytes.TrimSpace(head.ID))
	return id, id != "" && id != "null"
}

func soloFrontFrame(r *bufio.Reader, limit int) ([]byte, error) {
	var frame []byte
	for {
		part, err := r.ReadSlice('\n')
		frame = append(frame, part...)
		if limit > 0 && len(frame) > limit {
			return nil, errors.New("frame is too long")
		}
		if err == nil {
			return frame, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && len(frame) != 0 {
				// A last frame without its newline, as the server's own
				// reader accepts it; the next read reports the end.
				return append(frame, '\n'), nil
			}
			return nil, err
		}
	}
}

// run relays between the client and the backends connect returns, one after
// another, until the client disconnects (nil), ctx ends, or no backend can be
// reached (connect's error).
func (f *soloFront) run(ctx context.Context, in io.Reader, connect func(context.Context) (io.ReadWriteCloser, error)) error {
	f.calls, f.replayed, f.asked = map[string][]byte{}, map[string]int{}, map[string]bool{}
	type frame struct {
		data []byte
		err  error
	}
	client := make(chan frame)
	done := make(chan struct{})
	defer close(done)
	go func() {
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			data, err := soloFrontFrame(reader, soloFrontLimit)
			select {
			case client <- frame{data, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		backend, err := connect(ctx)
		if err != nil {
			// Calls sent while no server could be found get their answer too.
			f.abandon()
			return err
		}
		lost := make(chan struct{})
		var clientGone atomic.Bool
		go func() {
			defer close(lost)
			clientGone.Store(!f.fromServer(bufio.NewReaderSize(backend, 64*1024)))
		}()
		if err = f.replay(backend); err == nil {
			err = func() error {
				for {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-lost:
						return errSoloFrontLost
					case next := <-client:
						if errors.Is(next.err, io.EOF) {
							// The client left.
							return nil
						}
						if next.err != nil {
							return domain.Invalid("the client sent a frame no server accepts: " + next.err.Error())
						}
						if f.fromClient(next.data) {
							if _, err := backend.Write(next.data); err != nil {
								return errSoloFrontLost
							}
						}
					}
				}
			}()
		}
		backend.Close()
		<-lost
		if clientGone.Load() {
			// Nobody reads the answers any more: there is no session to move.
			return nil
		}
		if !errors.Is(err, errSoloFrontLost) {
			return err
		}
		f.abandon()
	}
}

var errSoloFrontLost = errors.New("serving process lost")

// replay introduces the client to a server it has not met.
func (f *soloFront) replay(backend io.Writer) error {
	f.mu.Lock()
	first, second := f.initialize, f.initialized
	if first != nil {
		var head soloFrontHead
		_ = json.Unmarshal(first, &head)
		// The client has its answer already, unless the lost server never gave one.
		if id, ok := soloFrontID(head); ok && f.calls[id] == nil {
			f.replayed[id]++
		}
	}
	f.mu.Unlock()
	for _, data := range [][]byte{first, second} {
		if data == nil {
			break
		}
		if _, err := backend.Write(data); err != nil {
			return errSoloFrontLost
		}
	}
	return nil
}

// fromClient records a client frame and reports whether to forward it. A
// frame that is not one JSON-RPC object (a batch, which the server refuses
// anyway) is forwarded unrecorded.
func (f *soloFront) fromClient(data []byte) bool {
	var head soloFrontHead
	if json.Unmarshal(data, &head) != nil {
		return true
	}
	id, identified := soloFrontID(head)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case head.Method == "initialize" && identified:
		f.initialize = bytes.Clone(data)
		f.calls[id] = head.ID
	case head.Method == "notifications/initialized":
		f.initialized = bytes.Clone(data)
	case head.Method != "" && identified:
		f.calls[id] = head.ID
	case head.Method == "" && identified:
		// An answer to a server request: only the server that asked wants it.
		if !f.asked[id] {
			return false
		}
		delete(f.asked, id)
	}
	return true
}

// fromServer relays the current server's frames until it stops (true) or the
// client no longer takes them (false).
func (f *soloFront) fromServer(r *bufio.Reader) bool {
	for {
		data, err := soloFrontFrame(r, 0)
		if err != nil {
			return true
		}
		var head soloFrontHead
		if json.Unmarshal(data, &head) == nil {
			if id, identified := soloFrontID(head); identified {
				f.mu.Lock()
				drop := false
				if head.Method != "" {
					f.asked[id] = true
				} else if f.replayed[id] > 0 {
					f.replayed[id]--
					drop = true
				} else {
					delete(f.calls, id)
				}
				f.mu.Unlock()
				if drop {
					continue
				}
			}
		}
		if f.write(data) != nil {
			return false
		}
	}
}

func (f *soloFront) write(data []byte) error {
	f.outMu.Lock()
	defer f.outMu.Unlock()
	_, err := f.out.Write(data)
	return err
}

// abandon answers every call the lost server left open and forgets what only
// that server knew.
func (f *soloFront) abandon() {
	f.mu.Lock()
	calls := f.calls
	f.calls, f.replayed, f.asked = map[string][]byte{}, map[string]int{}, map[string]bool{}
	if f.initialize != nil {
		var head soloFrontHead
		_ = json.Unmarshal(f.initialize, &head)
		// An unanswered initialize is replayed, and the next server answers it.
		if id, ok := soloFrontID(head); ok && calls[id] != nil {
			f.calls[id] = calls[id]
			delete(calls, id)
		}
	}
	f.mu.Unlock()
	for _, id := range calls {
		response, err := json.Marshal(soloFrontRefusal{Version: "2.0", ID: id, Error: soloFrontError{Code: -32000, Message: soloFrontLost}})
		if err == nil {
			_ = f.write(append(response, '\n'))
		}
	}
}
