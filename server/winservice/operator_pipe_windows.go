//go:build windows

package winservice

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"runtime"
	"sync"
	"time"

	winio "github.com/Microsoft/go-winio"
	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
)

const operatorVersion = "quipu-service-operator/v1"
const operatorFrameLimit = 8192

// FILE_WRITE_DATA, not GENERIC_WRITE/FILE_APPEND_DATA: the operator must not
// obtain FILE_CREATE_PIPE_INSTANCE authority from the exchange ACE.
const operatorPipeRights = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE

type OperatorRequest struct {
	Version     string `json:"version"`
	InstallID   string `json:"install_id"`
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	ClientID    string `json:"client_id,omitempty"`
	ClientKind  string `json:"client_kind,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
	GrantID     string `json:"grant_id,omitempty"`
}

// No token or caller-selected service filesystem path is permitted on the
// control channel. Handoff is a separately verified recipient-readable file.
type OperatorReply struct {
	Version        string `json:"version"`
	InstallID      string `json:"install_id"`
	OperationID    string `json:"operation_id"`
	Status         string `json:"status"`
	Code           string `json:"code,omitempty"`
	GrantID        string `json:"grant_id,omitempty"`
	PackageSHA     string `json:"package_sha256,omitempty"`
	CertificateSHA string `json:"certificate_sha256,omitempty"`
	Expires        string `json:"expires,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	RevokeRequired bool   `json:"revoke_required,omitempty"`
}

type pipeDescriptor interface{ Fd() uintptr }

var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// Must follow the one frame read on this same pipe. Never let the caller's
// identification token reach Core or handoff filesystem operations.
func pipeSenderSID(conn net.Conn) (string, error) {
	file, ok := conn.(pipeDescriptor)
	if !ok {
		return "", serviceError("E_OPERATOR_PIPE")
	}
	runtime.LockOSThread()
	h := windows.Handle(file.Fd())
	okCall, _, _ := impersonateNamedPipeClient.Call(uintptr(h))
	if okCall == 0 {
		runtime.UnlockOSThread()
		return "", serviceError("E_OPERATOR_IDENTITY")
	}
	var token windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
	var sid string
	if err == nil {
		user, e := token.GetTokenUser()
		token.Close()
		if e != nil {
			err = e
		} else {
			sid = user.User.Sid.String()
		}
	}
	if windows.RevertToSelf() != nil {
		// Do not run privileged work or release an impersonating thread to Go.
		// Goexit terminates this connection goroutine and its locked OS thread.
		runtime.Goexit()
	}
	runtime.UnlockOSThread()
	if err != nil || sid == "" {
		return "", serviceError("E_OPERATOR_IDENTITY")
	}
	return sid, nil
}

func verifyPipeServer(conn net.Conn, expectedSID string) error {
	file, ok := conn.(pipeDescriptor)
	if !ok {
		return serviceError("E_OPERATOR_PIPE")
	}
	sd, e := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return serviceError("E_OPERATOR_SERVER")
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || owner.String() != expectedSID {
		return serviceError("E_OPERATOR_SERVER")
	}
	return nil
}

func readOperatorFrame(r io.Reader, into any) error {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 1024), operatorFrameLimit)
	if !scan.Scan() || domain.DecodeExactJSON(scan.Bytes(), into, operatorFrameLimit) != nil {
		return serviceError("E_OPERATOR_FRAME")
	}
	return nil
}
func validOperatorRequest(p Plan, r OperatorRequest) bool {
	if r.Version != operatorVersion || r.InstallID != p.InstallID || domain.ValidateID(r.OperationID) != nil {
		return false
	}
	switch r.Action {
	case "issue":
		return clientIDValid(r.ClientID) && (r.ClientKind == "codex" || r.ClientKind == "claude") && r.TTLSeconds >= 60 && r.TTLSeconds <= 86400 && r.GrantID == ""
	case "revoke":
		return domain.ValidateID(r.GrantID) == nil && r.ClientID == "" && r.ClientKind == "" && r.TTLSeconds == 0
	case "status":
		return r.ClientID == "" && r.ClientKind == "" && r.TTLSeconds == 0 && r.GrantID == ""
	}
	return false
}
func clientIDValid(s string) bool {
	if len(s) < 1 || len(s) > 32 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

type operatorListener struct {
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	sessions chan struct{}
}

func (s *operatorListener) Close() error { s.cancel(); e := s.listener.Close(); s.wg.Wait(); return e }

func listenOperator(ctx context.Context, p Plan, handle func(context.Context, OperatorRequest) OperatorReply) (io.Closer, error) {
	if !operatorSIDPattern.MatchString(p.OperatorSID) || p.OperatorSID == p.ServiceSID {
		return nil, serviceError("E_OPERATOR_BINDING")
	}
	return listenOperatorEndpoint(ctx, p, handle)
}

// Kept private so same-account native transport tests cannot become a
// production alternative to the distinct virtual-account/operator binding.
func listenOperatorEndpoint(ctx context.Context, p Plan, handle func(context.Context, OperatorRequest) OperatorReply) (io.Closer, error) {
	sid, e := tokenSID()
	if e != nil || sid != p.ServiceSID {
		return nil, serviceError("E_SERVICE_ACCOUNT")
	}
	sddl := "O:" + p.ServiceSID + "D:P(A;;FA;;;" + p.ServiceSID + ")(A;;FA;;;SY)(A;;0x00120083;;;" + p.OperatorSID + ")"
	listener, e := winio.ListenPipe(p.PipeName(), &winio.PipeConfig{SecurityDescriptor: sddl, InputBufferSize: 4096, OutputBufferSize: 4096})
	if e != nil {
		return nil, serviceError("E_OPERATOR_LISTEN")
	}
	serving, cancel := context.WithCancel(ctx)
	s := &operatorListener{listener: listener, cancel: cancel, sessions: make(chan struct{}, 4)}
	context.AfterFunc(serving, func() { listener.Close() })
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			select {
			case s.sessions <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.sessions }()
				defer conn.Close()
				stopClose := context.AfterFunc(serving, func() { conn.Close() })
				defer stopClose()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				var request OperatorRequest
				if readOperatorFrame(conn, &request) != nil {
					return
				}
				peer, e := pipeSenderSID(conn)
				if e != nil || peer != p.OperatorSID || !validOperatorRequest(p, request) {
					return
				}
				use, done := context.WithTimeout(serving, 8*time.Second)
				defer done()
				reply := handle(use, request)
				reply.Version, reply.InstallID, reply.OperationID = operatorVersion, p.InstallID, request.OperationID
				b, e := json.Marshal(reply)
				if e != nil || len(b) > operatorFrameLimit/2 {
					return
				}
				_, _ = conn.Write(append(b, '\n'))
			}()
		}
	}()
	return s, nil
}

func callOperator(ctx context.Context, p Plan, r OperatorRequest) (OperatorReply, error) {
	var zero OperatorReply
	sid, e := tokenSID()
	if e != nil || sid != p.OperatorSID || !validOperatorRequest(p, r) {
		return zero, serviceError("E_OPERATOR_BINDING")
	}
	limited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, e := winio.DialPipeAccessImpLevel(limited, p.PipeName(), uint32(operatorPipeRights), winio.PipeImpLevelIdentification)
	if e != nil {
		return zero, serviceError("E_OPERATOR_CONNECT")
	}
	defer conn.Close()
	if verifyPipeServer(conn, p.ServiceSID) != nil {
		return zero, serviceError("E_OPERATOR_SERVER")
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if json.NewEncoder(conn).Encode(r) != nil {
		return zero, serviceError("E_OPERATOR_OUTCOME_UNKNOWN")
	}
	var reply OperatorReply
	if readOperatorFrame(conn, &reply) != nil || reply.Version != operatorVersion || reply.InstallID != p.InstallID || reply.OperationID != r.OperationID {
		return zero, serviceError("E_OPERATOR_OUTCOME_UNKNOWN")
	}
	return reply, nil
}
