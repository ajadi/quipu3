//go:build windows

package winservice

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/server/setup"
)

func safeResultCode(e error) string {
	if e == nil {
		return ""
	}
	s := e.Error()
	if len(s) < 3 || len(s) > 64 || !strings.HasPrefix(s, "E_") {
		return "E_SERVICE_OPERATION"
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return "E_SERVICE_OPERATION"
		}
	}
	return s
}

var setupResultKeys = []string{"status", "code", "operator_sid", "operation_id", "grant_id", "revoke_required", "access_file", "certificate_file", "endpoint", "phase", "data", "operator", "listen_ip", "tls_ip", "port"}

func writeSetupResult(path string, fields map[string]string) error {
	if !localServicePath(path) || !strings.HasPrefix(strings.ToLower(path), strings.ToLower(filepath.Clean(os.TempDir()))+"\\") {
		return serviceError("E_SERVICE_RESULT")
	}
	sid, e := tokenSID()
	if e != nil {
		return e
	}
	parent, e := openCheckedPath(filepath.Dir(path), true, false, sid, "")
	if e != nil {
		return e
	}
	defer parent.Close()
	text := "[result]\r\n"
	for _, key := range setupResultKeys {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return serviceError("E_SERVICE_RESULT")
		}
		text += key + "=" + value + "\r\n"
	}
	units := utf16.Encode([]rune(text))
	b := make([]byte, 2+len(units)*2)
	b[0], b[1] = 0xff, 0xfe
	for i, v := range units {
		binary.LittleEndian.PutUint16(b[2+i*2:], v)
	}
	return newServiceFile(path, b, "")
}

// RunSetupCommand is the native installer/access caller. Arguments and results
// are metadata only. Tokens are generated inside Core and retained in protected
// files; they never occur in command lines, INI results or the control pipe.
func RunSetupCommand(ctx context.Context, args []string, serverPin string) int {
	if len(args) > 0 && args[0] == "--list-listener-addresses-stdio" {
		return writeListenerAddresses(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "--validate-listener" {
		return validateListenerArgs(args[1:])
	}
	f := flag.NewFlagSet("Quipu service setup", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	action := f.String("action", "", "")
	program := f.String("program", "", "")
	data := f.String("data", "", "")
	account := f.String("operator", "", "")
	ip := f.String("listen-ip", "127.0.0.1", "")
	tlsIP := f.String("tls-ip", "", "")
	port := f.Int("port", 8765, "")
	result := f.String("result", "", "")
	cid := f.String("client-id", "", "")
	kind := f.String("kind", "", "")
	ttl := f.Int("ttl", 3600, "")
	operation := f.String("operation", "", "")
	grant := f.String("grant-id", "", "")
	accessSHA := f.String("access-sha", "", "")
	destination := f.String("destination", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return 2
	}
	fields := map[string]string{"status": "ERROR"}
	var problem error
	switch *action {
	case "describe":
		var r installReceipt
		r, problem = readInstallReceipt(*program)
		if problem == nil {
			fields["data"], fields["operator"], fields["listen_ip"], fields["tls_ip"], fields["port"] = r.Plan.Data, r.Plan.OperatorName, r.Plan.ListenIP, r.Plan.TLSIP, strconv.Itoa(r.Plan.Port)
		}
	case "validate":
		if _, _, v := setup.ParseListenerInput(*ip, *tlsIP, *port); v != setup.ListenerInputValid {
			problem = serviceError("E_SERVICE_LISTENER")
		}
	case "operator":
		var sid string
		sid, problem = ResolveOperator(*account)
		if problem == nil {
			fields["operator_sid"] = sid
		}
	case "prepare":
		var sid string
		sid, problem = ResolveOperator(*account)
		if problem == nil {
			id, e := newUUID()
			problem = e
			self, e := os.Executable()
			if e != nil {
				problem = serviceError("E_SERVICE_HELPER")
			}
			var helperHash string
			if problem == nil {
				h, e := os.Open(self)
				if e != nil {
					problem = serviceError("E_SERVICE_HELPER")
				} else {
					helperHash, problem = hashHeld(h)
					h.Close()
				}
			}
			if problem == nil {
				_, problem = PrepareInstall(Plan{Schema: PlanSchema, InstallID: id, ServiceName: DefaultServiceName, Program: *program, Data: *data, OperatorSID: sid, OperatorName: *account, ListenIP: *ip, TLSIP: *tlsIP, Port: *port, ServerSHA: serverPin, HelperSHA: helperHash, AccessSHA: *accessSHA})
			}
		}
	case "install":
		problem = InstallPrepared(ctx, *program)
	case "remove":
		problem = RemoveService(ctx, *program)
	case "issue", "status", "revoke":
		var p Plan
		p, problem = ReadPlan(filepath.Join(*program, "service-install.json"))
		if problem == nil {
			id := *operation
			if *action == "issue" && id == "" {
				id, problem = newUUID()
			}
			if domain.ValidateID(id) != nil {
				problem = serviceError("E_ACCESS_OPERATION")
			}
			request := OperatorRequest{Version: operatorVersion, InstallID: p.InstallID, OperationID: id, Action: *action}
			if *action == "issue" {
				request.ClientID, request.ClientKind, request.TTLSeconds = *cid, *kind, *ttl
			}
			if *action == "revoke" {
				request.GrantID = *grant
			}
			fields["operation_id"] = id
			// Keep a recipient-owned durable operation reference before sending.
			// An unknown outcome is recovered via status with the same ID.
			if problem == nil && *action == "issue" {
				if !filepath.IsAbs(*destination) {
					problem = serviceError("E_ACCESS_DESTINATION")
				} else {
					ref, _ := json.Marshal(map[string]string{"schema": "quipu-service-operator-reference/v1", "install_id": p.InstallID, "operation_id": id, "program": p.Program})
					problem = writeClaimFile(filepath.Join(*destination, "operation-"+id+".json"), ref)
				}
			}
			if problem == nil {
				var reply OperatorReply
				reply, problem = callOperator(ctx, p, request)
				if problem == nil {
					fields["phase"], fields["grant_id"], fields["revoke_required"], fields["endpoint"] = reply.Status, reply.GrantID, strconv.FormatBool(reply.RevokeRequired), reply.Endpoint
					if reply.Status == "exported" {
						fields["access_file"], fields["certificate_file"], problem = claimOperatorAccess(p, reply, *destination)
						if problem != nil {
							fields["revoke_required"] = "true"
						}
					}
					if problem == nil && reply.Code != "" {
						problem = serviceError(reply.Code)
					}
				}
			}
		}
	default:
		problem = serviceError("E_SERVICE_ACTION")
	}
	if problem == nil {
		fields["status"] = "OK"
	} else {
		fields["code"] = safeResultCode(problem)
	}
	if *result != "" {
		if writeSetupResult(*result, fields) != nil {
			return 3
		}
	} else {
		// Metadata-only bounded ASCII stdout IPC, not a credential exchange.
		// It works in ordinary Inno TEMP without claiming that TEMP is private.
		if _, e := io.WriteString(os.Stdout, "quipu-service-result/v1\n"); e != nil {
			return 3
		}
		for _, key := range setupResultKeys {
			v, ok := fields[key]
			if !ok {
				continue
			}
			if len(v) > 4096 || strings.ContainsAny(v, "\r\n\x00") {
				return 3
			}
			units := utf16.Encode([]rune(v))
			b := make([]byte, len(units)*2)
			for i, u := range units {
				binary.BigEndian.PutUint16(b[i*2:], u)
			}
			if _, e := io.WriteString(os.Stdout, key+"="+hex.EncodeToString(b)+"\n"); e != nil {
				return 3
			}
		}
	}
	if problem != nil {
		return 1
	}
	return 0
}
