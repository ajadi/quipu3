package winservice

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/server/setup"
)

const PlanSchema = "quipu-windows-service/v1"
const DefaultServiceName = "QuipuSolo"

// Plan is metadata only. Passwords, grant tokens and private TLS material must
// never appear here. The selected operator is an explicit installation choice.
type Plan struct {
	Schema       string `json:"schema"`
	InstallID    string `json:"install_id"`
	ServiceName  string `json:"service_name"`
	ServiceSID   string `json:"service_sid"`
	Program      string `json:"program"`
	Data         string `json:"data"`
	OperatorSID  string `json:"operator_sid"`
	OperatorName string `json:"operator_name"`
	ListenIP     string `json:"listen_ip"`
	TLSIP        string `json:"tls_ip"`
	Port         int    `json:"port"`
	ServerSHA    string `json:"server_sha256"`
	HelperSHA    string `json:"helper_sha256"`
	AccessSHA    string `json:"access_wizard_sha256"`
}

var shaPattern = regexp.MustCompile("^[0-9a-f]{64}$")
var operatorSIDPattern = regexp.MustCompile(`^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)
var serviceSIDPattern = regexp.MustCompile(`^S-1-5-80-[0-9]+-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)

func planError() error { return errors.New("E_SERVICE_PLAN") }

func (p Plan) Validate() error {
	if p.Schema != PlanSchema || domain.ValidateID(p.InstallID) != nil || p.ServiceName != DefaultServiceName ||
		!operatorSIDPattern.MatchString(p.OperatorSID) || !serviceSIDPattern.MatchString(p.ServiceSID) ||
		p.OperatorName == "" || len(p.OperatorName) > 256 || strings.ContainsAny(p.OperatorName, "\r\n\x00") ||
		!shaPattern.MatchString(p.ServerSHA) || !shaPattern.MatchString(p.HelperSHA) || !shaPattern.MatchString(p.AccessSHA) {
		return planError()
	}
	for _, path := range []string{p.Program, p.Data} {
		if len(path) < 4 || len(path) > 180 || path[1] != ':' || path[2] != '\\' || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
			strings.ContainsAny(path, "\r\n\x00\"") || filepath.Clean(path) != path {
			return planError()
		}
	}
	a, b := strings.ToLower(p.Program), strings.ToLower(p.Data)
	if a == b || strings.HasPrefix(a, b+"\\") || strings.HasPrefix(b, a+"\\") {
		return planError()
	}
	if _, _, problem := setup.ParseListenerInput(p.ListenIP, p.TLSIP, p.Port); problem != setup.ListenerInputValid {
		return planError()
	}
	return nil
}

func (p Plan) ConfigPath() string  { return filepath.Join(p.Program, "service-install.json") }
func (p Plan) ReceiptPath() string { return filepath.Join(p.Program, "service-install-receipt.json") }
func (p Plan) Executable() string  { return filepath.Join(p.Program, "quipu3-server.exe") }
func (p Plan) HandoffRoot() string { return filepath.Join(p.Program, "Access") }
func (p Plan) PipeName() string    { return `\\.\pipe\QuipuSolo-owner-` + p.InstallID }
