//go:build windows

package winservice

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const receiptSchema = "quipu-service-install-receipt/v1"
const placeholderServiceSID = "S-1-5-80-0-0-0-0-0"

type installReceipt struct {
	Schema     string `json:"schema"`
	Phase      string `json:"phase"`
	Plan       Plan   `json:"plan"`
	Configured bool   `json:"configured,omitempty"`
}

func NewInstallID() (string, error) {
	return newUUID()
}

// ResolveOperator requires an explicitly selected real Windows user account.
// A group, SYSTEM or service SID cannot become the recipient by accident.
func ResolveOperator(account string) (string, error) {
	if account == "" || len(account) > 256 || strings.ContainsAny(account, "\x00\r\n") {
		return "", serviceError("E_OPERATOR_ACCOUNT")
	}
	sid, _, kind, e := windows.LookupSID("", account)
	if e != nil || kind != windows.SidTypeUser || !operatorSIDPattern.MatchString(sid.String()) {
		return "", serviceError("E_OPERATOR_ACCOUNT")
	}
	return sid.String(), nil
}

func validatePrepared(p Plan) error {
	if p.ServiceSID == "" {
		p.ServiceSID = placeholderServiceSID
	}
	if p.Validate() != nil {
		return planError()
	}
	sid, e := ResolveOperator(p.OperatorName)
	if e != nil || sid != p.OperatorSID {
		return serviceError("E_OPERATOR_ACCOUNT")
	}
	return nil
}
func readInstallReceipt(program string) (installReceipt, error) {
	var r installReceipt
	b, e := readSystemFile(filepath.Join(program, "service-install-receipt.json"), 16384)
	if e != nil {
		return r, e
	}
	if domain.DecodeExactJSON(b, &r, 16384) != nil {
		return r, serviceError("E_SERVICE_RECEIPT")
	}
	check := r.Plan
	if check.ServiceSID == "" {
		check.ServiceSID = placeholderServiceSID
	}
	if r.Schema != receiptSchema || !strings.EqualFold(r.Plan.Program, program) || check.Validate() != nil {
		return r, serviceError("E_SERVICE_RECEIPT")
	}
	if !validInstallState(r) {
		return r, serviceError("E_SERVICE_RECEIPT")
	}
	return r, nil
}
func writeInstallReceipt(r installReceipt) error {
	if !validInstallState(r) {
		return serviceError("E_SERVICE_RECEIPT")
	}
	b, e := json.Marshal(r)
	if e != nil {
		return serviceError("E_SERVICE_RECEIPT")
	}
	sid := r.Plan.ServiceSID
	if sid == "" {
		sid = placeholderServiceSID
	}
	return atomicSystemJSON(r.Plan.ReceiptPath(), b, sid)
}

func validInstallState(r installReceipt) bool {
	switch r.Phase {
	case "prepared", "service_created", "data_intent", "removed_uninitialized":
		return !r.Configured
	case "configured", "running", "removed":
		return r.Configured && r.Plan.ServiceSID != ""
	case "removing":
		return !r.Configured || r.Plan.ServiceSID != ""
	}
	return false
}
func completedRemoval(r installReceipt) installReceipt {
	if r.Configured {
		r.Phase = "removed"
	} else {
		r.Phase = "removed_uninitialized"
	}
	return r
}
func resumeRemovedPhase(r installReceipt) (string, error) {
	if r.Phase == "removed_uninitialized" && !r.Configured {
		return "data_intent", nil
	}
	if r.Phase == "removed" && r.Configured {
		return "configured", nil
	}
	return "", serviceError("E_SERVICE_REMOVED")
}

// Called only while holding the protected controller mutex. Complete only a
// canonical, legally staged phase for this exact installation; the caller then
// rechecks SCM/files for its requested action. Describe remains read-only.
func recoverInstallReceipt(program string) (installReceipt, error) {
	r, e := readInstallReceipt(program)
	if e != nil {
		return r, e
	}
	path := r.Plan.ReceiptPath() + ".new"
	if _, e = os.Lstat(path); os.IsNotExist(e) {
		return r, nil
	} else if e != nil {
		return r, serviceError("E_SERVICE_PENDING_FILE")
	}
	b, e := readSystemFile(path, 16384)
	if e != nil {
		return r, e
	}
	var next installReceipt
	if domain.DecodeExactJSON(b, &next, 16384) != nil || next.Schema != receiptSchema || next.Plan.InstallID != r.Plan.InstallID || !sameInstallSelection(next.Plan, r.Plan) {
		return r, serviceError("E_SERVICE_PENDING_FILE")
	}
	check := next.Plan
	if check.ServiceSID == "" {
		check.ServiceSID = placeholderServiceSID
	}
	canonical, _ := json.Marshal(next)
	if check.Validate() != nil || !validInstallState(next) || (r.Configured && !next.Configured) || (!r.Configured && next.Configured && next.Phase != "configured") || string(canonical) != string(b) || (r.Plan.ServiceSID != "" && next.Plan.ServiceSID != r.Plan.ServiceSID) || !legalInstallTransition(r.Phase, next.Phase) {
		return r, serviceError("E_SERVICE_PENDING_FILE")
	}
	if e = renameServiceSibling(path, r.Plan.ReceiptPath(), false, true, "", "", true); e != nil {
		return r, serviceError("E_SERVICE_FILE_COMMIT")
	}
	return next, nil
}
func legalInstallTransition(prior, next string) bool {
	if prior == next {
		return true
	}
	switch prior {
	case "prepared":
		return next == "service_created" || next == "removing" || next == "removed_uninitialized"
	case "service_created":
		return next == "data_intent" || next == "removing" || next == "removed_uninitialized"
	case "data_intent":
		return next == "configured" || next == "removing" || next == "removed_uninitialized"
	case "configured":
		return next == "running" || next == "removing" || next == "removed"
	case "running":
		return next == "removing" || next == "removed"
	case "removing":
		return next == "removed" || next == "removed_uninitialized"
	case "removed":
		return next == "configured"
	case "removed_uninitialized":
		return next == "data_intent" || next == "removing"
	}
	return false
}

func sameInstallSelection(a, b Plan) bool {
	a.ServiceSID, b.ServiceSID = "", ""
	a.InstallID, b.InstallID = "", ""
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// PrepareInstall never touches an existing unbound directory or old store.
// It creates only an admin-owned program root and a durable metadata intent.
func PrepareInstall(p Plan) (Plan, error) {
	if validatePrepared(p) != nil {
		return Plan{}, planError()
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return Plan{}, serviceError("E_SERVICE_ADMIN_REQUIRED")
	}
	unlock, e := lockServiceLifecycle()
	if e != nil {
		return Plan{}, e
	}
	defer unlock()
	if _, e := os.Lstat(p.Program); e == nil {
		r, e := recoverInstallReceipt(p.Program)
		if e != nil || !sameInstallSelection(r.Plan, p) || r.Phase == "removing" {
			return Plan{}, serviceError("E_SERVICE_EXISTING_INSTALL")
		}
		if e = verifyPreparedPayloads(r.Plan); e != nil {
			return Plan{}, e
		}
		if e = cleanInitialIntent(r.Plan); e != nil {
			return Plan{}, e
		}
		h, e := openCheckedPath(p.Program, true, true, "", "")
		if e != nil {
			return Plan{}, e
		}
		e = h.Stable()
		h.Close()
		if e != nil {
			return Plan{}, e
		}
		return r.Plan, nil
	} else if !os.IsNotExist(e) {
		return Plan{}, serviceError("E_SERVICE_PROGRAM")
	}
	return prepareFreshInstall(p)
}

func expectedServiceCommand(p Plan) string {
	// All fields are validated absolute paths; Windows parser quoting is fixed.
	return windows.EscapeArg(p.Executable()) + " service " + p.ServiceName + " " + p.InstallID + " " + windows.EscapeArg(p.ConfigPath())
}
func verifyServiceBinding(s *mgr.Service, p Plan) error {
	c, e := s.Config()
	if e != nil || c.BinaryPathName != expectedServiceCommand(p) || !strings.EqualFold(c.ServiceStartName, `NT SERVICE\`+p.ServiceName) || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		return serviceError("E_SERVICE_FOREIGN_REGISTRATION")
	}
	return nil
}
func waitService(ctx context.Context, s *mgr.Service, state svc.State) error {
	timer := time.NewTicker(150 * time.Millisecond)
	defer timer.Stop()
	for {
		v, e := s.Query()
		if e != nil {
			return serviceError("E_SERVICE_STATUS")
		}
		if v.State == state {
			return nil
		}
		if state == svc.Running && v.State == svc.Stopped {
			return stoppedServiceError(v)
		}
		select {
		case <-ctx.Done():
			return serviceError("E_SERVICE_TIMEOUT")
		case <-timer.C:
		}
	}
}

func stoppedServiceError(v svc.Status) error {
	if v.Win32ExitCode == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
		switch v.ServiceSpecificExitCode {
		case 1005:
			return serviceError("E_SERVICE_ACCOUNT")
		case 1006:
			return serviceError("E_SERVICE_PROFILE")
		case 1010:
			return serviceError("E_SERVICE_PLAN")
		case 1011:
			return serviceError("E_SERVICE_INITIALIZE")
		case 1012:
			return serviceError("E_SERVICE_BOOTSTRAP")
		case 1013:
			return serviceError("E_OPERATOR_LISTEN")
		case 1014:
			return serviceError("E_SERVICE_PUBLIC_BINDING")
		case 1003:
			return serviceError("E_SERVICE_START_TIMEOUT")
		}
	}
	return serviceError("E_SERVICE_START_FAILED")
}

// InstallPrepared is called after Inno copied the hash-pinned payload. It never
// changes a foreign SCM entry, existing ACL or database owner. No password is
// passed to SCM; Windows supplies the exact virtual-account token.
func InstallPrepared(ctx context.Context, program string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return serviceError("E_SERVICE_ADMIN_REQUIRED")
	}
	unlock, e := lockServiceLifecycle()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := recoverInstallReceipt(program)
	if e != nil {
		return e
	}
	p := r.Plan
	if r.Phase == "removing" {
		return serviceError("E_SERVICE_REMOVED")
	}
	for path, sum := range servicePayloads(p) {
		h, e := openCheckedPath(path, false, true, "", "")
		if e != nil {
			return e
		}
		got, e := hashHeld(h.File())
		h.Close()
		if e != nil || got != sum {
			return serviceError("E_SERVICE_PAYLOAD")
		}
	}
	m, e := mgr.Connect()
	if e != nil {
		return serviceError("E_SERVICE_MANAGER")
	}
	defer m.Disconnect()
	s, e := m.OpenService(p.ServiceName)
	if e == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		if r.Phase != "prepared" && r.Phase != "removed" && r.Phase != "removed_uninitialized" {
			return serviceError("E_SERVICE_REGISTRATION_MISSING")
		}
		s, e = m.CreateService(p.ServiceName, p.Executable(), mgr.Config{DisplayName: "Quipu Solo", Description: "Quipu Solo persistent memory over authenticated HTTPS", StartType: mgr.StartManual, ServiceStartName: `NT SERVICE\` + p.ServiceName, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}, "service", p.ServiceName, p.InstallID, p.ConfigPath())
		if e != nil {
			return serviceError("E_SERVICE_CREATE")
		}
	} else if e != nil {
		return serviceError("E_SERVICE_OPEN")
	}
	defer s.Close()
	if e = verifyServiceBinding(s, p); e != nil {
		return e
	}
	sid, _, _, e := windows.LookupSID("", `NT SERVICE\`+p.ServiceName)
	if e != nil {
		return serviceError("E_SERVICE_ACCOUNT")
	}
	if p.ServiceSID != "" && p.ServiceSID != sid.String() {
		return serviceError("E_SERVICE_ACCOUNT")
	}
	p.ServiceSID = sid.String()
	r.Plan = p
	if p.Validate() != nil {
		return planError()
	}
	if r.Phase == "removed_uninitialized" {
		r.Phase, e = resumeRemovedPhase(r)
		if e != nil {
			return e
		}
		if e = writeInstallReceipt(r); e != nil {
			return e
		}
	}
	if r.Phase == "removed" {
		loaded, e := ReadPlan(p.ConfigPath())
		if e != nil || loaded != p {
			return serviceError("E_SERVICE_RETAINED_BINDING")
		}
		for _, path := range []string{p.Data, p.HandoffRoot()} {
			h, e := openCheckedPath(path, true, false, p.ServiceSID, p.OperatorSID)
			if e != nil {
				return e
			}
			h.Close()
		}
		r.Phase = "configured"
		r.Configured = true
		if e = writeInstallReceipt(r); e != nil {
			return e
		}
	}
	if r.Phase == "prepared" {
		r.Phase = "service_created"
		if e = writeInstallReceipt(r); e != nil {
			return e
		}
	}
	if r.Phase == "service_created" {
		if _, e = os.Lstat(p.Data); !os.IsNotExist(e) {
			return serviceError("E_SERVICE_FRESH_DATA_REQUIRED")
		}
		r.Phase = "data_intent"
		if e = writeInstallReceipt(r); e != nil {
			return e
		}
	}
	if r.Phase == "data_intent" {
		for _, v := range []struct{ path, operator string }{{p.Data, ""}, {p.HandoffRoot(), p.OperatorSID}} {
			if _, e = os.Lstat(v.path); os.IsNotExist(e) {
				if e = createServiceDirectory(v.path, p.ServiceSID, v.operator, false); e != nil {
					return e
				}
			}
			h, e := openCheckedPath(v.path, true, false, p.ServiceSID, v.operator)
			if e != nil {
				return e
			}
			h.Close()
			if entries, e := serviceDirectoryNames(v.path, false, p.ServiceSID, v.operator, 0); e != nil || len(entries) != 0 {
				return serviceError("E_SERVICE_FRESH_DATA_REQUIRED")
			}
		}
		b, _ := json.Marshal(p)
		if e = atomicSystemJSON(p.ConfigPath(), b, p.ServiceSID); e != nil {
			return e
		}
		r.Phase = "configured"
		r.Configured = true
		if e = writeInstallReceipt(r); e != nil {
			return e
		}
	}
	loaded, e := ReadPlan(p.ConfigPath())
	if e != nil || loaded != p {
		return serviceError("E_SERVICE_CONFIG")
	}
	config, e := s.Config()
	if e != nil {
		return serviceError("E_SERVICE_CONFIG")
	}
	config.StartType = mgr.StartAutomatic
	config.DelayedAutoStart = true
	if e = s.UpdateConfig(config); e != nil {
		return serviceError("E_SERVICE_AUTOSTART")
	}
	status, e := s.Query()
	if e != nil {
		return serviceError("E_SERVICE_STATUS")
	}
	if status.State == svc.Stopped {
		if e = s.Start(); e != nil {
			return serviceError("E_SERVICE_START")
		}
	} else if status.State != svc.Running && status.State != svc.StartPending {
		return serviceError("E_SERVICE_BUSY")
	}
	bounded, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if e = waitService(bounded, s, svc.Running); e != nil {
		return e
	}
	r.Phase = "running"
	return writeInstallReceipt(r)
}

// RemoveService leaves the store, TLS and all retained metadata/files intact.
// It is retryable after partial stop/delete and touches only the bound service.
func RemoveService(ctx context.Context, program string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return serviceError("E_SERVICE_ADMIN_REQUIRED")
	}
	unlock, e := lockServiceLifecycle()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := recoverInstallReceipt(program)
	if e != nil {
		return e
	}
	m, e := mgr.Connect()
	if e != nil {
		return serviceError("E_SERVICE_MANAGER")
	}
	defer m.Disconnect()
	s, e := m.OpenService(r.Plan.ServiceName)
	if e == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		r = completedRemoval(r)
		return writeInstallReceipt(r)
	}
	if e != nil {
		return serviceError("E_SERVICE_OPEN")
	}
	defer s.Close()
	if e = verifyServiceBinding(s, r.Plan); e != nil {
		return e
	}
	r.Phase = "removing"
	if e = writeInstallReceipt(r); e != nil {
		return e
	}
	state, e := s.Query()
	if e != nil {
		return serviceError("E_SERVICE_STATUS")
	}
	if state.State != svc.Stopped {
		if _, e = s.Control(svc.Stop); e != nil && e != windows.ERROR_SERVICE_NOT_ACTIVE {
			return serviceError("E_SERVICE_STOP")
		}
		bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if e = waitService(bounded, s, svc.Stopped); e != nil {
			return e
		}
	}
	if e = s.Delete(); e != nil && e != windows.ERROR_SERVICE_MARKED_FOR_DELETE {
		return serviceError("E_SERVICE_DELETE")
	}
	r = completedRemoval(r)
	return writeInstallReceipt(r)
}
