//go:build windows

package winservice

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func servicePayloads(p Plan) map[string]string {
	return map[string]string{p.Executable(): p.ServerSHA, filepath.Join(p.Program, "Quipu service setup.exe"): p.HelperSHA, filepath.Join(p.Program, "Quipu access setup.exe"): p.AccessSHA}
}

// This runs before Inno [Files]. Identical existing images are later skipped,
// including an image held open by the running service. Unknown bytes are never
// overwritten, even if a valid receipt survives next to them.
func verifyPreparedPayloads(p Plan) error {
	for path, sum := range servicePayloads(p) {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return serviceError("E_SERVICE_PAYLOAD")
		}
		h, e := openCheckedPath(path, false, true, "", "")
		if e != nil {
			return e
		}
		got, e := hashHeld(h.File())
		h.Close()
		if e != nil || got != sum {
			return serviceError("E_SERVICE_PAYLOAD_CHANGED")
		}
	}
	return nil
}

func installIntentPath(p Plan) string {
	return filepath.Join(filepath.Dir(p.Program), ".QuipuSolo-install-"+digestService([]byte(strings.ToLower(p.Program)))[:32]+".json")
}
func initialInstallImage(p Plan) []byte {
	p.ServiceSID = ""
	b, _ := json.Marshal(installReceipt{Schema: receiptSchema, Phase: "prepared", Plan: p})
	return b
}
func readInitialIntent(path string, want Plan) (Plan, []byte, error) {
	b, e := readSystemFile(path, 16384)
	if e != nil {
		return Plan{}, nil, e
	}
	var r installReceipt
	if domain.DecodeExactJSON(b, &r, 16384) != nil || r.Schema != receiptSchema || r.Phase != "prepared" || r.Plan.ServiceSID != "" || validatePrepared(r.Plan) != nil || !sameInstallSelection(r.Plan, want) || !bytes.Equal(b, initialInstallImage(r.Plan)) {
		return Plan{}, nil, serviceError("E_SERVICE_INITIAL_INTENT")
	}
	return r.Plan, b, nil
}
func cleanInitialIntent(p Plan) error {
	for _, path := range []string{installIntentPath(p), installIntentPath(p) + ".new"} {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return serviceError("E_SERVICE_INITIAL_INTENT")
		}
		stored, image, e := readInitialIntent(path, p)
		if e != nil || stored.InstallID != p.InstallID {
			return serviceError("E_SERVICE_INITIAL_INTENT")
		}
		if e = removeServiceFile(path, true, "", "", image); e != nil {
			return serviceError("E_SERVICE_INITIAL_INTENT_CLEANUP")
		}
	}
	return nil
}

// A protected parent intent precedes creation of a randomly named staging
// directory. Its first receipt is made durable INSIDE that directory, then the
// directory is atomically renamed into place. A foreign empty final directory
// is never adopted. No parent/volume ACL is changed.
func prepareFreshInstall(p Plan) (Plan, error) {
	if _, e := os.Lstat(p.Data); !os.IsNotExist(e) {
		return Plan{}, serviceError("E_SERVICE_FRESH_DATA_REQUIRED")
	}
	for _, path := range []string{filepath.Dir(p.Program), filepath.Dir(p.Data)} {
		h, e := openCheckedPath(path, true, true, "", "")
		if e != nil {
			return Plan{}, e
		}
		defer h.Close()
	}
	m, e := mgr.Connect()
	if e != nil {
		return Plan{}, serviceError("E_SERVICE_MANAGER")
	}
	s, e := m.OpenService(p.ServiceName)
	if e == nil {
		s.Close()
		m.Disconnect()
		return Plan{}, serviceError("E_SERVICE_FOREIGN_REGISTRATION")
	}
	m.Disconnect()
	if e != windows.ERROR_SERVICE_DOES_NOT_EXIST {
		return Plan{}, serviceError("E_SERVICE_OPEN")
	}
	intent := installIntentPath(p)
	for _, candidate := range []string{intent, intent + ".new"} {
		if _, e := os.Lstat(candidate); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return Plan{}, serviceError("E_SERVICE_INITIAL_INTENT")
		}
		stored, _, e := readInitialIntent(candidate, p)
		if e != nil {
			return Plan{}, e
		}
		if p.InstallID != stored.InstallID {
			if _, e := os.Lstat(intent); e == nil && candidate != intent {
				return Plan{}, serviceError("E_SERVICE_INITIAL_INTENT")
			}
			p = stored
		}
	}
	image := initialInstallImage(p)
	if e = atomicSystemJSON(intent, image, placeholderServiceSID); e != nil {
		return Plan{}, e
	}
	stage := filepath.Join(filepath.Dir(p.Program), ".QuipuSolo-"+p.InstallID+".stage")
	if _, e = os.Lstat(stage); os.IsNotExist(e) {
		if e = createServiceDirectory(stage, placeholderServiceSID, "", true); e != nil {
			return Plan{}, e
		}
	} else if e != nil {
		return Plan{}, serviceError("E_SERVICE_STAGE")
	}
	h, e := openCheckedPath(stage, true, true, "", "")
	if e != nil {
		return Plan{}, e
	}
	h.Close()
	rows, e := serviceDirectoryNames(stage, true, "", "", 2)
	if e != nil {
		return Plan{}, serviceError("E_SERVICE_STAGE")
	}
	for _, entry := range rows {
		if entry != "service-install-receipt.json" && entry != "service-install-receipt.json.new" {
			return Plan{}, serviceError("E_SERVICE_STAGE_FOREIGN")
		}
		prior, e := readSystemFile(filepath.Join(stage, entry), 16384)
		if e != nil || !bytes.Equal(prior, image) {
			return Plan{}, serviceError("E_SERVICE_STAGE_FOREIGN")
		}
	}
	canonicalReceipt := filepath.Join(stage, "service-install-receipt.json")
	if _, e = os.Lstat(canonicalReceipt); os.IsNotExist(e) {
		// Initial receipt temporaries live OUTSIDE the owned staging directory.
		// An empty partial image therefore cannot block its bounded retry scan.
		if e = newSystemFileFrom(canonicalReceipt, image, placeholderServiceSID, filepath.Dir(stage)); e != nil {
			return Plan{}, e
		}
	} else if e != nil {
		return Plan{}, serviceError("E_SERVICE_STAGE")
	}
	pending := filepath.Join(stage, "service-install-receipt.json.new")
	if _, e = os.Lstat(pending); e == nil {
		if e = removeServiceFile(pending, true, "", "", image); e != nil {
			return Plan{}, serviceError("E_SERVICE_STAGE")
		}
	} else if !os.IsNotExist(e) {
		return Plan{}, serviceError("E_SERVICE_STAGE")
	}
	if _, e = os.Lstat(p.Program); !os.IsNotExist(e) {
		return Plan{}, serviceError("E_SERVICE_PROGRAM_COLLISION")
	}
	if e = renameServiceSibling(stage, p.Program, true, true, "", "", false); e != nil {
		return Plan{}, serviceError("E_SERVICE_STAGE_COMMIT")
	}
	if _, e = readInstallReceipt(p.Program); e != nil {
		return Plan{}, e
	}
	if e = cleanInitialIntent(p); e != nil {
		return Plan{}, e
	}
	h, e = openCheckedPath(p.Program, true, true, "", "")
	if e != nil {
		return Plan{}, e
	}
	e = h.Stable()
	h.Close()
	if e != nil {
		return Plan{}, e
	}
	return p, nil
}
