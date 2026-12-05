//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

const serverSHA = "3d2b4ff34e6bf33b0dd086adcc5d94f254380c2a6bc5f096f9e5288d72f800d1"
const previousServerSHA = "841fb359282a841d30f4e077a357a1f7c7f77901b8461cb00532662ee09f67d8"
const receiptSchema = "quipu-listener-installer/v2"
const receiptName = "server-install.ini"

type installState struct{ Phase, App, Data, ID, Config, ConfigSHA, Certificate, Listen, ServerSHA string }

func digest(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func same(a, b string) bool  { return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) }
func inside(path, root string) bool {
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	return strings.HasPrefix(strings.ToLower(path), strings.ToLower(root+string(os.PathSeparator)))
}
func readBounded(path string, max int64) ([]byte, error) {
	i, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() || i.Size() > max {
		return nil, errors.New("E_FILE")
	}
	return os.ReadFile(path)
}
func wide(s string) []byte {
	chars := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(chars)*2)
	out[0] = 255
	out[1] = 254
	for i, v := range chars {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}
func textWide(b []byte) (string, error) {
	if len(b) < 2 || len(b) > 65536 || len(b)%2 != 0 || b[0] != 255 || b[1] != 254 {
		return "", errors.New("E_UNICODE")
	}
	chars := make([]uint16, (len(b)-2)/2)
	for i := range chars {
		chars[i] = binary.LittleEndian.Uint16(b[2+i*2:])
	}
	s := string(utf16.Decode(chars))
	if !bytes.Equal(wide(s), b) {
		return "", errors.New("E_UNICODE")
	}
	return s, nil
}
func safeValue(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsAny(v, "\x00\r\n\"") && strings.TrimSpace(v) == v && len(v) <= 8192
}
func stateBytes(s installState) []byte {
	return wide("[setup]\r\nschema=" + receiptSchema + "\r\nphase=" + s.Phase + "\r\napp=" + s.App + "\r\ndata=" + s.Data + "\r\ninstall_id=" + s.ID + "\r\nconfig=" + s.Config + "\r\nconfig_sha=" + s.ConfigSHA + "\r\nserver_sha=" + stateServerSHA(s) + "\r\ncertificate=" + s.Certificate + "\r\nlisten=" + s.Listen + "\r\n")
}
func stateServerSHA(s installState) string {
	if s.ServerSHA == "" {
		return serverSHA
	}
	return s.ServerSHA
}

// A legacy receipt plus the new exact payload is the recoverable pre-commit
// upgrade state. A current receipt never authorizes a legacy/unknown downgrade.
// Launch has the stricter receipt-to-payload equality check.
func checkInstallServer(s installState) error {
	b, err := readBounded(filepath.Join(s.App, "quipu3-server.exe"), 64<<20)
	// Uninstall deliberately retains the receipt and data. Missing binaries
	// therefore permit repair, never launch; configure still pins the new file.
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("E_SERVER_PIN")
	}
	actual, recorded := digest(b), stateServerSHA(s)
	if actual != recorded && !(recorded == previousServerSHA && actual == serverSHA) {
		return errors.New("E_SERVER_PIN")
	}
	return nil
}
func loadState(app string) (installState, []byte, error) {
	var s installState
	if e := checkedApp(app); e != nil {
		return s, nil, e
	}
	b, e := readOwnedReceipt(filepath.Join(app, receiptName))
	if e != nil {
		return s, nil, e
	}
	s, e = decodeState(app, b)
	if e != nil {
		return s, nil, e
	}
	if e = checkInstallServer(s); e != nil {
		return s, nil, e
	}
	if s.Phase == "committed" {
		raw, e := readBounded(s.Config, 16384)
		if e != nil || digest(raw) != s.ConfigSHA {
			return s, nil, errors.New("E_CONFIG_CHANGED")
		}
		var c setup.Config
		if domain.DecodeExactJSON(raw, &c, 16384) != nil || c.Schema != setup.ConfigSchema || c.Listen != s.Listen || c.Certificate != s.Certificate ||
			!same(c.Project, filepath.Join(s.Data, "project")) || !same(c.Database, filepath.Join(s.Data, "data", "core.db")) {
			return s, nil, errors.New("E_CONFIG_BINDING")
		}
	}
	return s, b, nil
}

// Decode the unchanged receipt format without accessing the database/config.
// Uninstall must still work when retained data is offline or damaged.
func decodeState(app string, b []byte) (installState, error) {
	var s installState
	text, e := textWide(b)
	if e != nil {
		return s, e
	}
	lines := strings.Split(strings.TrimSuffix(text, "\r\n"), "\r\n")
	if len(lines) != 11 || lines[0] != "[setup]" {
		return s, errors.New("E_RECEIPT")
	}
	fields := map[string]string{}
	for _, line := range lines[1:] {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 || !safeValue(kv[1]) {
			return s, errors.New("E_RECEIPT")
		}
		if _, ok := fields[kv[0]]; ok {
			return s, errors.New("E_RECEIPT")
		}
		fields[kv[0]] = kv[1]
	}
	if fields["schema"] != receiptSchema || (fields["server_sha"] != serverSHA && fields["server_sha"] != previousServerSHA) {
		return s, errors.New("E_RECEIPT")
	}
	s = installState{Phase: fields["phase"], App: fields["app"], Data: fields["data"], ID: fields["install_id"], Config: fields["config"], ConfigSHA: fields["config_sha"], Certificate: fields["certificate"], Listen: fields["listen"], ServerSHA: fields["server_sha"]}
	id, e := hex.DecodeString(s.ID)
	if e != nil || len(id) != 16 || hex.EncodeToString(id) != s.ID || !same(s.App, app) || !filepath.IsAbs(s.Data) || !bytes.Equal(stateBytes(s), b) {
		return s, errors.New("E_RECEIPT")
	}
	switch s.Phase {
	case "prepared":
		if s.Config != "" || s.ConfigSHA != "" || s.Certificate != "" || s.Listen != "" {
			return s, errors.New("E_RECEIPT")
		}
	case "committed":
		if len(s.ConfigSHA) != 64 || !same(s.Config, filepath.Join(s.Data, "config", "server-"+s.ConfigSHA+".json")) {
			return s, errors.New("E_RECEIPT")
		}
	default:
		return s, errors.New("E_RECEIPT")
	}
	return s, nil
}
func saveState(app string, s installState, prior []byte) error {
	encoded := stateBytes(s)
	path := filepath.Join(app, receiptName)
	if current, e := readOwnedReceipt(path); e == nil {
		if !bytes.Equal(current, prior) {
			return errors.New("E_RECEIPT_CHANGED")
		}
		if bytes.Equal(current, encoded) {
			return nil
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	// Same-volume staging needs write access only to app, not its parent.
	// Fully synced canonical prepared bytes can be recovered on a retry.
	tmp := filepath.Join(app, ".quipu-receipt-"+digest(encoded)+".pending")
	if b, e := remoteconn.SecureRead(tmp, 65536); e == nil {
		if !bytes.Equal(b, encoded) {
			return errors.New("E_STAGE_CHANGED")
		}
	} else if _, stat := os.Lstat(tmp); os.IsNotExist(stat) {
		if e = remoteconn.PrivateWrite(tmp, encoded); e != nil {
			return e
		}
	} else {
		return errors.New("E_STAGE_CHANGED")
	}
	if _, e := readOwnedReceipt(tmp); e != nil {
		return e
	}
	phase("after_stage_sync")
	if prior != nil {
		current, e := readOwnedReceipt(path)
		if e != nil || !bytes.Equal(current, prior) {
			return errors.New("E_RECEIPT_CHANGED")
		}
	}
	return moveReceipt(tmp, path, prior != nil)
}
func compatibleData(data string) error {
	i, e := os.Lstat(data)
	if os.IsNotExist(e) {
		// Create only missing directories with the existing protected DACL.
		// Existing directories are checked, never tightened.
		return store.EnsureLocalPrivateDir(data)
	}
	if e != nil || !i.IsDir() {
		return errors.New("E_DATA")
	}
	if e = safePath(data); e != nil {
		return e
	}
	entries, e := os.ReadDir(data)
	if e != nil {
		return e
	}
	if len(entries) > 0 {
		raw, e := readBounded(filepath.Join(data, "server-data.json"), 4096)
		if e != nil {
			return errors.New("E_FOREIGN_DATA")
		}
		expected, _ := json.Marshal(map[string]string{"schema": "quipu-listener-data/v1", "root": data, "project": filepath.Join(data, "project"), "database": filepath.Join(data, "data", "core.db")})
		if !bytes.Equal(raw, expected) {
			return errors.New("E_FOREIGN_DATA")
		}
	}
	// Existing path only: this invokes the approved read-only ownership/ACL
	// checks; it never tightens a pre-existing directory.
	return store.EnsureLocalPrivateDir(data)
}
func prepare(app, data string) (installState, error) {
	var zero installState
	if !filepath.IsAbs(app) || !filepath.IsAbs(data) || same(app, data) || inside(app, data) || inside(data, app) {
		return zero, errors.New("E_PATHS")
	}
	if e := safePath(app); e != nil {
		return zero, e
	}
	if e := safePath(data); e != nil {
		return zero, inRole("DATA", e)
	}
	prior, _, e := loadState(app)
	if e == nil {
		if !same(prior.Data, data) {
			return zero, errors.New("E_DATA_REBIND")
		}
		if e = compatibleData(prior.Data); e != nil {
			return zero, inRole("DATA", e)
		}
		return prior, nil
	}
	if !os.IsNotExist(e) {
		return zero, e
	}
	var staged *installState
	if entries, err := os.ReadDir(app); err == nil {
		if len(entries) != 0 {
			// Only one complete, privately owned canonical prepared receipt
			// proves an interrupted first publication. Unknown bytes survive.
			if len(entries) != 1 || checkedApp(app) != nil {
				return zero, errors.New("E_FOREIGN_APP")
			}
			p := filepath.Join(app, entries[0].Name())
			b, err := remoteconn.SecureRead(p, 65536)
			if err != nil || entries[0].Name() != ".quipu-receipt-"+digest(b)+".pending" {
				return zero, errors.New("E_FOREIGN_STAGE")
			}
			s, err := decodeState(app, b)
			if err != nil || s.Phase != "prepared" || !same(s.Data, data) {
				return zero, errors.New("E_FOREIGN_STAGE")
			}
			if _, err = readOwnedReceipt(p); err != nil {
				return zero, err
			}
			staged = &s
		}
	} else if !os.IsNotExist(err) {
		return zero, err
	}
	// A bad initial data choice leaves no app->data binding.
	if e = compatibleData(data); e != nil {
		return zero, inRole("DATA", e)
	}
	if e = store.EnsureLocalPrivateDir(app); e != nil {
		return zero, e
	}
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		return zero, e
	}
	s := installState{Phase: "prepared", App: app, Data: data, ID: hex.EncodeToString(id[:])}
	if staged != nil {
		s = *staged
	}
	if e = saveState(app, s, nil); e != nil {
		return zero, e
	}
	return s, nil
}
