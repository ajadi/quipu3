// Package device manages a single running Solo host through its local owner channel.
package device

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/admin"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
	"github.com/ajadi/quipu3/server/solosettings"
)

type result struct {
	Status      string        `json:"status"`
	ID          string        `json:"grant_id,omitempty"`
	ClientID    string        `json:"client_id,omitempty"`
	Label       string        `json:"label,omitempty"`
	LabelStatus string        `json:"label_status,omitempty"`
	LabelNote   string        `json:"label_note,omitempty"`
	AccessFile  string        `json:"access_file,omitempty"`
	Devices     []deviceEntry `json:"devices,omitempty"`
	// labels is "unavailable" when a listing ignored an unreadable label file.
	labels string
}

// deviceEntry is the listed grant metadata plus its optional host-side label.
// Without a label it encodes exactly as clientgrant.DeviceInfo.
type deviceEntry struct {
	ID       string `json:"grant_id"`
	ClientID string `json:"client_id"`
	Kind     string `json:"kind"`
	Label    string `json:"label,omitempty"`
}

const help = `quipu3 device enroll --data-dir DIRECTORY [--label TEXT] [--client-id NAME] --client-kind codex|claude [--out NEW-PRIVATE-FILE]
quipu3 device list --data-dir DIRECTORY
quipu3 device label --data-dir DIRECTORY --grant-id UUID (--label TEXT | --clear)
quipu3 device revoke --data-dir DIRECTORY --grant-id UUID

Use --config FILE to select a saved listener directly. The shared host must be running.
Enrollment writes a private access package for one client. Transfer it privately.
A label is any text of 1 to 64 characters without control or format characters
(the zero-width joiner and non-joiner are allowed), such as "Work laptop (Claude)".
It is shown only on this host and is not part of the access package. Enrollment needs --label, --client-id NAME (up to 32 lowercase
letters, digits and hyphens, starting with a letter) or both; with --label alone
it generates the technical client ID KIND-XXXXXXXXXXXX.
Each command can write a metadata-only INI receipt with --result NEW-FILE.`

func Run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || len(args) == 2 && args[1] == "--help" {
		fmt.Fprintln(out, help)
		return 0
	}
	if err := run(ctx, args, out, diagnostics); err != nil {
		_ = json.NewEncoder(diagnostics).Encode(map[string]any{"error": api.PublicError(err)})
		return 1
	}
	return 0
}

// warnLabels reports one nonsecret label-file problem; it never names a label.
func warnLabels(diagnostics io.Writer, path string, err error) {
	_ = json.NewEncoder(diagnostics).Encode(map[string]any{"warning": api.PublicError(err), "label_file": path})
}

func run(ctx context.Context, args []string, out, diagnostics io.Writer) error {
	if len(args) == 0 {
		return domain.Invalid("device requires enroll, list, label or revoke")
	}
	fs := flag.NewFlagSet("device "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	data := fs.String("data-dir", "", "private Solo data directory")
	config := fs.String("config", "", "saved listener configuration")
	ini := fs.String("result", "", "new metadata-only INI result")
	var client, kind, destination, id, label string
	var unlabel bool
	switch args[0] {
	case "enroll", "add":
		fs.StringVar(&client, "client-id", "", "technical device name")
		fs.StringVar(&kind, "client-kind", "", "codex or claude")
		fs.StringVar(&destination, "out", "", "new private package path")
		fs.StringVar(&label, "label", "", "host-side display label")
	case "list":
	case "revoke":
		fs.StringVar(&id, "grant-id", "", "device grant ID")
	case "label":
		fs.StringVar(&id, "grant-id", "", "device grant ID")
		fs.StringVar(&label, "label", "", "host-side display label")
		fs.BoolVar(&unlabel, "clear", false, "remove the label")
	default:
		return domain.Invalid("unknown device action")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || (*config == "") == (*data == "") {
		return domain.Invalid("select one private data directory or saved listener configuration")
	}
	labeled := false
	fs.Visit(func(f *flag.Flag) { labeled = labeled || f.Name == "label" })
	// Refuse an invalid label before any key is issued or any file is read.
	if labeled {
		clean, err := cleanLabel(label)
		if err != nil {
			return err
		}
		label = clean
	}
	if args[0] == "label" && (labeled == unlabel || domain.ValidateID(id) != nil) {
		return domain.Invalid("select a device grant ID and either --label TEXT or --clear")
	}
	if *ini != "" && (!filepath.IsAbs(*ini) || strings.ContainsAny(*ini, "\r\n")) {
		return domain.Invalid("invalid result path")
	}
	if destination != "" && (!filepath.IsAbs(destination) || strings.ContainsAny(destination, "\r\n")) {
		return domain.Invalid("invalid package path")
	}
	var c setup.Config
	var err error
	if *data != "" {
		_, c, err = solosettings.CurrentShared(*data)
	} else {
		c, err = loadConfig(*config)
	}
	if err != nil {
		return err
	}
	labels, pathErr := labelPath(c.Database)
	var r result
	switch args[0] {
	case "enroll", "add":
		// Neither option keeps the earlier refusal of an empty client ID.
		r, err = enroll(ctx, c, client, kind, destination, labeled && client == "")
		if err == nil && labeled {
			// The key, its package and every compensating revoke are final
			// here. A label failure leaves the key valid and says so.
			e := pathErr
			if e == nil {
				e = setLabel(ctx, c, labels, r.ID, label)
			}
			if e == nil {
				r.Label = label
			} else {
				r.LabelStatus = "not_saved"
				r.LabelNote = "the key is enrolled without its label; set it with quipu3 device label --grant-id " + r.ID + " --label TEXT"
				warnLabels(diagnostics, labels, e)
			}
		}
	case "list":
		r, err = list(ctx, c)
		if err == nil {
			found, e := map[string]string(nil), pathErr
			if e == nil {
				found, _, e = readLabels(labels)
			}
			if e != nil {
				// Listing never depends on display metadata.
				r.labels = "unavailable"
				warnLabels(diagnostics, labels, e)
			}
			for i := range r.Devices {
				r.Devices[i].Label = found[r.Devices[i].ID]
			}
		}
	case "label":
		// Only an active grant of this store, confirmed by the live list, gets
		// an entry; a refusal leaves the label file unchanged.
		if err = pathErr; err == nil {
			err = setLabel(ctx, c, labels, id, label)
		}
		r = result{Status: "labeled", ID: id, Label: label}
		if unlabel {
			r.Status = "unlabeled"
		}
	case "revoke":
		if domain.ValidateID(id) != nil {
			return domain.Invalid("invalid device grant ID")
		}
		err = admin.DeviceCommand(ctx, c.Project, c.Database, []string{"revoke-device", id}, io.Discard)
		r = result{Status: "revoked", ID: id}
		if err == nil {
			// The revocation is final; label cleanup cannot turn it into a failure.
			e := pathErr
			if e == nil {
				e = dropLabel(labels, id)
			}
			if e != nil {
				r.LabelStatus = "not_removed"
				r.LabelNote = "the key is revoked; its label entry is no longer shown and is removed by the next label change"
				warnLabels(diagnostics, labels, e)
			}
		}
	}
	if err != nil {
		return err
	}
	// Always emit the nonsecret receipt, including when the optional GUI result
	// cannot be published. The owner can subsequently list and revoke by ID.
	if r.Status == "listed" {
		listed := map[string]any{"status": r.Status, "devices": r.Devices}
		if r.labels != "" {
			listed["labels"] = r.labels
		}
		err = json.NewEncoder(out).Encode(listed)
	} else {
		err = json.NewEncoder(out).Encode(r)
	}
	if err != nil {
		return err
	}
	if *ini != "" {
		return writeResult(*ini, r)
	}
	return nil
}

func loadConfig(path string) (setup.Config, error) {
	var c setup.Config
	raw, err := remoteconn.SecureRead(path, 16384)
	if err != nil || domain.DecodeExactJSON(raw, &c, 16384) != nil || c.Schema != setup.ConfigSchema {
		return c, domain.Invalid("private listener configuration required")
	}
	core, project, err := cli.ServerOwnerBinding(c.Project, c.Database)
	if err != nil || core != c.CoreID || project != "project:"+c.ProjectID {
		return c, domain.Invalid("listener binding differs")
	}
	return c, nil
}

func list(ctx context.Context, c setup.Config) (result, error) {
	devices, err := activeDevices(ctx, c)
	if err != nil {
		return result{}, err
	}
	r := result{Status: "listed", Devices: []deviceEntry{}}
	for _, d := range devices {
		r.Devices = append(r.Devices, deviceEntry{ID: d.ID, ClientID: d.ClientID, Kind: d.Kind})
	}
	return r, nil
}

// activeDevices pages through the active device grants of this store.
func activeDevices(ctx context.Context, c setup.Config) ([]clientgrant.DeviceInfo, error) {
	devices := []clientgrant.DeviceInfo{}
	cursor := ""
	for {
		var frame bytes.Buffer
		if err := admin.DeviceCommand(ctx, c.Project, c.Database, []string{"list-devices", cursor}, &frame); err != nil {
			return nil, err
		}
		var page []clientgrant.DeviceInfo
		if json.Unmarshal(frame.Bytes(), &page) != nil || len(page) > 32 {
			return nil, domain.NotAvailable("invalid device-list reply")
		}
		for _, d := range page {
			if domain.ValidateID(d.ID) != nil || d.ID <= cursor {
				return nil, domain.NotAvailable("invalid device cursor")
			}
			cursor = d.ID
		}
		devices = append(devices, page...)
		if len(page) < 32 {
			return devices, nil
		}
	}
}

// enroll issues one device key. With generate, the technical client ID is
// random and a conflict with an active grant (refused by the store before any
// grant exists) is retried with a new ID; no other outcome is retried.
func enroll(ctx context.Context, c setup.Config, client, kind, destination string, generate bool) (result, error) {
	var zero result
	if kind != "codex" && kind != "claude" {
		return zero, domain.Invalid("select codex or claude")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return zero, domain.Invalid("invalid listener endpoint")
	}
	port, err := strconv.Atoi(u.Port())
	canonical, check := setup.Endpoint(c.Endpoint, port)
	if err != nil || check != nil || canonical != c.Endpoint || u.Host != c.Host {
		return zero, domain.Invalid("invalid listener endpoint")
	}
	trust, err := setup.DeviceTrust(c, net.ParseIP(u.Hostname()))
	if err != nil {
		return zero, err
	}
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return zero, err
	}
	if destination != "" {
		if _, e := os.Lstat(destination); !os.IsNotExist(e) {
			return zero, domain.Invalid("package path must be new")
		}
		if err = store.EnsureLocalPrivateDir(filepath.Dir(destination)); err != nil {
			return zero, err
		}
	}
	var frame bytes.Buffer
	for attempt := 1; ; attempt++ {
		if generate {
			if client, err = newClientID(kind); err != nil {
				return zero, err
			}
		}
		frame.Reset()
		err = admin.DeviceCommand(ctx, c.Project, c.Database, []string{"enroll-device", client, kind}, &frame)
		if !generate || attempt == generatedIDAttempts || !conflict(err) {
			break
		}
	}
	if err != nil {
		return zero, err
	}
	access, stage, err := issuedDeviceAccess(frame.Bytes(), root, c, client, kind)
	if err != nil {
		return zero, err
	}
	if destination == "" {
		destination = filepath.Join(root, "device-"+access.GrantID+".json")
	}
	bundle, err := json.Marshal(setup.DevicePackage{Schema: setup.DevicePackageSchema, Access: access, CAPEM: string(trust)})
	if err == nil {
		err = os.Remove(stage)
	}
	if err == nil {
		err = remoteconn.WritePrivateAtomic(destination, bundle)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if e := admin.DeviceCommand(cleanup, c.Project, c.Database, []string{"revoke-device", access.GrantID}, io.Discard); e != nil {
			return zero, domain.NotAvailable("enrollment publication failed; revoke device " + access.GrantID)
		}
		return zero, domain.NotAvailable("enrollment package publication failed; device revoked")
	}
	return result{Status: "enrolled", ID: access.GrantID, ClientID: client, AccessFile: destination}, nil
}

// Return a revocable ID only after the complete owner receipt, its private
// staging path and the credential inside it agree with the original request.
func issuedDeviceAccess(frame []byte, root string, c setup.Config, client, kind string) (setup.Access, string, error) {
	var zero setup.Access
	unknown := domain.NotAvailable("unknown enrollment outcome; list devices before retry")
	var receipt struct {
		Status     string    `json:"status"`
		ClientID   string    `json:"client_id"`
		DeviceKind string    `json:"device_kind"`
		Project    string    `json:"project"`
		Actions    []string  `json:"actions"`
		ID         string    `json:"grant_id"`
		File       string    `json:"credential_file"`
		Expires    time.Time `json:"expires"`
	}

	if domain.DecodeExactJSON(frame, &receipt, 8192) != nil || domain.ValidateID(receipt.ID) != nil || receipt.Status != "issued" || receipt.ClientID != client ||
		receipt.DeviceKind != kind || receipt.Project != "project:"+c.ProjectID || !slices.Equal(receipt.Actions, []string{"read", "intake"}) || !receipt.Expires.Equal(clientgrant.DeviceExpiry()) {
		return zero, "", unknown
	}
	name := filepath.Base(receipt.File)
	stageID := strings.TrimSuffix(strings.TrimPrefix(name, "remote-client-"), ".token")
	if filepath.Dir(receipt.File) != root || domain.ValidateID(stageID) != nil || name != "remote-client-"+stageID+".token" {
		return zero, "", unknown
	}
	raw, err := remoteconn.SecureRead(receipt.File, 4096)
	if err != nil {
		return zero, "", unknown
	}
	access := setup.Access{Schema: setup.AccessSchema, Endpoint: c.Endpoint, ProjectID: c.ProjectID, ClientID: client, ClientKind: kind, GrantID: receipt.ID, Expires: receipt.Expires, Token: strings.TrimSpace(string(raw))}
	if setup.ValidateAccess(access) != nil {
		return zero, "", unknown
	}
	return access, receipt.File, nil
}

const utf8BOM = "\xef\xbb\xbf"

// iniLine writes key=value only when the value cannot end the line early. The
// reader takes everything after the first '=' as the value, so '[', ']', '=',
// ';' and '#' inside a value are data; validated labels hold no CR or LF.
func iniLine(b *strings.Builder, key, value string) {
	if value != "" && !strings.ContainsAny(value, "\r\n\x00") {
		fmt.Fprintf(b, "%s=%s\r\n", key, value)
	}
}

func labelLines(b *strings.Builder, r result) {
	iniLine(b, "label", r.Label)
	iniLine(b, "label_status", r.LabelStatus)
	iniLine(b, "label_note", r.LabelNote)
}

func writeResult(path string, r result) error {
	var b strings.Builder
	// Inno's LoadStringsFromFile decodes UTF-8 only after a BOM; without it a
	// label or a profile path outside ASCII would be read in the ANSI code page.
	fmt.Fprintf(&b, "%s[result]\r\nstatus=%s\r\n", utf8BOM, r.Status)
	switch r.Status {
	case "listed":
		fmt.Fprintf(&b, "count=%d\r\n", len(r.Devices))
		iniLine(&b, "labels", r.labels)
		for i, d := range r.Devices {
			fmt.Fprintf(&b, "[device%d]\r\nid=%s\r\nname=%s\r\nkind=%s\r\n", i+1, d.ID, d.ClientID, d.Kind)
			iniLine(&b, "label", d.Label)
		}
	case "enrolled":
		fmt.Fprintf(&b, "id=%s\r\naccess_file=%s\r\n", r.ID, r.AccessFile)
		labelLines(&b, r)
	case "revoked", "labeled", "unlabeled":
		fmt.Fprintf(&b, "id=%s\r\n", r.ID)
		labelLines(&b, r)
	}
	// Only nonsecret metadata is written to the caller's new result file.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return domain.NotAvailable("device result path must be new")
	}
	if _, err = io.WriteString(f, b.String()); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil || ce != nil {
		_ = os.Remove(path)
		return domain.NotAvailable("device result could not be saved")
	}
	return nil
}
