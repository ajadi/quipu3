package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/admin"
)

// ExportLiveAccess issues through the running local owner, then packages the
// new secret only in its private owner directory. No DB is opened by this
// command, and no credential is transmitted or printed. Delivery remains manual.
func ExportLiveAccess(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("access", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "private server setup file")
	client := fs.String("client-id", "", "separate client identity for this rotation")
	kind := fs.String("client-kind", "", "codex or claude")
	ttl := fs.Duration("ttl", time.Hour, "positive lifetime, at most 24h")
	if fs.Parse(args) != nil || fs.NArg() != 0 || (*kind != "codex" && *kind != "claude") || *ttl <= 0 || *ttl > 24*time.Hour {
		return domain.Invalid("access requires config, client identity/kind and lifetime at most 24h")
	}
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(*path)
	if err != nil || filepath.Dir(abs) != root {
		return domain.Invalid("access requires the saved private server setup")
	}
	nameID := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(abs), "server-"), ".json")
	if domain.ValidateID(nameID) != nil || filepath.Base(abs) != "server-"+nameID+".json" {
		return domain.Invalid("invalid private server setup path")
	}
	b, err := readBounded(abs, 16384)
	var c Config
	if err != nil || domain.DecodeExactJSON(b, &c, 16384) != nil || c.Schema != ConfigSchema || domain.ValidateID(c.CoreID) != nil || domain.ValidateID(c.ProjectID) != nil {
		return domain.Invalid("invalid private server setup")
	}
	if nameID != c.CoreID {
		return domain.Invalid("server setup identity differs")
	}
	core, project, err := cli.ServerOwnerBinding(c.Project, c.Database)
	if err != nil || core != c.CoreID || project != "project:"+c.ProjectID {
		return domain.Invalid("server setup binding differs")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return domain.Invalid("invalid access endpoint")
	}
	port, err := strconv.Atoi(u.Port())
	endpoint, endpointErr := Endpoint(c.Endpoint, port)
	if err != nil || endpointErr != nil || endpoint != c.Endpoint || u.Host != c.Host {
		return domain.Invalid("server access endpoint differs")
	}
	var receipt, diagnostic bytes.Buffer
	if admin.Run(ctx, []string{"issue", "--live", "--project", c.Project, "--db", c.Database, "--client-id", *client, "--actions", "read,intake", "--ttl", ttl.String()}, &receipt, &diagnostic) != 0 {
		return domain.NotAvailable("live access issuance refused; no automatic retry")
	}
	var issued struct {
		ID      string    `json:"grant_id"`
		File    string    `json:"credential_file"`
		Expires time.Time `json:"expires"`
	}
	if json.Unmarshal(receipt.Bytes(), &issued) != nil || domain.ValidateID(issued.ID) != nil {
		return domain.NotAvailable("live access outcome unknown; inspect owner receipts before retry")
	}
	fail := func() error {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var a, b bytes.Buffer
		if admin.Run(cleanup, []string{"revoke", "--live", "--project", c.Project, "--db", c.Database, "--grant-id", issued.ID}, &a, &b) != 0 {
			return domain.NotAvailable("access publication failed; explicit revoke required for grant " + issued.ID)
		}
		return domain.NotAvailable("access publication failed; grant revoked")
	}
	if filepath.Dir(issued.File) != root || !strings.HasPrefix(filepath.Base(issued.File), "remote-client-") || !strings.HasSuffix(issued.File, ".token") {
		return fail()
	}
	raw, err := readBounded(issued.File, 4096)
	if err != nil {
		return fail()
	}
	token := strings.TrimSpace(string(raw))
	if !tokenFormat.MatchString(token) || !strings.HasPrefix(token, "qcg1."+issued.ID+".") || !time.Now().Before(issued.Expires) {
		return fail()
	}
	access := Access{Schema: AccessSchema, Endpoint: c.Endpoint, ProjectID: c.ProjectID, ClientID: *client, ClientKind: *kind, GrantID: issued.ID, Expires: issued.Expires, Token: token}
	encoded, _ := json.Marshal(access)
	file := filepath.Join(root, "access-"+issued.ID+".json")
	if privateNew(file, encoded) != nil {
		return fail()
	}
	return json.NewEncoder(out).Encode(map[string]any{"status": "ACCESS_EXPORTED", "access_file": file, "grant_id": issued.ID, "client_id": *client, "client_kind": *kind, "expires": issued.Expires, "endpoint": c.Endpoint, "project": project, "automatic_delivery": false, "automatic_renewal": false})
}
