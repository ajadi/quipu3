package solosettings

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type response struct {
	Code   string `json:"code"`
	Status string `json:"status"`
	Options
	Data      string `json:"data"`
	Project   string `json:"project"`
	Database  string `json:"database"`
	Core      string `json:"core"`
	ProjectID string `json:"project_id"`
	Config    string `json:"config"`
	Endpoint  string `json:"endpoint"`
}

func describe(c Config, status string) (response, error) {
	r := response{Code: "ok", Status: status, Options: c.Options, Data: c.Data, Core: c.CoreID, ProjectID: c.ProjectID}
	if c.CoreID != "" {
		r.Project, r.Database = c.Project(), c.Database()
	}
	if c.Mode == "shared" && status == "configured" {
		path, listener, err := CurrentShared(c.Data)
		if err != nil {
			return response{}, err
		}
		r.Config, r.Endpoint = path, listener.Endpoint
	}
	return r, nil
}

func resultFile(file string, r response) error {
	if !filepath.IsAbs(file) || strings.ContainsAny(file, "\r\n") {
		return errors.New("invalid result file path")
	}
	// Caller supplies a unique, not-yet-created wizard result. It contains
	// only public metadata. Never truncate a pre-existing destination.
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	// Inno's LoadStringsFromFile detects UTF-8 by its BOM. This preserves
	// non-ASCII names in the chosen Windows data directory and client paths.
	_, e = fmt.Fprintf(f, "\uFEFF[result]\r\ncode=%s\r\nstatus=%s\r\nmode=%s\r\ndata=%s\r\nlisten=%s\r\npeer=%s\r\nport=%d\r\nautostart=%t\r\nproject=%s\r\ndatabase=%s\r\ncore=%s\r\nproject_id=%s\r\nconfig=%s\r\nendpoint=%s\r\n", r.Code, r.Status, r.Mode, r.Data, r.Listen, r.Peer, r.Port, r.Autostart, r.Project, r.Database, r.Core, r.ProjectID, r.Config, r.Endpoint)
	return errors.Join(e, f.Close())
}

func Run(ctx context.Context, args []string, out, diagnostics io.Writer, host Controller) int {
	if len(args) == 0 {
		fmt.Fprintln(diagnostics, "usage: quipu3 settings show|check|validate|apply --data-dir PATH")
		return 2
	}
	command := args[0]
	fs := flag.NewFlagSet("settings", flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	var data, mode, listen, peer, autostart, result string
	var port int
	fs.StringVar(&data, "data-dir", "", "owned data directory")
	fs.StringVar(&mode, "mode", "", "local or shared")
	fs.StringVar(&listen, "listen", "", "numeric bind address")
	fs.StringVar(&peer, "peer", "", "concrete HTTPS address")
	fs.IntVar(&port, "port", 0, "HTTPS port")
	fs.StringVar(&autostart, "autostart", "", "start sharing at sign-in (true or false)")
	fs.StringVar(&result, "result", "", "write a fresh wizard result INI")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(e error) int {
		fmt.Fprintln(diagnostics, e)
		if result != "" {
			if err := resultFile(result, response{Code: "error", Status: "error"}); err != nil {
				fmt.Fprintln(diagnostics, err)
			}
		}
		return 1
	}
	if result != "" {
		if !filepath.IsAbs(result) || strings.ContainsAny(result, "\r\n") {
			return fail(errors.New("invalid result file path"))
		}
		if _, err := os.Lstat(result); !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(diagnostics, "wizard result path already exists or is unavailable")
			return 1
		}
	}
	c, b, existing, err := inspect(data)
	if err != nil {
		return fail(err)
	}
	status := "fresh"
	if existing {
		status = "configured"
	}
	switch command {
	case "check":
		if !existing {
			return fail(errors.New("Solo settings have not been applied"))
		}
		if _, found, e := pending(c, b); e != nil {
			return fail(e)
		} else if found {
			return fail(errors.New("an interrupted settings operation needs to be resumed"))
		}
		fallthrough
	case "show":
		if existing {
			if e := checkRegistration(ctx, c); e != nil {
				return fail(e)
			}
			if _, exists, e := pending(c, b); e != nil {
				return fail(e)
			} else if exists {
				status = "interrupted"
			}
		}
	case "apply", "validate":
		request := c.Options
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "mode":
				request.Mode = mode
			case "listen":
				request.Listen = listen
			case "peer":
				request.Peer = peer
			case "port":
				request.Port = port
			}
		})
		if request.Mode == "local" {
			request.Autostart = false
		}
		if autostart != "" {
			if autostart != "true" && autostart != "false" {
				return fail(errors.New("autostart must be true or false"))
			}
			request.Autostart, _ = strconv.ParseBool(autostart)
		}
		if err = validOptions(request); err != nil {
			return fail(err)
		}
		if command == "validate" {
			c.Options = request
			status = "validated"
		} else {
			program, e := os.Executable()
			if e != nil {
				return fail(e)
			}
			c, err = apply(ctx, program, data, request, host, &c, false)
			if err != nil {
				return fail(err)
			}
			status = "configured"
		}
	default:
		return fail(errors.New("unknown settings action"))
	}
	r, err := describe(c, status)
	if err != nil {
		return fail(err)
	}
	if result != "" {
		if err = resultFile(result, r); err != nil {
			fmt.Fprintln(diagnostics, err)
			return 1
		}
	}
	if err = json.NewEncoder(out).Encode(r); err != nil {
		return 1
	}
	return 0
}
