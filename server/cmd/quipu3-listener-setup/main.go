//go:build windows

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/ajadi/quipu3/server/setup"
	"io"
	"net/url"
	"os"
	"path/filepath"
)

// Nil in production. Fault injection is defined only by the native test binary.
var phaseSeam func(string)

func phase(name string) {
	if phaseSeam != nil {
		phaseSeam(name)
	}
}
func runArgs(args []string) int {
	if len(args) > 0 && args[0] == "--list-listener-addresses-stdio" {
		return writeListenerAddresses(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "--validate-listener" {
		return validateListenerArgs(args[1:])
	}
	if len(args) > 0 && args[0] == "--list-listener-addresses" {
		return listListenerAddresses(args[1:])
	}
	fs := flag.NewFlagSet("Quipu server setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	app := fs.String("app", "", "installed program directory")
	data := fs.String("data-dir", "", "server data directory")
	ip := fs.String("listen-ip", "127.0.0.1", "own numeric listen IP")
	serverIP := fs.String("server-ip", "", "concrete server IP for HTTPS/TLS; required for wildcard bind")
	port := fs.Int("port", 8765, "own TCP port")
	result := fs.String("result", "", "new UTF-16LE installer result file")
	prep := fs.Bool("prepare", false, "validate and prepare installation")
	configure := fs.Bool("configure", false, "save actual server configuration")
	describe := fs.Bool("describe", false, "read the installation receipt")
	uninstall := fs.Bool("uninstall-check", false, "verify owned installation without opening retained data")
	launch := fs.Bool("launch", false, "launch from the committed configuration")
	if len(args) == 0 {
		path, e := os.Executable()
		if e != nil {
			return 1
		}
		*app = filepath.Dir(path)
		*launch = true
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || !filepath.IsAbs(*app) {
		fmt.Fprintln(os.Stderr, "E_ARGUMENT")
		return 2
	}
	*app = filepath.Clean(*app)
	modes := 0
	for _, v := range []bool{*prep, *configure, *describe, *launch, *uninstall} {
		if v {
			modes++
		}
	}
	if modes != 1 {
		fmt.Fprintln(os.Stderr, "E_MODE")
		return 2
	}
	fail := func(code string) int {
		code = allowedDiagnostic(code)
		fmt.Fprintln(os.Stderr, code)
		if filepath.IsAbs(*result) {
			writeFailure(*result, code)
		}
		return 1
	}
	if e := safePath(*app); e != nil {
		return fail("E_PATH")
	}
	if *launch {
		s, _, e := loadState(*app)
		if e != nil {
			return fail("E_RECEIPT")
		}
		if e = launchServer(*app, s); e != nil {
			return fail("E_LAUNCH")
		}
		return 0
	}
	if *result == "" || !filepath.IsAbs(*result) {
		return fail("E_RESULT")
	}
	release, e := installLock(*app)
	if e != nil {
		return fail("E_BUSY")
	}
	defer release()
	var s installState
	if *uninstall {
		if checkedApp(*app) != nil {
			return fail("E_APP")
		}
		b, err := readOwnedReceipt(filepath.Join(*app, receiptName))
		if err != nil {
			return fail("E_RECEIPT")
		}
		s, e = decodeState(*app, b)
		if e != nil {
			return fail("E_RECEIPT")
		}
	} else if *describe {
		s, _, e = loadState(*app)
		if e != nil {
			return fail(reasonOf(e))
		}
		if _, err := os.Stat(s.Data); err != nil {
			return fail(reasonOf(inRole("DATA", err)))
		}
		if e = compatibleData(s.Data); e != nil {
			return fail(reasonOf(inRole("DATA", e)))
		}
	} else {
		if !filepath.IsAbs(*data) {
			return fail("E_ARGUMENT")
		}
		*data = filepath.Clean(*data)
		s, e = prepare(*app, *data)
		if e != nil {
			return fail(reasonOf(e))
		}
		phase("after_prepare")
		if *configure {
			b, e := readBounded(filepath.Join(*app, "quipu3-server.exe"), 64<<20)
			if e != nil || digest(b) != serverSHA {
				return fail("E_SERVER_PIN")
			}
			prior, raw, e := loadState(*app)
			if e != nil {
				return fail("E_RECEIPT")
			}
			path, c, e := setup.CreateListenerAddress(context.Background(), prior.Data, *ip, *serverIP, *port)
			if e != nil {
				return fail("E_LISTENER_CONFIG")
			}
			config, e := readBounded(path, 16384)
			if e != nil {
				return fail("E_CONFIG")
			}
			phase("after_config")
			s = prior
			s.Phase = "committed"
			s.ServerSHA = serverSHA
			s.Config = path
			s.ConfigSHA = digest(config)
			s.Certificate = c.Certificate
			s.Listen = c.Listen
			if e = saveState(*app, s, raw); e != nil {
				return fail("E_COMMIT")
			}
			phase("after_commit")
		}
	}
	advertised := ""
	if s.Phase == "committed" && !*uninstall {
		raw, err := readBounded(s.Config, 16384)
		if err != nil {
			return fail("E_CONFIG")
		}
		var c setup.Config
		if json.Unmarshal(raw, &c) != nil {
			return fail("E_CONFIG")
		}
		u, err := url.Parse(c.Endpoint)
		if err != nil {
			return fail("E_CONFIG")
		}
		advertised = u.Hostname()
	}
	text := "[result]\r\nstatus=OK\r\nphase=" + s.Phase + "\r\nconfig=" + s.Config + "\r\ncertificate=" + s.Certificate + "\r\nlisten=" + s.Listen + "\r\ndata=" + s.Data + "\r\nserver_ip=" + advertised + "\r\n"
	for _, v := range []string{s.Config, s.Certificate, s.Listen, s.Data} {
		if !safeValue(v) {
			return fail("E_RESULT")
		}
	}
	f, e := os.OpenFile(*result, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return fail("E_RESULT")
	}
	_, e = f.Write(wide(text))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return fail("E_RESULT")
	}
	return 0
}
func main() { os.Exit(runArgs(os.Args[1:])) }
