package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"github.com/ajadi/quipu3/server/clientsetup"
	"os"
	"unicode/utf16"
)

func main() {
	fs := flag.NewFlagSet("quipu3-client-setup", flag.ContinueOnError)
	var o clientsetup.Options
	remove := fs.Bool("remove", false, "remove only owned unchanged client registrations")
	resultFile := fs.String("result-file", "", "new nonsecret installer result file")
	fs.StringVar(&o.Address, "address", "", "HTTPS address")
	fs.IntVar(&o.Port, "port", 8765, "TLS port")
	fs.StringVar(&o.CodexAccess, "codex-access", "", "private access package file")
	fs.StringVar(&o.ClaudeAccess, "claude-access", "", "private access package file")
	fs.StringVar(&o.CodexExe, "codex-exe", "", "installed native Codex")
	fs.StringVar(&o.ClaudeExe, "claude-exe", "", "installed native Claude")
	fs.StringVar(&o.BridgeExe, "bridge-exe", "", "installed quipu3-remote.exe")
	fs.StringVar(&o.StateDir, "state-dir", "", "private owned setup state")
	fs.StringVar(&o.CAFile, "ca-file", "", "optional additional server CA for this connection only")
	if fs.Parse(os.Args[1:]) != nil || fs.NArg() != 0 {
		os.Exit(2)
	}
	var r clientsetup.Result
	var e error
	if *remove {
		r, e = clientsetup.Remove(context.Background(), o.StateDir, o.BridgeExe)
	} else {
		r, e = clientsetup.Apply(context.Background(), o)
	}
	if e != nil {
		r.Status = "ERROR"
		r.Code = clientsetup.Code(e)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	if *resultFile != "" {
		text := "[result]\r\nstatus=" + r.Status + "\r\ncode=" + r.Code + "\r\ncodex=" + r.Codex + "\r\nclaude=" + r.Claude + "\r\n"
		units := utf16.Encode([]rune(text))
		b := make([]byte, 2+len(units)*2)
		b[0] = 0xff
		b[1] = 0xfe
		for i, u := range units {
			binary.LittleEndian.PutUint16(b[2+i*2:], u)
		}
		f, writeErr := os.OpenFile(*resultFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if writeErr == nil {
			_, writeErr = f.Write(b)
			f.Close()
		}
		if writeErr != nil {
			os.Exit(1)
		}
	}
	if e != nil {
		os.Exit(1)
	}
}
