package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/ajadi/quipu3/server/remoteconn"
	"os"
)

func main() {
	fs := flag.NewFlagSet("quipu3-remote", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("connection-file", "", "private DPAPI connection file")
	if fs.Parse(os.Args[1:]) != nil || fs.NArg() != 0 || *path == "" {
		os.Exit(2)
	}
	if remoteconn.Bridge(context.Background(), *path, os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "E_REMOTE_BRIDGE")
		os.Exit(1)
	}
}
