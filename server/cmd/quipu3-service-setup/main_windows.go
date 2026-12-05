//go:build windows

package main

import (
	"context"
	"github.com/ajadi/quipu3/server/winservice"
	"os"
	"time"
)

var serverSHA string // pinned by the reproducible candidate build

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	os.Exit(winservice.RunSetupCommand(ctx, os.Args[1:], serverSHA))
}
