// fetch-embed-artifacts installs the manifest-pinned test artifacts under the
// repository's ignored .local directory. It intentionally has no delete or
// overwrite mode: an existing wrong artifact is a failure, not a cache miss.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/ajadi/quipu3/internal/embed/artifacts"
)

func main() {
	platform := flag.String("platform", runtime.GOOS+"/"+runtime.GOARCH, "target platform in GOOS/GOARCH form")
	flag.Parse()
	if flag.NArg() != 0 {
		fail("unexpected positional arguments: %v", flag.Args())
	}
	root, err := repoRoot()
	if err != nil {
		fail("find repository root: %v", err)
	}
	manifest, err := artifacts.Load()
	if err != nil {
		fail("load manifest: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client := &httpClient{timeout: 10 * time.Minute}
	if err := client.fetch(ctx, root, manifest, *platform); err != nil {
		fail("fetch artifacts: %v", err)
	}
}

// httpClient keeps main testable without exposing a timeout policy from the
// acquisition library, whose Fetcher accepts any standard http.Client.
type httpClient struct{ timeout time.Duration }

func (c *httpClient) fetch(ctx context.Context, root string, manifest artifacts.Manifest, platform string) error {
	return (artifacts.Fetcher{Client: &http.Client{Timeout: c.timeout}}).Fetch(ctx, root, manifest, platform)
}

func repoRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", fmt.Errorf("go.mod not found above %s", directory)
		}
		directory = parent
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "fetch-embed-artifacts: "+format+"\n", args...)
	os.Exit(1)
}
