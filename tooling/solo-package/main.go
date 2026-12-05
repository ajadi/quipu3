// Command solo-package builds and verifies the private Solo package
// (TASK-144, 144e): the quipu3 server, the confined integrity worker beside
// it, the license and notice texts, and an inventory that names every file
// with its digest, the toolchain and the linked modules.
//
//	go run ./tooling/solo-package -out DIR      build a package into a new DIR
//	go run ./tooling/solo-package -verify DIR   check DIR against its inventory
//
// -colleague builds the Solo beta payload: the unified CLI with the bundled
// GTE multilingual base model and ONNX Runtime, on native Windows amd64 (Setup and
// portable ZIP, scripts/build-colleague-windows.ps1) or Linux amd64 (archive,
// scripts/package-solo-linux.sh). Its server reports the product version and
// the source commit, and the verifier compares both with the inventory.
// ONNX Runtime's ThirdPartyNotices.txt is copied only out of the file given by
// -ort-archive: the official release archive, whose size and SHA-256 must match
// the committed pin of its release URL, or the official Microsoft.ML.OnnxRuntime
// NuGet package pinned here (ortNuGet), whose native library must equal the
// shipped one and whose notice is pinned too. Without either the build stops.
//
// Run it from the repository root through scripts/package-solo.{ps1,sh} or
// the colleague recipes above, which prepare the cgo environment. Nothing is
// published, uploaded or downloaded.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/embed/artifacts"
)

const (
	inventoryName = "inventory.json"
	buildTags     = "sqlite_fts5,sqlite_preupdate_hook"
	pinPackage    = "github.com/ajadi/quipu3/internal/cli"
	receiptName   = "quipu-solo-integrity.receipt.json"
	// The official ONNX Runtime notices for components built into the
	// library, copied unmodified from the pinned release archive.
	ortNoticesPath = "LICENSES/onnxruntime-ThirdPartyNotices.txt"
	ortNoticesRole = "onnxruntime-third-party-notices"
	ortNoticesMax  = 8 << 20
	// The Linux beta archive's helper that runs a command in a delegated
	// cgroup v2 scope for the integrity worker (docs/linux-solo.md).
	cgroupHelper     = "solo-cgroup-scope.sh"
	cgroupHelperRole = "integrity-cgroup-helper"
)

// linuxGlibcBaseline is the newest glibc symbol version the Linux beta's
// dynamically linked quipu3 may require (docs/linux-solo.md, Requirements).
var linuxGlibcBaseline = []int{2, 34}

type inventoryFile struct {
	Path   string `json:"path"`
	Role   string `json:"role"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type inventoryModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Replace string `json:"replace,omitempty"`
}

type inventory struct {
	Version  int    `json:"version"`
	Platform string `json:"platform"`
	Go       string `json:"go"`
	// ProductVersion is set for colleague payloads; their server must report
	// it and SourceCommit (quipu3 --version, quipu3 --source-commit).
	ProductVersion string            `json:"product_version,omitempty"`
	SourceCommit   string            `json:"source_commit"`
	BuildFlags     []string          `json:"build_flags"`
	Files          []inventoryFile   `json:"files"`
	Modules        []inventoryModule `json:"modules"`
	// Native code is linked into the two executables (SQLite, sqlite-vec).
	// The colleague package also carries the pinned GTE multilingual base
	// model, its tokenizer and ONNX Runtime under .local/ for semantic search;
	// other embedding artifacts are pinned by the listed manifest only.
	SuppliedSeparately []string `json:"supplied_separately"`
}

// semanticRoles name the three pinned files the Solo host loads, beside the
// executable, for semantic note search (cli --semantic-artifacts DIR).
var semanticRoles = []string{"semantic-model", "semantic-tokenizer", "semantic-runtime"}

type semanticFile struct {
	path, role, sha256 string
	size               int64
}

// semanticFiles resolves the pinned model, tokenizer and ONNX Runtime library
// for this platform from the committed acquisition manifest, in the layout the
// host expects (.local/...). The model and tokenizer are those of the bundled
// model the program opens, bundled.Installed() (GTE since 0.1.0-beta.1,
// TASK-160); the earlier E5 files are not packaged.
func semanticFiles() ([]semanticFile, error) {
	manifest, err := artifacts.Load()
	if err != nil {
		return nil, err
	}
	selected, err := manifest.ForPlatform(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	var files []semanticFile
	for _, a := range selected {
		switch {
		case a.Name == "gte-multilingual-base-onnx-int8":
			files = append(files, semanticFile{a.Destination, "semantic-model", a.SHA256, a.Size})
		case a.Name == "gte-multilingual-base-tokenizer-json":
			files = append(files, semanticFile{a.Destination, "semantic-tokenizer", a.SHA256, a.Size})
		case runtimeArchive(a):
			f := a.Archive.Files[0]
			files = append(files, semanticFile{f.Destination, "semantic-runtime", f.SHA256, f.Size})
		}
	}
	if len(files) != len(semanticRoles) {
		return nil, errors.New("the acquisition manifest does not pin exactly one semantic model, tokenizer and runtime")
	}
	return files, nil
}

// runtimeArchive reports whether a is the pinned ONNX Runtime release
// archive that supplies the platform's runtime library.
func runtimeArchive(a artifacts.Artifact) bool {
	return a.Archive != nil && strings.HasPrefix(a.Name, "onnxruntime-") && len(a.Archive.Files) == 1
}

// runtimeArtifact returns this platform's pinned ONNX Runtime release archive.
func runtimeArtifact() (artifacts.Artifact, error) {
	manifest, err := artifacts.Load()
	if err != nil {
		return artifacts.Artifact{}, err
	}
	selected, err := manifest.ForPlatform(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		return artifacts.Artifact{}, err
	}
	var found []artifacts.Artifact
	for _, a := range selected {
		if runtimeArchive(a) {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		return artifacts.Artifact{}, errors.New("the acquisition manifest does not pin exactly one ONNX Runtime release archive")
	}
	return found[0], nil
}

// ortNuGet pins the official Microsoft.ML.OnnxRuntime 1.20.1 NuGet package as a
// second authenticated source of ThirdPartyNotices.txt. It is accepted only
// because it carries, byte for byte, the native library this platform's
// package ships (checked against the acquisition manifest on every build),
// and the notice itself is pinned. It does not stand for the release archives'
// bytes or for any other runtime variant. The package digest and the member
// identities were recorded on 2026-11-24 from the package downloaded from url,
// whose SHA-512 matched the registry's published value; the package was never
// installed or executed.
var ortNuGet = struct {
	name, url, sha256    string
	size                 int64
	notice, noticeSHA256 string
	noticeSize           int64
	libraries            map[string]string // platform → package member of the native library
}{
	name:         "Microsoft.ML.OnnxRuntime 1.20.1 NuGet package",
	url:          "https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.20.1/microsoft.ml.onnxruntime.1.20.1.nupkg",
	sha256:       "9c32108e9a1c78b090a95c2a219f244dd5f067d4caf68fb0f967103f3f20839c",
	size:         108611147,
	notice:       "ThirdPartyNotices.txt",
	noticeSHA256: "fac5bb85f568b38fd8f3a6aea32737985841f23a1a43e9ce952f79474f883aa9",
	noticeSize:   345046,
	libraries: map[string]string{
		"windows/amd64": "runtimes/win-x64/native/onnxruntime.dll",
		"linux/amd64":   "runtimes/linux-x64/native/libonnxruntime.so",
	},
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// copyRuntimeNotices writes ThirdPartyNotices.txt to to, taken from source,
// which must be either this platform's official ONNX Runtime release archive
// or the official NuGet package (ortNuGet), each equal to its pin in size and
// SHA-256. source is read once into memory and the notice is taken from those
// same bytes, so no other file can stand in for it. From the NuGet package the
// notice is accepted only if the package's native library for this platform
// equals the pinned library that is shipped, and the notice equals its own
// pin. Nothing is downloaded, and the notice is never written from any other
// source.
func copyRuntimeNotices(source, to string) error {
	a, err := runtimeArtifact()
	if err != nil {
		return err
	}
	if source == "" {
		return fmt.Errorf("ONNX Runtime ThirdPartyNotices.txt is required: pass -ort-archive with the pinned release archive %s (%s, %d bytes, sha256 %s) or the pinned %s (%s, %d bytes, sha256 %s); the notice is taken only from one of them",
			a.Name, a.URL, a.Size, a.SHA256, ortNuGet.name, ortNuGet.url, ortNuGet.size, ortNuGet.sha256)
	}
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, max(a.Size, ortNuGet.size)+1))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	sum := sha256Hex(raw)
	var notice []byte
	switch {
	case int64(len(raw)) == a.Size && sum == a.SHA256:
		top, _, _ := strings.Cut(a.Archive.Files[0].Path, "/")
		if notice, err = archiveMember(raw, a.Archive.Format, top+"/ThirdPartyNotices.txt", ortNoticesMax); err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
	case int64(len(raw)) == ortNuGet.size && sum == ortNuGet.sha256:
		if notice, err = nugetNotices(raw, a); err != nil {
			return fmt.Errorf("%s: %w", ortNuGet.name, err)
		}
	default:
		return fmt.Errorf("%s is neither the pinned %s release archive nor the pinned %s", source, a.Name, ortNuGet.name)
	}
	if err = os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return err
	}
	// Create only: a notice placed by hand in a license folder is refused.
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return fmt.Errorf("the ONNX Runtime notices must come only from a pinned source: %w", err)
	}
	_, err = target.Write(notice)
	if closeErr := target.Close(); err == nil {
		err = closeErr
	}
	return err
}

// nugetNotices returns the pinned notice of the NuGet package held in raw,
// after checking that the package's native library for this platform is the
// pinned library a (the one the package ships).
func nugetNotices(raw []byte, a artifacts.Artifact) ([]byte, error) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	member, ok := ortNuGet.libraries[platform]
	if !ok {
		return nil, fmt.Errorf("it is not a notice source for %s", platform)
	}
	pinned := a.Archive.Files[0]
	library, err := archiveMember(raw, "zip", member, pinned.Size)
	if err != nil {
		return nil, err
	}
	if int64(len(library)) != pinned.Size || sha256Hex(library) != pinned.SHA256 {
		return nil, fmt.Errorf("its %s differs from the pinned runtime library %s", member, pinned.Path)
	}
	notice, err := archiveMember(raw, "zip", ortNuGet.notice, ortNoticesMax)
	if err != nil {
		return nil, err
	}
	if int64(len(notice)) != ortNuGet.noticeSize || sha256Hex(notice) != ortNuGet.noticeSHA256 {
		return nil, fmt.Errorf("its %s differs from the pinned notice", ortNuGet.notice)
	}
	return notice, nil
}

// archiveMember returns the one regular member named name from an archive
// held in memory, bounded by limit bytes.
func archiveMember(raw []byte, format, name string, limit int64) ([]byte, error) {
	var found [][]byte
	read := func(r io.Reader, size int64) error {
		if size <= 0 || size > limit {
			return fmt.Errorf("archive member %s has an unexpected size %d", name, size)
		}
		data, err := io.ReadAll(io.LimitReader(r, limit+1))
		if err != nil {
			return err
		}
		if int64(len(data)) != size {
			return fmt.Errorf("archive member %s is truncated", name)
		}
		found = append(found, data)
		return nil
	}
	switch format {
	case "zip":
		archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		for _, file := range archive.File {
			if file.Name != name {
				continue
			}
			if !file.Mode().IsRegular() || file.UncompressedSize64 > uint64(limit) {
				return nil, fmt.Errorf("archive member %s is not a bounded regular file", name)
			}
			stream, err := file.Open()
			if err != nil {
				return nil, err
			}
			err = read(stream, int64(file.UncompressedSize64))
			if closeErr := stream.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return nil, err
			}
		}
	case "tar.gz":
		decompressed, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		archive := tar.NewReader(decompressed)
		for {
			header, err := archive.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			if header.Name != name {
				continue
			}
			if !header.FileInfo().Mode().IsRegular() {
				return nil, fmt.Errorf("archive member %s is not a regular file", name)
			}
			if err = read(archive, header.Size); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("unsupported archive format %q", format)
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("the archive holds %d members named %s, want exactly one", len(found), name)
	}
	return found[0], nil
}

// copyPinned copies a pinned local artifact, verifying size and SHA-256 of
// the bytes actually written. Nothing is downloaded.
func copyPinned(from, to string, size int64, sum string) error {
	source, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("pinned semantic artifact %s is missing; copy the verified file into .local first", from)
	}
	defer source.Close()
	if err = os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return err
	}
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(target, h), io.LimitReader(source, size+1))
	if closeErr := target.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != sum {
		return fmt.Errorf("%s does not match its pin", from)
	}
	return nil
}

func listedByRole(files []inventoryFile, role string) (inventoryFile, bool) {
	for _, f := range files {
		if f.Role == role {
			return f, true
		}
	}
	return inventoryFile{}, false
}

func main() {
	out := flag.String("out", "", "build a package into this new directory")
	verify := flag.String("verify", "", "verify the package in this directory")
	colleague := flag.Bool("colleague", false, "build the unified Solo CLI payload with its manual and bundled semantic files (Windows or Linux amd64)")
	version := flag.String("colleague-version", "", "product version to embed in the unified CLI: four numeric parts or SemVer such as 0.1.0-beta.1")
	ortArchive := flag.String("ort-archive", "", "the pinned official ONNX Runtime release archive for this platform, or the pinned official Microsoft.ML.OnnxRuntime NuGet package (colleague builds); its ThirdPartyNotices.txt is packaged")
	semanticRoot := flag.String("semantic-root", "", "directory holding the pinned .local semantic files (default: the repository root)")
	flag.Parse()
	var err error
	switch {
	case *out != "" && *verify == "" && flag.NArg() == 0:
		if err = build(*out, *colleague, *version, *ortArchive, *semanticRoot); err == nil {
			err = check(*out)
		}
	case *verify != "" && *out == "" && flag.NArg() == 0 && !*colleague && *version == "" && *ortArchive == "" && *semanticRoot == "":
		err = check(*verify)
	default:
		err = errors.New("use exactly one of -out DIR or -verify DIR; build options apply to -out only")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "solo-package:", err)
		os.Exit(1)
	}
}

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// runEnv runs a command; a nil env inherits this process's environment.
func runEnv(env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s%s", name, strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return strings.TrimSpace(stdout.String()), nil
}

func run(name string, args ...string) (string, error) { return runEnv(nil, name, args...) }

func digest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func copyFile(from, to string, mode fs.FileMode) error {
	raw, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return err
	}
	return os.WriteFile(to, raw, mode)
}

func build(out string, colleague bool, version, ortArchive, semanticRoot string) error {
	linuxColleague := colleague && runtime.GOOS == "linux"
	if colleague && (runtime.GOOS != "windows" && runtime.GOOS != "linux" || runtime.GOARCH != "amd64") {
		return errors.New("colleague packaging requires native Windows amd64 or Linux amd64")
	}
	if colleague {
		if ok, _ := regexp.MatchString(`^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+|-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`, version); !ok {
			return errors.New("specify -colleague-version as four numeric parts or SemVer such as 0.1.0-beta.1")
		}
	} else if version != "" || ortArchive != "" || semanticRoot != "" {
		return errors.New("-colleague-version, -ort-archive and -semantic-root require -colleague")
	}
	if _, err := os.Stat("go.mod"); err != nil {
		return errors.New("run from the repository root")
	}
	if semanticRoot == "" {
		semanticRoot = "."
	}
	semanticRoot, err := filepath.Abs(semanticRoot)
	if err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) != 0 {
		return errors.New("the output directory must be new or empty")
	}
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	// A source tree exported without its repository names its commit itself.
	commit := os.Getenv("QUIPU_SOURCE_COMMIT")
	if commit == "" {
		if commit, err = run("git", "rev-parse", "HEAD"); err != nil {
			return err
		}
		if dirty, err := run("git", "status", "--porcelain", "--untracked-files=no"); err != nil {
			return err
		} else if dirty != "" {
			commit += "+modified"
		}
	}
	if ok, _ := regexp.MatchString(`^([0-9a-f]{40}|[0-9a-f]{64})(\+modified)?$`, commit); !ok {
		return errors.New("the source commit must be a full lower-case Git commit ID")
	}
	tags := buildTags
	flags := []string{"-trimpath"}
	if linuxColleague {
		// Built from a checkout or a git archive export alike: the commit is
		// stamped explicitly and verified, not taken from VCS metadata.
		tags += ",netgo,osusergo"
		flags = append(flags, "-buildvcs=false")
	}
	flags = append(flags, "-tags", tags)
	server, worker := filepath.Join(out, exeName("quipu3")), filepath.Join(out, exeName("quipu-solo-integrity"))
	roles := map[string]string{filepath.Base(server): "server", filepath.Base(worker): "integrity-worker"}
	serverFlags := slices.Clone(flags)
	var serverEnv []string
	stamp := ""
	if colleague {
		stamp = " -X main.packageVersion=" + version + " -X main.sourceCommit=" + commit
	}
	switch {
	case runtime.GOOS == "windows":
		// The hardened worker and its receipt come from the canonical recipe;
		// their digests are linked into the server, which trusts nothing else.
		stage, err := os.MkdirTemp("", "quipu-solo-worker-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if _, err = run("pwsh", "-NoProfile", "-File", filepath.Join("tooling", "solo-integrity", "build-worker.ps1"), "-OutputRoot", stage); err != nil {
			return err
		}
		if err = copyFile(filepath.Join(stage, "quipu-solo-integrity.exe"), worker, 0755); err != nil {
			return err
		}
		receipt := filepath.Join(out, receiptName)
		if err = copyFile(filepath.Join(stage, "build-receipt.json"), receipt, 0644); err != nil {
			return err
		}
		roles[receiptName] = "integrity-worker-receipt"
		workerSHA, _, err := digest(worker)
		if err != nil {
			return err
		}
		receiptSHA, _, err := digest(receipt)
		if err != nil {
			return err
		}
		linker := "-X " + pinPackage + ".soloWorkerSHA256=" + workerSHA + " -X " + pinPackage + ".soloWorkerReceiptSHA256=" + receiptSHA + stamp
		serverFlags = append(serverFlags, "-ldflags", linker)
	case linuxColleague:
		// The worker is static; quipu3 stays dynamic, because a static glibc
		// binary crashes inside dlopen of ONNX Runtime, and C17 keeps its
		// newest glibc symbol at the 2.34 baseline.
		workerFlags := append(slices.Clone(flags), "-ldflags", `-linkmode external -extldflags "-static -no-pie"`)
		if _, err = run("go", append(append([]string{"build"}, workerFlags...), "-o", worker, "./cmd/quipu-solo-integrity")...); err != nil {
			return err
		}
		serverFlags = append(serverFlags, "-ldflags", strings.TrimSpace(stamp))
		serverEnv = append(os.Environ(), "CGO_CFLAGS="+strings.TrimSpace(os.Getenv("CGO_CFLAGS")+" -std=gnu17"))
	default:
		if _, err = run("go", append(append([]string{"build"}, flags...), "-o", worker, "./cmd/quipu-solo-integrity")...); err != nil {
			return err
		}
	}
	command := []string{"build"}
	target := "./cmd/quipu3"
	if colleague {
		command = []string{"-C", "server", "build"}
		target = "./cmd/quipu3-solo"
	}
	if _, err = runEnv(serverEnv, "go", append(append(command, serverFlags...), "-o", server, target)...); err != nil {
		return err
	}
	if colleague {
		reported, err := run(server, "--version")
		if err != nil || reported != version {
			return errors.New("unified CLI did not report the selected product version")
		}
		if reported, err = run(server, "--source-commit"); err != nil || reported != commit {
			return errors.New("unified CLI did not report the source commit")
		}
	}
	for _, name := range []string{"LICENSE", "LICENSE-NOTICE.md", "NOTICE.md"} {
		if err = copyFile(name, filepath.Join(out, name), 0644); err != nil {
			return err
		}
		roles[name] = "license"
	}
	// License texts: the repository's own; the Windows payload's complete
	// set; on Linux, those of the components that archive ships.
	type licenseSource struct {
		dir   string
		names []string // nil: every file in dir
	}
	payloadLicenses := filepath.Join("installer", "payload", "LICENSES")
	sources := []licenseSource{{dir: "LICENSES"}}
	if colleague {
		const manualEnglish = "english-manual"
		manual, from := "WINDOWS-SOLO.md", filepath.Join("docs", "windows-solo-colleague.md")
		if linuxColleague {
			manual, from = "INSTALL.md", filepath.Join("docs", "linux-solo.md")
		}
		if err = copyFile(from, filepath.Join(out, manual), 0644); err != nil {
			return err
		}
		roles[manual] = manualEnglish
		if linuxColleague {
			sources = append(sources, licenseSource{payloadLicenses, []string{"Go-stdlib-LICENSE.txt", "onnxruntime-LICENSE.txt", "gte-multilingual-base-LICENSE.txt"}})
			if err = copyFile(filepath.Join("scripts", cgroupHelper), filepath.Join(out, cgroupHelper), 0755); err != nil {
				return err
			}
			roles[cgroupHelper] = cgroupHelperRole
		} else {
			sources = []licenseSource{{dir: payloadLicenses}}
		}
	}
	for _, source := range sources {
		names := source.names
		if names == nil {
			entries, err := os.ReadDir(source.dir)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
		}
		for _, name := range names {
			rel := "LICENSES/" + name
			if err = copyFile(filepath.Join(source.dir, name), filepath.Join(out, filepath.FromSlash(rel)), 0644); err != nil {
				return err
			}
			roles[rel] = "license"
		}
	}
	if runtime.GOOS == "windows" && !colleague {
		const rel = "LICENSES/go-winio-LICENSE.txt"
		if err = copyFile(filepath.Join("third_party", "go-winio", "LICENSE"), filepath.Join(out, filepath.FromSlash(rel)), 0644); err != nil {
			return err
		}
		roles[rel] = "license"
	}
	const pins = "embed-artifacts.manifest.json"
	if err = copyFile(filepath.Join("internal", "embed", "artifacts", "manifest.json"), filepath.Join(out, pins), 0644); err != nil {
		return err
	}
	roles[pins] = "embedding-artifact-pins"
	supplied := []string{"ONNX Runtime and embedding models pinned by " + pins + "; fetch with scripts/fetch-embed-artifacts from the source tree"}
	if colleague {
		files, err := semanticFiles()
		if err != nil {
			return err
		}
		for _, f := range files {
			if err = copyPinned(filepath.Join(semanticRoot, filepath.FromSlash(f.path)), filepath.Join(out, filepath.FromSlash(f.path)), f.size, f.sha256); err != nil {
				return err
			}
			roles[f.path] = f.role
		}
		if err = copyRuntimeNotices(ortArchive, filepath.Join(out, filepath.FromSlash(ortNoticesPath))); err != nil {
			return err
		}
		roles[ortNoticesPath] = ortNoticesRole
		supplied = []string{"Embedding models other than the included GTE multilingual base are pinned by " + pins + " only"}
	}
	info, err := buildinfo.ReadFile(server)
	if err != nil {
		return err
	}
	inv := inventory{Version: 1, Platform: runtime.GOOS + "/" + runtime.GOARCH, Go: info.GoVersion, SourceCommit: commit, BuildFlags: flags,
		SuppliedSeparately: supplied}
	if colleague {
		inv.ProductVersion = version
	}
	for _, dep := range info.Deps {
		m := inventoryModule{Path: dep.Path, Version: dep.Version}
		if dep.Replace != nil {
			m.Replace = strings.TrimSpace(dep.Replace.Path + " " + dep.Replace.Version)
		}
		inv.Modules = append(inv.Modules, m)
	}
	files, err := listFiles(out)
	if err != nil {
		return err
	}
	for _, rel := range files {
		sum, size, err := digest(filepath.Join(out, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		inv.Files = append(inv.Files, inventoryFile{Path: rel, Role: roles[rel], Size: size, SHA256: sum})
	}
	raw, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, inventoryName), append(raw, '\n'), 0644)
}

// listFiles returns every regular file under dir except the inventory, as
// sorted slash paths; anything that is not a regular file or directory fails.
func listFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		if rel != inventoryName {
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	slices.Sort(files)
	return files, err
}

// versionParts parses a dotted numeric symbol version such as 2.2.5.
func versionParts(v string) ([]int, bool) {
	var parts []int
	for _, field := range strings.Split(v, ".") {
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, len(parts) != 0
}

// newerThan reports whether version a is newer than b.
func newerThan(a, b []int) bool {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// checkLinuxLinkage checks the Linux beta's linkage: a static integrity
// worker and a quipu3 whose glibc symbols stay at the documented baseline.
func checkLinuxLinkage(server, worker string) error {
	w, err := elf.Open(worker)
	if err != nil {
		return err
	}
	defer w.Close()
	for _, p := range w.Progs {
		if p.Type == elf.PT_INTERP {
			return errors.New("the integrity worker must be linked statically")
		}
	}
	s, err := elf.Open(server)
	if err != nil {
		return err
	}
	defer s.Close()
	symbols, err := s.ImportedSymbols()
	if err != nil {
		return err
	}
	for _, symbol := range symbols {
		v, ok := strings.CutPrefix(symbol.Version, "GLIBC_")
		if !ok {
			continue
		}
		parts, ok := versionParts(v)
		if !ok {
			return fmt.Errorf("quipu3 names an unreadable glibc symbol version %s", symbol.Version)
		}
		if newerThan(parts, linuxGlibcBaseline) {
			return fmt.Errorf("quipu3 requires %s (%s), newer than the documented glibc 2.34 baseline", symbol.Version, symbol.Name)
		}
	}
	return nil
}

func check(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, inventoryName))
	if err != nil {
		return err
	}
	var inv inventory
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&inv); err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	if inv.Version != 1 || inv.Platform != runtime.GOOS+"/"+runtime.GOARCH || inv.Go == "" || inv.SourceCommit == "" || len(inv.Modules) == 0 {
		return errors.New("inventory header is incomplete or for another platform")
	}
	present, err := listFiles(dir)
	if err != nil {
		return err
	}
	listed := map[string]inventoryFile{}
	roles := map[string]string{}
	for _, f := range inv.Files {
		if _, twice := listed[f.Path]; twice || f.Role == "" {
			return fmt.Errorf("inventory entry %s is repeated or has no role", f.Path)
		}
		if roles[f.Role] != "" && f.Role != "license" {
			return fmt.Errorf("the inventory names two files as %s", f.Role)
		}
		listed[f.Path] = f
		roles[f.Role] = f.Path
	}
	for _, rel := range present {
		f, ok := listed[rel]
		if !ok {
			return fmt.Errorf("%s is not in the inventory", rel)
		}
		sum, size, err := digest(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if sum != f.SHA256 || size != f.Size {
			return fmt.Errorf("%s differs from the inventory", rel)
		}
		delete(listed, rel)
	}
	for rel := range listed {
		return fmt.Errorf("%s is listed but missing", rel)
	}
	required := []string{"server", "integrity-worker", "license", "embedding-artifact-pins"}
	if runtime.GOOS == "windows" {
		required = append(required, "integrity-worker-receipt")
	}
	if inv.ProductVersion != "" {
		// A colleague payload always ships the semantic set and therefore the
		// ONNX Runtime notices; an inventory without them is refused.
		required = append(required, "english-manual", ortNoticesRole)
		required = append(required, semanticRoles...)
		if runtime.GOOS == "linux" {
			required = append(required, cgroupHelperRole)
		}
	}
	// Semantic files come as a complete pinned set or not at all, and with
	// them the official ONNX Runtime third-party notices.
	semantic := 0
	for _, role := range semanticRoles {
		if roles[role] != "" {
			semantic++
		}
	}
	if semantic != 0 {
		files, err := semanticFiles()
		if err != nil {
			return err
		}
		for _, f := range files {
			row, ok := listedByRole(inv.Files, f.role)
			if semantic != len(semanticRoles) || !ok || row.Path != f.path || row.Size != f.size || row.SHA256 != f.sha256 {
				return fmt.Errorf("the package's %s differs from its pin", f.role)
			}
		}
		required = append(required, ortNoticesRole)
	}
	for _, role := range required {
		if roles[role] == "" {
			return fmt.Errorf("the package has no %s", role)
		}
	}
	if path := roles[ortNoticesRole]; path != "" && path != ortNoticesPath {
		return fmt.Errorf("the ONNX Runtime notices must be at %s", ortNoticesPath)
	}
	server := filepath.Join(dir, filepath.FromSlash(roles["server"]))
	worker := filepath.Join(dir, filepath.FromSlash(roles["integrity-worker"]))
	info, err := buildinfo.ReadFile(server)
	if err != nil {
		return err
	}
	if info.GoVersion != inv.Go || len(info.Deps) != len(inv.Modules) {
		return errors.New("the server was not built as the inventory says")
	}
	if runtime.GOOS == "windows" {
		// The server must carry exactly the digests of the shipped worker and
		// receipt, and the receipt must describe that worker.
		image, err := os.ReadFile(server)
		if err != nil {
			return err
		}
		var receipt struct {
			WorkerSHA256 string `json:"workerSHA256"`
		}
		receiptRaw, err := os.ReadFile(filepath.Join(dir, receiptName))
		if err != nil || json.Unmarshal(receiptRaw, &receipt) != nil {
			return errors.New("the worker receipt is unreadable")
		}
		var workerSHA, receiptSHA string
		for _, f := range inv.Files {
			switch f.Role {
			case "integrity-worker":
				workerSHA = f.SHA256
			case "integrity-worker-receipt":
				receiptSHA = f.SHA256
			}
		}
		if !strings.EqualFold(receipt.WorkerSHA256, workerSHA) || !bytes.Contains(image, []byte(workerSHA)) || !bytes.Contains(image, []byte(receiptSHA)) {
			return errors.New("the server does not pin the shipped integrity worker and receipt")
		}
	} else {
		// An extracted archive must keep its programs executable.
		for _, role := range []string{"server", "integrity-worker", cgroupHelperRole} {
			if roles[role] == "" {
				continue
			}
			stat, err := os.Stat(filepath.Join(dir, filepath.FromSlash(roles[role])))
			if err != nil {
				return err
			}
			if stat.Mode().Perm()&0o100 == 0 {
				return fmt.Errorf("%s is not executable", roles[role])
			}
		}
	}
	if inv.ProductVersion != "" && runtime.GOOS == "linux" {
		if err = checkLinuxLinkage(server, worker); err != nil {
			return err
		}
	}
	reported, err := run(server, "--version")
	if err != nil {
		return err
	}
	if inv.ProductVersion != "" {
		if reported != inv.ProductVersion {
			return fmt.Errorf("the server reports version %q, the inventory %q", reported, inv.ProductVersion)
		}
		commit, err := run(server, "--source-commit")
		if err != nil {
			return err
		}
		if commit != inv.SourceCommit {
			return fmt.Errorf("the server reports source commit %q, the inventory %q", commit, inv.SourceCommit)
		}
	}
	product := ""
	if inv.ProductVersion != "" {
		product = ", version " + inv.ProductVersion
	}
	fmt.Printf("package %s: %d files verified (%s, %s%s, source %s)\n", dir, len(inv.Files), inv.Platform, inv.Go, product, inv.SourceCommit)
	return nil
}
