package artifacts

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Fetcher obtains artifacts through Client. Its verification rules are the
// same for direct files and archive members: a correct existing file is
// retained, an absent file is installed atomically, and a present wrong file
// fails without being silently overwritten.
type Fetcher struct {
	Client *http.Client
}

// Fetch installs the committed artifacts selected for platform under root.
// root must be the repository root, not an arbitrary artifact directory.
func (f Fetcher) Fetch(ctx context.Context, root string, manifest Manifest, platform string) error {
	if err := manifest.Validate(); err != nil {
		return err
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("artifact repository root must be absolute: %q", root)
	}
	selected, err := manifest.ForPlatform(platform)
	if err != nil {
		return err
	}
	for _, artifact := range selected {
		fmt.Printf("artifact %s\n", artifact.Name)
		if err := f.fetchArtifact(ctx, root, artifact); err != nil {
			return fmt.Errorf("artifact %s: %w", artifact.Name, err)
		}
	}
	return nil
}

func (f Fetcher) fetchArtifact(ctx context.Context, root string, artifact Artifact) error {
	if artifact.Archive == nil {
		target, err := rootedPath(root, artifact.Destination)
		if err != nil {
			return err
		}
		return f.downloadOrVerify(ctx, artifact.URL, artifact.Size, artifact.SHA256, target)
	}
	allPresent := true
	for _, member := range artifact.Archive.Files {
		target, err := rootedPath(root, member.Destination)
		if err != nil {
			return err
		}
		present, err := verifyExisting(target, member.Size, member.SHA256)
		if err != nil {
			return fmt.Errorf("verify existing archive member %s: %w", member.Path, err)
		}
		allPresent = allPresent && present
	}
	if allPresent {
		fmt.Println("  verified existing archive members")
		return nil
	}

	local, err := rootedPath(root, ".local")
	if err != nil {
		return err
	}
	archive, err := f.downloadTemporary(ctx, artifact.URL, artifact.Size, artifact.SHA256, local)
	if err != nil {
		return err
	}
	defer os.Remove(archive)
	if err := extractSelected(archive, artifact.Archive, root); err != nil {
		return err
	}
	fmt.Println("  downloaded and verified")
	return nil
}

func (f Fetcher) downloadOrVerify(ctx context.Context, rawURL string, size int64, digest, target string) error {
	present, err := verifyExisting(target, size, digest)
	if err != nil {
		return err
	}
	if present {
		fmt.Println("  verified existing file")
		return nil
	}
	temporary, err := f.downloadTemporary(ctx, rawURL, size, digest, filepath.Dir(target))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("create destination directory: %w", err)
	}
	if err := installTemporary(temporary, target); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	fmt.Println("  downloaded and verified")
	return nil
}

func (f Fetcher) downloadTemporary(ctx context.Context, rawURL string, expectedSize int64, expectedDigest, directory string) (string, error) {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return "", fmt.Errorf("create temporary directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".quipu3-artifact-*")
	if err != nil {
		return "", fmt.Errorf("create temporary file: %w", err)
	}
	path := temporary.Name()
	remove := func(err error) (string, error) {
		_ = temporary.Close()
		_ = os.Remove(path)
		return "", err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return remove(fmt.Errorf("build request: %w", err))
	}
	response, err := f.httpsClient().Do(request)
	if err != nil {
		return remove(fmt.Errorf("download: %w", err))
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return remove(fmt.Errorf("download: HTTP %s", response.Status))
	}
	if response.ContentLength >= 0 && response.ContentLength != expectedSize {
		return remove(fmt.Errorf("download: Content-Length = %d, pinned %d", response.ContentLength, expectedSize))
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(temporary, hash), io.LimitReader(response.Body, expectedSize+1))
	if err != nil {
		return remove(fmt.Errorf("download body: %w", err))
	}
	if written != expectedSize {
		return remove(fmt.Errorf("download size = %d, pinned %d", written, expectedSize))
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != expectedDigest {
		return remove(fmt.Errorf("download sha256 = %s, pinned %s", actual, expectedDigest))
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close verified download: %w", err)
	}
	return path, nil
}

// httpsClient preserves a caller's transport and redirect policy while adding
// the acquisition invariant that an HTTPS manifest URL never downgrades to
// HTTP during a redirect chain. The manifest validates the initial URL.
func (f Fetcher) httpsClient() *http.Client {
	base := f.Client
	if base == nil {
		base = http.DefaultClient
	}
	client := *base
	redirect := client.CheckRedirect
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-HTTPS URL %q", request.URL.String())
		}
		if redirect != nil {
			return redirect(request, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &client
}

func verifyExisting(target string, expectedSize int64, expectedDigest string) (bool, error) {
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%s is a symbolic link", target)
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory", target)
	}
	if info.Size() != expectedSize {
		return false, fmt.Errorf("%s size = %d, pinned %d", target, info.Size(), expectedSize)
	}
	file, err := os.Open(target)
	if err != nil {
		return false, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false, err
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != expectedDigest {
		return false, fmt.Errorf("%s sha256 = %s, pinned %s", target, actual, expectedDigest)
	}
	return true, nil
}

func extractSelected(archivePath string, archive *Archive, root string) error {
	wanted := make(map[string]ArchivedFile, len(archive.Files))
	for _, member := range archive.Files {
		wanted[member.Path] = member
	}
	seen := make(map[string]bool, len(wanted))
	install := func(name string, size int64, reader io.Reader) error {
		member, wanted := wanted[name]
		if !wanted {
			return nil
		}
		if size != member.Size {
			return fmt.Errorf("archive member %s size = %d, pinned %d", name, size, member.Size)
		}
		target, err := rootedPath(root, member.Destination)
		if err != nil {
			return err
		}
		present, err := verifyExisting(target, member.Size, member.SHA256)
		if err != nil {
			return fmt.Errorf("verify existing archive member %s: %w", name, err)
		}
		if present {
			seen[name] = true
			return nil
		}
		if err := installReader(reader, member.Size, member.SHA256, target); err != nil {
			return fmt.Errorf("extract archive member %s: %w", name, err)
		}
		seen[name] = true
		return nil
	}

	switch archive.Format {
	case "zip":
		reader, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("open zip archive: %w", err)
		}
		defer reader.Close()
		for _, file := range reader.File {
			if _, wanted := wanted[file.Name]; !wanted {
				continue
			}
			if !file.Mode().IsRegular() {
				return fmt.Errorf("archive member %s is not a regular file", file.Name)
			}
			stream, err := file.Open()
			if err != nil {
				return fmt.Errorf("open archive member %s: %w", file.Name, err)
			}
			err = install(file.Name, int64(file.UncompressedSize64), stream)
			closeErr := stream.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return fmt.Errorf("close archive member %s: %w", file.Name, closeErr)
			}
		}
	case "tar.gz":
		file, err := os.Open(archivePath)
		if err != nil {
			return fmt.Errorf("open tar archive: %w", err)
		}
		defer file.Close()
		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("open gzip archive: %w", err)
		}
		defer gzipReader.Close()
		tarReader := tar.NewReader(gzipReader)
		for {
			header, err := tarReader.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return fmt.Errorf("read tar archive: %w", err)
			}
			if _, wanted := wanted[header.Name]; !wanted {
				continue
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				return fmt.Errorf("archive member %s is not a regular file", header.Name)
			}
			if err := install(header.Name, header.Size, tarReader); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported archive format %q", archive.Format)
	}
	for name := range wanted {
		if !seen[name] {
			return fmt.Errorf("archive did not contain required member %s", name)
		}
	}
	return nil
}

func installReader(reader io.Reader, expectedSize int64, expectedDigest, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), ".quipu3-artifact-*")
	if err != nil {
		return fmt.Errorf("create destination file: %w", err)
	}
	temporaryPath := temporary.Name()
	remove := func(err error) error {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(temporary, hash), io.LimitReader(reader, expectedSize+1))
	if err != nil {
		return remove(fmt.Errorf("extract data: %w", err))
	}
	if written != expectedSize {
		return remove(fmt.Errorf("extracted size = %d, pinned %d", written, expectedSize))
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != expectedDigest {
		return remove(fmt.Errorf("extracted sha256 = %s, pinned %s", actual, expectedDigest))
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("close extracted file: %w", err)
	}
	if err := installTemporary(temporaryPath, target); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	return nil
}

func installTemporary(temporary, target string) error {
	// Link creates target only if it did not exist at the instant of the call.
	// Unlike a check followed by Rename, it cannot replace a file concurrently
	// installed by another fetcher. Both paths are deliberately in the same
	// directory, so the verified temporary file and its new link are on one
	// filesystem.
	if err := os.Link(temporary, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to replace existing %s", target)
		}
		return fmt.Errorf("install verified file without replacement: %w", err)
	}
	if err := os.Remove(temporary); err != nil {
		return fmt.Errorf("remove installed temporary file: %w", err)
	}
	return nil
}

func rootedPath(root, destination string) (string, error) {
	target := filepath.Join(root, filepath.FromSlash(destination))
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("destination escapes repository root: %q", destination)
	}
	current := root
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("inspect artifact path %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("destination traverses symbolic link %s", current)
		}
	}
	return target, nil
}
