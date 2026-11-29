# Build Quipu3 Solo from the release source

The GTE edition of 0.1.0-beta.1 corresponds to commit `dceefd4aea10ef671b198a8409ddce1860be8cbb` (tree `15b557d0fdf9fa8012087594b6ef18dbb7e3b2c9`). Download the corresponding-source archive and checksums from the release. The prior E5 source archives refer to the initial binaries, not this edition.

The archive includes exact build inputs, source modules and vendored SQLite, native Windows integrity-worker recipe, installer, icon artwork and deterministic icon generator, manuals and licenses. All 965 source-input hashes in the Windows build receipt match. Private history, credentials, databases and internal test fixtures are not included. The source distribution has not been independently rebuilt as a clean local checkout; locally generated metadata will identify its local Git commit, not the official original.

## Dependencies

Use Go 1.27.1, a native C compiler (Windows x64 GCC or Linux GCC), Git and, for Setup, a properly licensed Inno Setup compiler. Download modules with `go mod download` both at the root and in `server`; Go verifies pinned `go.sum`. Obtain ONNX Runtime 1.20.1 from the official upstream release or the pinned NuGet package identified in the package recipe. The GTE model is Apache-2.0. Its [upstream revision](https://huggingface.co/Alibaba-NLP/gte-multilingual-base/tree/6dde5e2ebcac02a5459a3cf310346901fa1dc8ff) supplies the original model/tokenizer. The exact quantized `gte-int8.onnx` is provided on this release (306658426 bytes, SHA-256 `b57b3ecba9e481630776bcf00e93ef05c4df4c9967f2e2cced9f1c37d357847b`). The tokenizer is pinned in `internal/embed/artifacts/manifest.json`. Use the included fetch scripts; do not substitute model files or arbitrarily change vectors. See NOTICE.md and LICENSES.

## Windows

Extract the source archive. Initialize a new local Git repository from the source tree (no remote required), with `.local/` excluded. Example:

```powershell
git init -b rebuild
git config core.autocrlf false
Add-Content -LiteralPath '.git/info/exclude' -Value '.local/'
git add .
git -c user.name='Local source rebuild' -c user.email='local@example.invalid' commit -m 'Released source snapshot'
go mod download
go -C server mod download
.\scripts\fetch-embed-artifacts.ps1 -Platform windows/amd64
```

Use a clean checkout, an absolute new output directory outside it, the exact compiler and runtime archive paths, and run:

```powershell
.\scripts\build-colleague-windows.ps1 -Version '0.1.0-beta.1' -FileVersion '0.1.0.20' -Out $out -Iscc $iscc -OrtArchive $ort
```

Do not pass `-DraftDocs`. Inspect the output build manifest, inventory and SHA-256. The current portable ZIP is the native base package, not the older standalone configurator. The earlier configurator corresponding-source ZIP is retained for historical reference only.

## Linux

In a fresh Git checkout initialized from the archive as above, fetch the pinned Linux embedding artifacts using `scripts/fetch-embed-artifacts.sh`, download the Go modules and set `$ORT` to the verified ONNX Runtime archive. Make a local source archive using `git archive` with `--prefix=quipu-solo-src/`, then run the included release packaging script:

```bash
bash scripts/package-solo-linux.sh --version 0.1.0-beta.1 --source "$SOURCE_ARCHIVE" --ort-archive "$ORT" --semantic-root "$PWD" --out "$OUT"
```

Use an unused output directory. Do not pass `--draft-docs`. The official Linux build manifest records the original full build input archive, which is not the sanitized corresponding-source distribution. The latter contains the buildable source tree, not private development history. Follow the included OS-specific installation manual and release limitations.
