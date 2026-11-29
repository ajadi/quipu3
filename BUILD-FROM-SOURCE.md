# Build from the release source snapshot

This corresponding-source archive accompanies the initial E5 binaries of **0.1.0-beta.1 (Public Beta)**. The packaged CLI and build-recipe version are `0.0.1.20` (build #20), source commit `c093a0a86b41a48d7357a8e080f6ac451b240c0f`.

The corresponding-source archive contains the exact release build sources, the native installer and package recipes, the Windows integrity-worker build recipe, the vendored SQLite and Windows I/O modules, dependency checksums, embedding artifact pins and license notices. It contains no private repository history, working databases, credentials, internal records or test-only fixtures. Original source files have not been edited for this export. Some internal test suites and their fixtures are not part of this build-source distribution.

Get the source archive and its associated binaries and SHA-256 checksums from the same [release page](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1). The release's `inventory.json` and build manifest identify the source commit, model and runtime actually used. Build with the exact release-specific pins; do not substitute similarly named model or runtime files. No access to the private development repository is required.

## Dependencies

The root `go.mod` / `go.sum` and `server/go.mod` / `server/go.sum` identify all pinned Go modules. The public module source archives are available from the [Go module proxy](https://proxy.golang.org/) (for a module/version, `https://proxy.golang.org/<module>/@v/<version>.zip`); Go verifies their checksums with `go mod download`. The local `replace` modules in `third_party` are included directly. See `NOTICE.md` for upstream licenses and sources.

The exact third-party embedding artifacts and ONNX Runtime 1.20.1 release URLs, sizes and digests are in `internal/embed/artifacts/manifest.json` and `tooling/solo-package/main.go`. Use the included `scripts/fetch-embed-artifacts.*` script to fetch and verify the pinned model/tokenizer/runtime into `.local`. Source for ONNX Runtime is available from [microsoft/onnxruntime](https://github.com/microsoft/onnxruntime/releases); select the pinned version in the release manifest. The exact upstream E5 model revision `ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3` and its MIT license are available from [intfloat/multilingual-e5-small](https://huggingface.co/intfloat/multilingual-e5-small/tree/ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3). The Windows integrity recipe patches two files of the original Go runtime after verifying their hashes; get Go 1.27.1 and its source from [go.dev/dl](https://go.dev/dl/). The patch logic is included in `tooling/solo-integrity/build-worker.ps1`. Inno Setup and the compiler are ordinary external build tools, not bundled here.

### Model artifact pins

The installed package bundles these exact upstream MIT-licensed artifacts. The source manifest and fetch script pin their byte sizes, hashes and destinations:

| File | Size | SHA-256 |
| --- | ---: | --- |
| [`onnx/model_O4.onnx`](https://huggingface.co/intfloat/multilingual-e5-small/resolve/ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3/onnx/model_O4.onnx) | 235,052,531 bytes | `4654c156f3e4171abc9c716cdb771bf9116455d15ac1aab364aeeede0e3205b0` |
| [`tokenizer.json`](https://huggingface.co/intfloat/multilingual-e5-small/resolve/ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3/tokenizer.json) | 17,082,730 bytes | `0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39` |

Do not substitute models or tokenizer files. ONNX Runtime is pinned to 1.20.1.

## Linux x86-64

Requires Go 1.27.1, a native C compiler with static glibc for the integrity worker, Git (only to read the source archive's recorded commit), GNU tar, gzip and sha256sum. Use a local Linux filesystem. Extract the source archive and open a shell at its `quipu-solo-src` root:

```sh
go mod download
go -C server mod download
bash scripts/fetch-embed-artifacts.sh -platform linux/amd64
```

Obtain the separately pinned official ONNX Runtime archive required by `scripts/package-solo-linux.sh`. Set `SOURCE` to the absolute path of the **original corresponding-source tar.gz** (not a newly recompressed directory), `ORT` to that official runtime archive, `VERSION` to `0.0.1.20`, and choose a new `OUT` directory outside the source. Invoke:

```sh
bash scripts/package-solo-linux.sh --version "$VERSION" --source "$SOURCE" \
  --ort-archive "$ORT" --semantic-root "$PWD" --out "$OUT"
```

The actual Git commit remains in the original tar's PAX metadata. The recipe verifies the extracted artifact's inventory, version and source identity. Its output's source-archive checksum will refer to this public source distribution rather than the full internal build export.

## Windows x64

Requires PowerShell 7 (`pwsh`), Go 1.27.1 Windows amd64, a native amd64 GCC toolchain, Git and the Inno Setup compiler (`ISCC.exe`). Place Go, GCC and PowerShell on PATH. Extract the source archive to a fresh local directory and open PowerShell at `quipu-solo-src`.

The Windows release recipe requires a clean Git checkout for its own build receipt, so initialize a fresh local repository from this archive. This is a new local source identity, **not** the original private commit; locally built artifacts should not be represented as the official release binaries. No remote is needed.

```powershell
git init -b rebuild
git config core.autocrlf false
Add-Content -LiteralPath '.git/info/exclude' -Value '.local/'
git add .
git -c user.name='Local source rebuild' -c user.email='local@example.invalid' commit -m 'Released source snapshot'

$env:GOPATH = Join-Path (Get-Location) '.local/gopath'
$env:GOMODCACHE = Join-Path $env:GOPATH 'pkg/mod'
go mod download
go -C server mod download
.\scripts\fetch-embed-artifacts.ps1 -Platform windows/amd64
```

Set `$version` to `0.0.1.20`, `$out` to a new absolute output directory outside the source, `$iscc` to the absolute compiler path, and `$ort` to the absolute path of the pinned official runtime archive described by `tooling/solo-package/main.go`. Then:

```powershell
.\scripts\build-colleague-windows.ps1 -Version $version -Out $out -Iscc $iscc -OrtArchive $ort
```

The script builds and verifies the native CLI, integrity worker, Setup and the base portable ZIP; it emits a build manifest. The independently sourced optional configurator and short distribution guides are added to the final official portable ZIP separately. The local build receipt will contain the newly created local commit ID. Differences in receipt metadata, compression or toolchain are not evidence of different original source code. This procedure has not been separately executed against the sanitized public export. The source archive has been byte-checked against all 961 source-input SHA-256 entries in the Windows integrity-worker build receipt, with no missing or mismatched entries. The candidate package was not fully qualified on Windows or Linux; see the release notes for limitations.

## Optional Windows configurator

The separately provided `Quipu3-Solo-Configurator-0.0.1.17-corresponding-source.zip` contains the original source for the unchanged optional standalone GUI plus its license and licensing notice. It depends only on Go's standard library. Extract it, then run `./build.ps1` in PowerShell on a Windows x64 machine with Go installed. Read the included configurator README for details. Its compatible product version and acceptance status are stated in the release's configurator manifest; this program is independent of the Setup wizard.
