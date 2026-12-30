# Build Quipu3 Solo from source

The complete source is tracked in the public repository. Clone it and use the
[exact source snapshot for 0.9.0](https://github.com/ajadi/quipu3/tree/v0.9.0-source):

~~~sh
git clone https://github.com/ajadi/quipu3.git
cd quipu3
git checkout v0.9.0-source
~~~

The distributed 0.9.0 Windows and Linux executables report the exact public
commit tagged `v0.9.0-source` via `quipu3 --source-commit`. The release's build
manifest identifies that commit and the package hashes. A local rebuild may not
be byte-identical to the published binary. Check a downloaded package against
[SHA256SUMS.txt](https://github.com/ajadi/quipu3/releases/download/v0.9.0/SHA256SUMS.txt)
published with the release.

[Build instructions for the first public beta](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1)

## Prerequisites

- Go 1.27.1, Git, and a native x64 C compiler. Windows Setup requires the x64
  Inno Setup 7.1.1 compiler. Linux packages target x86-64 with glibc 2.34 or newer
  and the GNU C++ runtime.
- Verify Go dependencies against go.sum at the source root and in server. The
  build includes vendored SQLite and Windows named-pipe support.
- Fetch the pinned model, tokenizer and ONNX Runtime 1.20.1 using the included
  platform-specific fetch script. The exact GTE INT8 model also remains available
  as [the original public model asset](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/gte-int8.onnx).
  Use the official runtime archive or Microsoft.ML.OnnxRuntime 1.20.1 NuGet
  package accepted by the build recipe. Keep the pins and third-party notices.

## Windows x64

From the checked-out source tree, place the official Go 1.27.1 Windows distribution
in .local/toolchains/go and the verified w64devkit distribution in
.local/toolchains/w64devkit. Put those bin directories first on PATH for
this shell and direct GOPATH to the checkout's .local/gopath. The Windows
integrity-worker recipe uses these checkout-relative directories. From the
source root, use the clean Git checkout created above.
The locally rebuilt executable will report the commit of that checkout.

~~~powershell
Add-Content -LiteralPath '.git/info/exclude' -Value '.local/'
go mod download
go -C server mod download
.\scripts\fetch-embed-artifacts.ps1 -Platform windows/amd64
.\scripts\build-colleague-windows.ps1 -Version '0.9.0' -FileVersion '0.9.0.0' -Out $out -Iscc $iscc -OrtArchive $ort
~~~

Set the last three variables to absolute paths for an unused output directory
outside the checkout, the compiler and the verified runtime archive.
The [Windows manual](https://github.com/ajadi/quipu3/releases/download/v0.9.0/INSTALL-WINDOWS.md) covers the Setup and portable
layouts. The included qualify-colleague-windows.py exercises both using a
disposable user-private fixture and loopback connections.

## Linux x86-64

From the checked-out source tree, download the pinned Go modules and fetch the
native model artifacts. The Linux packaging recipe consumes a local Git archive
of the exact source checkout (not a release download). Set ORT to the official
runtime input and OUT to a new output path. Keep the temporary archive outside
the checkout.

~~~sh
go mod download
go -C server mod download
bash scripts/fetch-embed-artifacts.sh
SOURCE_ARCHIVE="$(mktemp --suffix=.tar.gz)"
git archive --format=tar.gz --prefix=quipu-solo-src/ HEAD > "$SOURCE_ARCHIVE"
bash scripts/package-solo-linux.sh --version 0.9.0 --source "$SOURCE_ARCHIVE" --ort-archive "$ORT" --semantic-root "$PWD" --out "$OUT"
~~~

Follow the [Linux manual](https://github.com/ajadi/quipu3/releases/download/v0.9.0/INSTALL-LINUX.md) for startup and setup. Keep
the extracted program, worker, native libraries, model and notices together.

## Source for modified network deployments

AGPL section 13 requires operators of modified versions that interact with users
over a network to offer those users the matching Corresponding Source. Link the
running version's source prominently in the integration or access instructions.
