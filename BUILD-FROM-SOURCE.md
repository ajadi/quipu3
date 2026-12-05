# Build Quipu3 Solo from the release source

Download the [0.1.0-beta.22 Corresponding Source](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/Quipu3-Solo-0.1.0-beta.22-corresponding-source.tar.gz)
and its [SHA256SUMS.txt](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/SHA256SUMS.txt). The Windows and Linux binaries identify source commit
~~~text
a82f76d9aee537fd932554d3679cedcf6dca3409
~~~

The source tree is dbef6e7d0944eb7e285ccd38753ef57066a3d23d. The public tag identifies the storefront for the
[same release](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22). The source archive carries its Git archive commit
stamp and contains the build inputs, migrations, installer, worker recipes,
manuals and notices. The build manifests identify each packaged artifact.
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

Extract the source archive. Place the official Go 1.27.1 Windows distribution
in .local/toolchains/go and the verified w64devkit distribution in
.local/toolchains/w64devkit. Put those bin directories first on PATH for
this shell and direct GOPATH to the checkout's .local/gopath. The Windows
integrity-worker recipe uses these checkout-relative directories. From the
source root, initialize a clean local Git checkout.
The locally rebuilt executable will report the commit of that checkout.

~~~powershell
git init -b rebuild
git config --local core.autocrlf false
Add-Content -LiteralPath '.git/info/exclude' -Value '.local/'
git add .
git -c user.name='Local source rebuild' -c user.email='local@example.invalid' commit -m 'Release source snapshot'
go mod download
go -C server mod download
.\scripts\fetch-embed-artifacts.ps1 -Platform windows/amd64
.\scripts\build-colleague-windows.ps1 -Version '0.1.0-beta.22' -FileVersion '0.1.0.22' -Out $out -Iscc $iscc -OrtArchive $ort
~~~

Set the last three variables to absolute paths for an unused output directory
outside the checkout, the compiler and the verified runtime archive.
The [Windows manual](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/INSTALL-WINDOWS.md) covers the Setup and portable
layouts. The included qualify-colleague-windows.py exercises both using a
disposable user-private fixture and loopback connections.

## Linux x86-64

Verify the released source archive and extract it. From its root, download the
pinned Go modules and fetch the native model artifacts. Set SOURCE_ARCHIVE to
the original verified archive, ORT to the official runtime input, and OUT to a
new output path.

~~~sh
go mod download
go -C server mod download
bash scripts/fetch-embed-artifacts.sh
bash scripts/package-solo-linux.sh --version 0.1.0-beta.22 --source "$SOURCE_ARCHIVE" --ort-archive "$ORT" --semantic-root "$PWD" --out "$OUT"
~~~

Follow the [Linux manual](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/INSTALL-LINUX.md) for startup and setup. Keep
the extracted program, worker, native libraries, model and notices together.

## Source for modified network deployments

AGPL section 13 requires operators of modified versions that interact with users
over a network to offer those users the matching Corresponding Source. Link the
running version's source prominently in the integration or access instructions.
