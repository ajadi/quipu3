# Third-party notices

Quipu Core as a whole is AGPL-3.0-only licensed (see `LICENSE` and `LICENSE-NOTICE.md`). This file lists the third-party Go
modules pinned in `go.mod` and the native/CGO components the current build links.
Every entry below was verified against the actual module cache under
`.local/gopath/pkg/mod/<module>@<version>/` on 2026-09-14; nothing here is guessed.
`.local/` is gitignored and not part of the source release; module sources are
fetched by `go mod download` from the public module proxy/VCS at build time.

## Direct dependencies (go.mod `require` block)

| Module | Version | License | License text |
|---|---|---|---|
| github.com/asg017/sqlite-vec-go-bindings | v0.1.6 | MIT OR Apache-2.0 (upstream LICENSE-MIT / LICENSE-APACHE) | none in module cache; confirmed upstream 2026-09-14 |
| github.com/mattn/go-sqlite3 | v1.14.52 | MIT | `LICENSE` in module root |
| github.com/modelcontextprotocol/go-sdk | v1.8.0 | Apache-2.0 (in transition; see note) | `LICENSE` in module root |
| github.com/rivo/uniseg | v0.4.7 | MIT | `LICENSE.txt` in module root |
| golang.org/x/sync | v0.20.0 | BSD-3-Clause | `LICENSE` in module root |
| golang.org/x/sys | v0.41.0 | BSD-3-Clause | `LICENSE` in module root |
| golang.org/x/text | v0.29.0 | BSD-3-Clause | `LICENSE` in module root |

## Indirect dependencies (go.mod `require ( ... // indirect )` block)

| Module | Version | License | License text |
|---|---|---|---|
| github.com/google/jsonschema-go | v0.4.3 | MIT | `LICENSE` in module root |
| github.com/segmentio/asm | v1.1.3 | MIT | `LICENSE` in module root |
| github.com/segmentio/encoding | v0.5.4 | MIT | `LICENSE` in module root |
| github.com/yosida95/uritemplate/v3 | v3.0.2 | BSD-3-Clause | `LICENSE` in module root |
| golang.org/x/oauth2 | v0.35.0 | BSD-3-Clause | `LICENSE` in module root |
| golang.org/x/time | v0.15.0 | BSD-3-Clause | `LICENSE` in module root |

These are exactly the modules listed in `go.mod`'s two `require` blocks (seven direct,
six indirect); no other module is a build dependency of Quipu3 per that file.

`go.sum` additionally records checksums for `github.com/golang-jwt/jwt/v5`,
`github.com/google/go-cmp`, and `golang.org/x/tools`. These are not in `go.mod`'s
require list (module-graph/checksum bookkeeping from transitive resolution, not
Quipu3 build dependencies); no notice is produced for them here.

### sqlite-vec-go-bindings note

The module cache directory for `github.com/asg017/sqlite-vec-go-bindings@v0.1.6` ships
no license file, so the license was confirmed upstream on 2026-09-14: the repository
`github.com/asg017/sqlite-vec-go-bindings` carries `LICENSE-MIT` and `LICENSE-APACHE`
(dual-licensed, MIT OR Apache-2.0; GitHub reports Apache-2.0 as the detected license),
and the vendored `sqlite-vec` C source (`cgo/sqlite-vec.c`, `cgo/sqlite-vec.h`) comes
from `github.com/asg017/sqlite-vec`, which is licensed the same way. Quipu3 uses it under
the MIT option. Re-verify when the pinned version changes.

### modelcontextprotocol/go-sdk note

The module's `LICENSE` file states the MCP project is transitioning from MIT to
Apache License 2.0: new code and specification contributions, and contributions with
relicensing consent, are Apache-2.0; contributions from authors who have not yet
consented remain MIT. Documentation contributions (excluding specifications) are
licensed under CC-BY-4.0. The full Apache-2.0 text follows that notice in the same
file. All three statements are reproduced as shipped; this notice does not resolve
the transition on the project's behalf.

### SentencePiece precompiled charsmap implementation note

`internal/embed/tokenizer/unigram/precompiled.go` contains a narrowly adapted
implementation of the SentencePiece precompiled charsmap algorithm derived from
`github.com/trengrj/go-potion` v0.1.2, Copyright (c) 2026 John Trengrove, under
the MIT License. It is source attribution, not a Quipu Core module dependency;
the implementation is owned here because ADR-013 prohibits a second native
tokenizer boundary. The upstream module's `LICENSE` is MIT and its notice is
preserved in the source file. `github.com/rivo/uniseg` is the direct pure-Go
dependency used for Unicode grapheme-boundary behavior.

```text
MIT License

Copyright (c) 2026 John Trengrove

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Native / CGO layer

* **SQLite** — `github.com/mattn/go-sqlite3` embeds the SQLite amalgamation
  (`sqlite3-binding.c`, `sqlite3-binding.h`) directly in its module directory. SQLite
  itself is public domain upstream; the embedding Go module (driver code) is MIT
  licensed as listed above. Quipu3's build scripts (`scripts/check.ps1`,
  `scripts/check.sh`) copy `sqlite3-binding.h` into ignored `.local/native/include/`
  as `sqlite3.h` so the sqlite-vec CGO binding can find it; this is a build-time copy
  of an already-pinned, already-licensed header, not a new redistribution.
* **sqlite-vec** — `github.com/asg017/sqlite-vec-go-bindings` vendors the `sqlite-vec`
  C extension source under `cgo/sqlite-vec.c` and `cgo/sqlite-vec.h` and compiles it
  into the Quipu3 binary via CGO. See the license note above: no license file for this
  vendored code was found in the module cache and none is asserted here.
* **GCC / w64devkit** — the C compiler used on Windows (`w64devkit`) and the Go
  toolchain itself are build-time-only tools. Both live under ignored `.local/toolchains/`
  in this repository, are fetched from their official upstream releases by the
  developer (not committed), and are not redistributed as part of Quipu3's source or
  any release artifact.
* **ONNX Runtime** — `internal/embed/ortcgo` dynamically loads an
  operator-supplied absolute library path for optional model adapters. The pinned
  1.20.1 Windows/Linux artifacts used in validation live only under ignored
  `.local/ort/`; they are not linked at build time or redistributed. The vendored
  C API header carries Microsoft copyright and the MIT license; it is adapted only
  as an ABI declaration.

## How to regenerate this file

Re-derive this table by reading `go.mod`'s two `require` blocks and, for each listed
module, inspecting `.local/gopath/pkg/mod/<module>@<version>/` (after `go mod
download`) for a license file. If a module directory or license file is missing,
state that explicitly rather than assuming a license.
