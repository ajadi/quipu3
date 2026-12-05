# Quipu3 icon provenance

The owner approved the compact logo on 2026-11-29 for every Windows executable and shortcut of Quipu3
Solo releases. The files here are byte-identical copies of the public repository's files at commit
`bb3f28cccfd40b47cea105f5e72b550d5c6ae45f` (`ajadi/quipu3`, `assets/`).

| File | SHA-256 | Origin |
| --- | --- | --- |
| `quipu3-compact.png` | `313c783ffd46b4c6e4bcf66a7ab0e8525bb0c393e1290660088efd6f2edf8695` | the owner-approved compact logo artwork |
| `quipu3.ico` | `ff3729f0c87d0cbd79f602cc85b367c8ed11aa5c928fd85dec90f01a620f3f05` | converted from `quipu3-compact.png` with Pillow 12.3.0 |

`quipu3.ico` holds seven PNG-compressed images: 16, 24, 32, 48, 64, 128 and 256 pixels, all 32-bit.

Where the icon is used:

- **Setup, and Settings, which is a copy of Setup.** `installer/QuipuSoloColleague.iss` sets `SetupIconFile`
  and `UninstallDisplayIcon`. The Start menu shortcut points at Settings and shows its icon.
- **`quipu3.exe` and `quipu-solo-integrity.exe`.** Each command's package directory holds the icon resource
  object `rsrc_windows_amd64.syso`:
  - `server/cmd/quipu3-solo/rsrc_windows_amd64.syso`
  - `cmd/quipu-solo-integrity/rsrc_windows_amd64.syso`

  Go links that object into the Windows executable only. Both objects come from the same command, and the
  output is deterministic:

  ```sh
  python3 -I scripts/gen-windows-icon-syso.py assets/quipu3.ico server/cmd/quipu3-solo/rsrc_windows_amd64.syso
  python3 -I scripts/gen-windows-icon-syso.py --check assets/quipu3.ico cmd/quipu-solo-integrity/rsrc_windows_amd64.syso
  ```

  Both objects have SHA-256 `0065035a122482b7c897ef3768d23f5026c0331ccb12ae80aa3966f6c492899a`.
