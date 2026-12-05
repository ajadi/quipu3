#!/usr/bin/env bash
# Fetches only the manifest-pinned embedding test artifacts. This is separate
# from check.sh so ordinary builds and CI remain fully artifact-free.
set -euo pipefail
cd "$(dirname "$0")/.."
q3_go="${Q3_GO:-go}"
if ! command -v "$q3_go" >/dev/null 2>&1 && [[ -x .local/toolchains/go/bin/go ]]; then
    q3_go=.local/toolchains/go/bin/go
fi
"$q3_go" run ./internal/embed/artifacts/cmd/fetch "$@"
