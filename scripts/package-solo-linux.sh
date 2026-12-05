#!/usr/bin/env bash
# Builds and verifies the Quipu Solo Linux x86-64 beta archive from a
# `git archive` export of one commit (reconciled audit RB-18). It replaces the
# out-of-tree recipe that built 0.0.1.16. Nothing is downloaded, published or
# uploaded; the output directory must be new.
#
#   scripts/package-solo-linux.sh --version 0.1.0-beta.1 --source SRC.tar.gz \
#       --ort-archive onnxruntime-linux-x64-1.20.1.tgz --semantic-root DIR --out NEW \
#       [--draft-docs]
#
#   The archive is Quipu3-Solo-VERSION-linux-amd64.tar.gz and holds one folder,
#   Quipu3-Solo-linux-amd64, so the program path stays the same across versions.
#   --draft-docs     a measurement build only: allow "[TO MEASURE" placeholders
#                    in the packaged manual (recorded in build-manifest.json);
#                    without it a manual that still has one is refused.
#   --source         git archive --format=tar.gz --prefix=quipu-solo-src/ COMMIT
#                    (any single prefix directory). Its pax header names COMMIT,
#                    which is stamped into quipu3 and recorded in the inventory.
#                    Check the export separately: the decompressed bytes equal a
#                    fresh `git archive --format=tar --prefix=... COMMIT`.
#   --ort-archive    the official ONNX Runtime release archive pinned in
#                    internal/embed/artifacts/manifest.json, or the official
#                    Microsoft.ML.OnnxRuntime 1.20.1 NuGet package pinned in
#                    tooling/solo-package (its Linux library must equal the
#                    shipped one); identity is checked and its
#                    ThirdPartyNotices.txt is packaged.
#   --semantic-root  a directory holding the pinned .local/models/... and
#                    .local/ort/... files, checked against the same manifest.
#
# Needs Linux x86-64, git (get-tar-commit-id only), Go with the modules in its
# cache (GOPROXY defaults to off), a C compiler with static glibc for the
# worker, GNU tar, gzip, sha256sum. The archive is verified from a fresh
# extraction: inventory, digests, pins, static worker, glibc 2.34 baseline,
# product version and source commit reported by quipu3.
set -euo pipefail
umask 077
usage() { sed -n '2,34p' "$0" >&2; exit 2; }
fail() { echo "package-solo-linux: $*" >&2; exit 1; }
version= source= ort= semantic= out= draft=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) version=${2-}; shift 2 || usage ;;
        --source) source=${2-}; shift 2 || usage ;;
        --ort-archive) ort=${2-}; shift 2 || usage ;;
        --semantic-root) semantic=${2-}; shift 2 || usage ;;
        --out) out=${2-}; shift 2 || usage ;;
        --draft-docs) draft=true; shift ;;
        *) usage ;;
    esac
done
[[ -n $version && -n $source && -n $ort && -n $semantic && -n $out ]] || usage
# Four numeric parts (0.0.1.20) or SemVer with an optional pre-release (0.1.0-beta.1).
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+|-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]] || fail "the version needs four numeric parts or SemVer such as 0.1.0-beta.1"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail "build on Linux x86-64"
source=$(realpath -e "$source") && ort=$(realpath -e "$ort") && semantic=$(realpath -e "$semantic") || fail "an input is missing"
out=$(realpath -m "$out")
[[ ! -e $out ]] || fail "choose a new output directory"

commit=$(gzip -dc "$source" | git get-tar-commit-id) || true
[[ $commit =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail "the source archive does not name its commit; export it with git archive from a commit"

job=$(mktemp -d "${TMPDIR:-/tmp}/quipu-solo-linux.XXXXXXXX")
trap 'rm -rf "$job"' EXIT
mkdir "$job/raw" "$job/include" "$job/check"
tar -xzf "$source" -C "$job/raw" --no-same-owner
shopt -s nullglob dotglob
entries=("$job/raw"/*)
shopt -u nullglob dotglob
[[ ${#entries[@]} -eq 1 && -d ${entries[0]} && -f ${entries[0]}/go.mod ]] || fail "the source archive must hold one prefix directory with go.mod"
src=${entries[0]}
cd "$src"

if [[ $draft != true ]] && grep -q '\[TO MEASURE' docs/linux-solo.md; then
    fail "docs/linux-solo.md still has [TO MEASURE placeholders; fill them, or pass --draft-docs for a measurement build"
fi
cp third_party/go-sqlite3/sqlite3-binding.h "$job/include/sqlite3.h"
export CGO_ENABLED=1 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOWORK=off
export GOPROXY=${GOPROXY:-off} GOTOOLCHAIN=${GOTOOLCHAIN:-local} GOFLAGS=${GOFLAGS:--mod=mod}
export CGO_CFLAGS="-I$job/include -DSQLITE_ENABLE_DBPAGE_VTAB"
go version

dir=Quipu3-Solo-linux-amd64
name=Quipu3-Solo-$version-linux-amd64
mkdir -p "$out/payload"
QUIPU_SOURCE_COMMIT=$commit go run ./tooling/solo-package -colleague -colleague-version "$version" \
    -ort-archive "$ort" -semantic-root "$semantic" -out "$out/payload/$dir"

# git archive gives every file the commit time; use it for reproducible members.
epoch=${SOURCE_DATE_EPOCH:-$(stat -c %Y go.mod)}
archive="$out/$name.tar.gz"
tar -C "$out/payload" --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$dir" | gzip -9n > "$archive"

# Verify what a tester extracts, not the build directory.
tar -xzf "$archive" -C "$job/check" --no-same-owner
shopt -s nullglob dotglob
extracted=("$job/check"/*)
shopt -u nullglob dotglob
[[ ${#extracted[@]} -eq 1 && ${extracted[0]} == "$job/check/$dir" ]] || fail "the archive must hold only $dir/"
go run ./tooling/solo-package -verify "$job/check/$dir"

sha() { sha256sum "$1" | cut -d' ' -f1; }
bytes() { stat -c %s "$1"; }
text() { printf '%s' "$1" | tr -d '"\\\000-\037'; }
inventory="$job/check/$dir/inventory.json"
{
    printf '{\n'
    printf '  "version": "%s",\n' "$version"
    printf '  "draft_docs": %s,\n' "$draft"
    printf '  "source_commit": "%s",\n' "$commit"
    printf '  "source_archive": {"name": "%s", "bytes": %s, "sha256": "%s"},\n' "$(text "$(basename "$source")")" "$(bytes "$source")" "$(sha "$source")"
    printf '  "onnxruntime_archive": {"name": "%s", "bytes": %s, "sha256": "%s"},\n' "$(text "$(basename "$ort")")" "$(bytes "$ort")" "$(sha "$ort")"
    printf '  "go": "%s",\n' "$(text "$(go env GOVERSION)")"
    printf '  "cc": "%s",\n' "$(text "$(${CC:-gcc} --version | head -n 1)")"
    printf '  "inventory": {"bytes": %s, "sha256": "%s"},\n' "$(bytes "$inventory")" "$(sha "$inventory")"
    printf '  "artifacts": [{"name": "%s.tar.gz", "bytes": %s, "sha256": "%s"}]\n' "$name" "$(bytes "$archive")" "$(sha "$archive")"
    printf '}\n'
} > "$out/build-manifest.json"
cat "$out/build-manifest.json"
