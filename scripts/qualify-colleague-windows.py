"""Exercise the exact colleague Setup and ZIP on Windows in a private disposable directory.

Requires a fresh review build with the /FIXTUREROOT installer contract and Go in PATH.
The Windows fixture suppresses shortcuts and uninstaller registration. Never point this
script at a previous release installer. The source integration test exercises the two
actual executables and two synthetic clients over loopback.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import socket
import stat
import subprocess
import uuid
import zipfile


FILES = ("quipu3.exe", "quipu-solo-integrity.exe", "quipu-solo-integrity.receipt.json",
         "inventory.json", "embed-artifacts.manifest.json",
         "WINDOWS-SOLO.md", "LICENSE", "LICENSE-NOTICE.md", "NOTICE.md")
LICENSES = ("LICENSES/Go-stdlib-LICENSE.txt", "LICENSES/go-winio-LICENSE.txt",
            "LICENSES/Inno-Setup-LICENSE.txt", "LICENSES/MIT-pre-AGPL.txt",
            "LICENSES/gte-multilingual-base-LICENSE.txt", "LICENSES/onnxruntime-LICENSE.txt",
            # Taken by tooling/solo-package from the SHA-256-pinned official release archive.
            "LICENSES/onnxruntime-ThirdPartyNotices.txt")
# The pinned GTE multilingual base model (TASK-160), its tokenizer and ONNX
# Runtime, in the layout the Solo host loads beside quipu3.exe for search by
# meaning.
SEMANTIC = (".local/models/gte-multilingual-base/onnx/model_int8.onnx",
            ".local/models/gte-multilingual-base/tokenizer.json",
            ".local/ort/onnxruntime-win-x64-1.20.1/lib/onnxruntime.dll")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def execute(args, env, cwd):
    result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=300, check=False)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed with exit {result.returncode}")
    return result.stdout


def remove_fixture(root):
    def retry_readonly(operation, path, exc_info):
        error = exc_info[1]
        item = Path(path)
        if (not isinstance(error, PermissionError) or getattr(error, "winerror", None) != 5
                or operation not in (os.unlink, os.rmdir)
                or not item.is_relative_to(root) or item.resolve(strict=True) != item):
            raise error
        info = item.lstat()
        attrs = info.st_file_attributes
        if (not attrs & stat.FILE_ATTRIBUTE_READONLY or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise error
        # Windows Shell marks some generated Start Menu directories read-only.
        # On Windows chmod changes that DOS attribute without touching the DACL.
        os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
        operation(path)

    shutil.rmtree(root, onerror=retry_readonly)
    if os.path.lexists(root):
        raise RuntimeError("disposable fixture was not removed")


def check_pair(setup, archive, parent):
    src = Path(__file__).resolve().parents[1]
    if os.name != "nt" or not parent.is_dir():
        raise ValueError("Windows and an existing private disposable fixture parent are required")
    # Inherit the approved fixture's user/SYSTEM ACL. Python's special 0700
    # Windows ACL includes Owner Rights, which the product correctly refuses.
    with ExitStack() as cleanup:
        root = parent / ("qc-" + uuid.uuid4().hex[:10])
        root.mkdir()
        cleanup.callback(remove_fixture, root)
        program, data, portable = [root / name for name in ("program", "data", "zip")]
        env = os.environ.copy()
        for key, name in {"HOME": "user", "USERPROFILE": "user", "APPDATA": "user/roaming",
                          "LOCALAPPDATA": "user/local", "TEMP": "temp", "TMP": "temp",
                          "CODEX_HOME": "codex", "CLAUDE_CONFIG_DIR": "claude"}.items():
            path = root / name
            path.mkdir(exist_ok=True, parents=True)
            env[key] = str(path)
        env["QUIPU_SOLO_TEST_ROOT"] = str(parent)
        revision = execute(["git", "rev-parse", "HEAD"], env, src).decode().strip()
        manifest = json.loads((setup.parent / "build-manifest.json").read_bytes())
        if manifest["source_commit"] != revision:
            raise ValueError("setup manifest is for a different source revision")
        actual = {(f.name, f.stat().st_size, sha(f)) for f in (setup, archive)}
        expected_artifacts = {(f["name"], f["bytes"], f["sha256"]) for f in manifest["artifacts"]}
        if actual != expected_artifacts or len(manifest["artifacts"]) != 2:
            raise ValueError("Setup and ZIP differ from the selected build manifest")
        portable.mkdir()
        # Only write known flat portable files; no archive member chooses its destination.
        with zipfile.ZipFile(archive) as bundle:
            members = bundle.namelist()
            entries = [m for m in members if PurePosixPath(m).name == "quipu3.exe"]
            if len(entries) != 1 or len(members) != len(set(members)):
                raise ValueError("ZIP must have one unambiguous portable program")
            prefix = entries[0][:-len("quipu3.exe")]
            expected = {prefix + name for name in FILES + LICENSES + SEMANTIC}
            if expected != {m for m in members if not m.endswith("/")}:
                raise ValueError("ZIP payload differs from the reviewed inventory of files")
            for name in FILES + LICENSES + SEMANTIC:
                path = PurePosixPath(name)
                if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
                    raise ValueError("invalid portable payload path")
                destination = portable.joinpath(*path.parts)
                destination.parent.mkdir(exist_ok=True, parents=True)
                with bundle.open(prefix + name) as source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)
        flags = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/FIXTUREROOT=" + str(root)]
        execute([str(setup), *flags, "/DIR=" + str(program), "/DATA=" + str(data)], env, root)
        settings = program / "Quipu Solo Settings.exe"
        if sha(settings) != sha(setup):
            raise ValueError("installed Settings differs from the submitted Setup")
        for name in FILES + LICENSES + SEMANTIC:
            if sha(portable / name) != sha(program / name):
                raise ValueError("Setup and ZIP differ: " + name)
        inventory = json.loads((portable / "inventory.json").read_bytes())
        if inventory["source_commit"] != revision or inventory["platform"] != "windows/amd64":
            raise ValueError("package revision or target differs from the selected checkout")
        rows = inventory["files"]
        if len(rows) != len(expected) - 1 or {row["path"] for row in rows} != set(FILES + LICENSES + SEMANTIC) - {"inventory.json"}:
            raise ValueError("recorded inventory omits or duplicates a payload file")
        for row in rows:
            item = portable / row["path"]
            if row["size"] != item.stat().st_size or row["sha256"] != sha(item):
                raise ValueError("payload differs from its inventory: " + row["path"])
        def show():
            raw = execute([str(program / "quipu3.exe"), "settings", "show", "--data-dir", str(data)], env, root)
            return json.loads(raw)
        before = show()
        if before.get("mode") != "local" or not before.get("core") or not before.get("project_id"):
            raise ValueError("default local installation did not initialize its binding")
        execute([str(settings), *flags, "/SETTINGS", "/READONLYCHECK"], env, root)
        after = show()
        if after != before:
            raise ValueError("opening installed Settings changed the saved configuration")
        print("PASS installed Settings reopened the same local project", flush=True)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        try:
            execute([str(settings), *flags, "/SETTINGS", "/MODE=shared", "/LISTEN=127.0.0.1",
                     "/PEER=127.0.0.1", "/PORT=" + str(port)], env, root)
            shared = show()
            binding = ("data", "database", "core", "project", "project_id")
            if shared["mode"] != "shared" or shared["endpoint"] != f"https://127.0.0.1:{port}/mcp" or any(
                    shared[k] != before[k] for k in binding):
                raise ValueError("installed Settings did not share the original database")
            execute([str(settings), *flags, "/SETTINGS", "/MODE=local"], env, root)
            local = show()
            if local["mode"] != "local" or any(local[k] != before[k] for k in binding):
                raise ValueError("installed Settings did not restore the local binding")
        finally:
            execute([str(program / "quipu3.exe"), "host", "stop", "--data", str(data)], env, root)
        print("PASS installed Settings applied shared and local mode to the same database", flush=True)
        for kind, folder in (("Setup", program), ("ZIP", portable)):
            env["QUIPU_COLLEAGUE_BINARY"] = str(folder / "quipu3.exe")
            result = execute(["go", "test", "-mod=readonly", "-tags", "sqlite_fts5,sqlite_preupdate_hook",
                              "-count=1", "-timeout=4m", "-run", "^TestColleagueModesActualExecutable$",
                              "-v", "."], env, src / "server")
            if b"--- PASS: TestColleagueModesActualExecutable" not in result:
                raise RuntimeError("candidate executable test did not pass")
            print(f"PASS {kind}: actual local stdio, shared loopback HTTPS and mode changes", flush=True)
        print(json.dumps({"setup_sha256": sha(setup), "zip_sha256": sha(archive),
                          "binary_sha256": sha(portable / "quipu3.exe")}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--setup", type=Path, required=True)
    parser.add_argument("--zip", dest="archive", type=Path, required=True)
    parser.add_argument("--fixture-parent", type=Path, required=True)
    options = parser.parse_args()
    check_pair(options.setup.resolve(strict=True), options.archive.resolve(strict=True),
               options.fixture_parent.resolve(strict=True))
