param([string]$OutputRoot = '', [switch]$PrintRecipe)
$ErrorActionPreference = 'Stop'
$buildFlags = @('-trimpath', '-tags', 'sqlite_fts5,sqlite_preupdate_hook')
$buildRecipe = [ordered]@{
 version=1; recipe='quipu-solo-integrity-windows-v1'; go='go1.27.1 windows/amd64'
 runtimeHardening=@('commit-failfast-except-invalid-address','allocation-failfast','thread-failfast')
 flags=$buildFlags
}
if ($PrintRecipe) { $buildRecipe | ConvertTo-Json -Depth 4 -Compress; return }
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
if (!$OutputRoot) { $OutputRoot = Join-Path $repo '.local/solo-integrity-private' }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$source = Join-Path $repo '.local/toolchains/go'
if (!(Test-Path -LiteralPath (Join-Path $source 'bin/go.exe'))) {
 $source = (& go env GOROOT)
 if ($LASTEXITCODE -or !$source) { throw 'Cannot locate the pinned Go toolchain' }
}
$private = Join-Path $OutputRoot 'go'
if ($private -eq $source -or $private.StartsWith($source + [IO.Path]::DirectorySeparatorChar)) { throw 'Private runtime must not modify shared Go' }
$pins = @{
 'mem_windows.go' = '1F915E8B6034C4815FCD52BA9E878808A66F81DD196A29D4ACF8E202AC124837'
 'os_windows.go' = 'E89FC1C8927F8A8BF0FFD862709A7CED6D751D221792329C0D75BB5616CB009D'
}
if ((& "$source/bin/go.exe" version) -ne ('go version ' + $buildRecipe.go)) { throw 'Requires pinned Go1.27.1 windows/amd64' }
foreach ($name in $pins.Keys) {
 if ((Get-FileHash "$source/src/runtime/$name" -Algorithm SHA256).Hash -ne $pins[$name]) { throw "Unexpected pinned runtime: $name" }
}
New-Item -ItemType Directory -Force $OutputRoot | Out-Null
if (!(Test-Path $private)) { Copy-Item -LiteralPath $source -Destination $private -Recurse }
# Regenerate patched files exclusively from verified originals, never patch an already patched body.
$mem = [IO.File]::ReadAllText("$source/src/runtime/mem_windows.go")
$mem = $mem.Replace('return unsafe.Pointer(stdcall(_VirtualAlloc, 0, n, _MEM_COMMIT|_MEM_RESERVE, _PAGE_READWRITE))', @'
p := stdcall(_VirtualAlloc, 0, n, _MEM_COMMIT|_MEM_RESERVE, _PAGE_READWRITE)
 if p == 0 && n != 0 {
  print("runtime: private integrity allocation refused errno=", getlasterror(), "\n")
  throw("private integrity memory allocation refused")
 }
 return unsafe.Pointer(p)
'@)
$replacement = @'
func sysUsedOS(v unsafe.Pointer, n uintptr) {
 // Only crossing distinct reserved regions permits a smaller commit retry.
 // Memory refusals and unknown errors are terminal before another allocation.
 p := stdcall(_VirtualAlloc, uintptr(v), n, _MEM_COMMIT, _PAGE_READWRITE)
 if p == uintptr(v) { return }
 if getlasterror() != 487 { throw("private integrity memory commit refused") }
 k := n
 for k > 0 {
  small := k
  for small >= 4096 {
   p = stdcall(_VirtualAlloc, uintptr(v), small, _MEM_COMMIT, _PAGE_READWRITE)
   if p == uintptr(v) { break }
   errno := getlasterror()
   if errno != 487 { print("runtime: private integrity commit refused errno=", errno, "\n"); throw("private integrity memory commit refused") }
   small /= 2
   small &^= 4096 - 1
  }
  if small < 4096 { throw("private integrity invalid commit region") }
  v = add(v, small)
  k -= small
 }
}

'@
$mem = [regex]::Replace($mem, '(?s)func sysUsedOS\(.*?(?=func sysHugePageOS)', $replacement)
[IO.File]::WriteAllText("$private/src/runtime/mem_windows.go", $mem)
$os = [IO.File]::ReadAllText("$source/src/runtime/os_windows.go")
$os = [regex]::Replace($os, '(?s)func createThread\(stackSize uintptr, fn unsafe.Pointer, arg unsafe.Pointer\) \(handle uintptr, err uint32\) \{.*?\r?\n\}', @'
func createThread(stackSize uintptr, fn unsafe.Pointer, arg unsafe.Pointer) (handle uintptr, err uint32) {
 // Private worker: do not hide a failed resource admission behind a retry.
 handle = stdcall_no_g(_CreateThread, 0, stackSize, uintptr(fn), uintptr(arg), 0, 0)
 if handle == 0 { err = getlasterror() }
 return handle, err
}
'@)
[IO.File]::WriteAllText("$private/src/runtime/os_windows.go", $os)
& "$private/bin/gofmt.exe" -w "$private/src/runtime/mem_windows.go" "$private/src/runtime/os_windows.go"
if ($LASTEXITCODE) { throw 'Runtime formatting failed' }
$env:GOROOT = $private
$env:GOTOOLCHAIN = 'local'
$env:GOCACHE = Join-Path $OutputRoot 'cache'
$env:GOPATH = Join-Path $repo '.local/gopath'
$env:CGO_ENABLED = '1'
$env:CC = 'gcc'
$include = [IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'include'))
Copy-Item -LiteralPath (Join-Path $repo 'third_party/go-sqlite3/sqlite3-binding.h') -Destination (Join-Path $include.FullName 'sqlite3.h') -Force
$env:CPATH = $include.FullName
$env:CGO_CFLAGS = '-DSQLITE_ENABLE_DBPAGE_VTAB'
$env:PATH = (Join-Path $repo '.local/toolchains/w64devkit/bin') + ';' + $env:PATH
Push-Location $repo
try {
 function Get-BuildInputs {
  @(& git ls-files --cached --others --exclude-standard -- '*.go' '*.c' '*.h' 'go.mod' 'go.sum') | Sort-Object -Unique | ForEach-Object {
   if ($_ -notlike '*_test.go' -and (Test-Path -LiteralPath $_ -PathType Leaf)) { [ordered]@{path=$_; sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash} }
  }
 }
 $before = @(Get-BuildInputs)
 & "$private/bin/go.exe" mod verify
 if ($LASTEXITCODE) { throw 'Module cache integrity verification failed' }
 & "$private/bin/go.exe" vet -tags 'sqlite_fts5,sqlite_preupdate_hook' ./cmd/quipu-solo-integrity
 if ($LASTEXITCODE) { throw 'Worker default vet failed' }
 & "$private/bin/go.exe" build @buildFlags -o "$OutputRoot/quipu-solo-integrity.exe" ./cmd/quipu-solo-integrity
 if ($LASTEXITCODE) { throw 'Worker build failed' }
 $inputs = @(Get-BuildInputs)
 if (($before | ConvertTo-Json -Compress) -ne ($inputs | ConvertTo-Json -Compress)) { throw 'Source changed during build; artifact must not be provisioned' }
 $receipt = [ordered]@{
  version=$buildRecipe.version; recipe=$buildRecipe.recipe; runtimeHardening=$buildRecipe.runtimeHardening; go=$buildRecipe.go; sourceCommit=(& git rev-parse HEAD); sourceInputs=$inputs
  originalRuntime=$pins; patchedRuntime=@{}; patch=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
  gcc=(& gcc --version | Select-Object -First 1); modules=@(& "$private/bin/go.exe" list -m all)
  flags=$buildFlags; cgoFlags=$env:CGO_CFLAGS
  workerSHA256=(Get-FileHash "$OutputRoot/quipu-solo-integrity.exe" -Algorithm SHA256).Hash
 }
 foreach ($name in $pins.Keys) { $receipt.patchedRuntime[$name]=(Get-FileHash "$private/src/runtime/$name" -Algorithm SHA256).Hash }
 $receiptJSON = $receipt | ConvertTo-Json -Depth 8
 if ([Text.Encoding]::UTF8.GetByteCount($receiptJSON) -gt 262140) { throw 'Build receipt exceeds trusted supervisor 256KiB bound' }
 [IO.File]::WriteAllText("$OutputRoot/build-receipt.json", $receiptJSON, [Text.UTF8Encoding]::new($false))
 Write-Output "Worker: $OutputRoot/quipu-solo-integrity.exe"
 Write-Output "Receipt: $OutputRoot/build-receipt.json"
 Write-Output "ReceiptSHA256: $((Get-FileHash "$OutputRoot/build-receipt.json" -Algorithm SHA256).Hash)"
} finally { Pop-Location }
