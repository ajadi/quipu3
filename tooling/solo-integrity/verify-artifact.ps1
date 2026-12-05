param(
 [Parameter(Mandatory=$true)][string]$Worker,
 [Parameter(Mandatory=$true)][string]$Receipt,
 [Parameter(Mandatory=$true)][string]$TrustedReceiptSHA256,
 [Parameter(Mandatory=$true)][string]$TrustedWorkerSHA256
)
$ErrorActionPreference = 'Stop'
# Expected hashes must come from trusted provisioning, never from these files.
foreach ($digest in @($TrustedReceiptSHA256,$TrustedWorkerSHA256)) {
 if ($digest -notmatch '^[0-9a-fA-F]{64}$') { throw 'Invalid trusted artifact digest' }
}
if ((Get-Item -LiteralPath $Receipt).Length -gt 262144) { throw 'Build receipt exceeds 256KiB bound' }
if ((Get-FileHash -LiteralPath $Receipt -Algorithm SHA256).Hash -ne $TrustedReceiptSHA256) { throw 'Untrusted build receipt' }
$r = Get-Content -LiteralPath $Receipt -Raw | ConvertFrom-Json
if ($r.version -ne 1 -or $r.recipe -ne 'quipu-solo-integrity-windows-v1' -or $r.go -ne 'go1.27.1 windows/amd64' -or ($r.runtimeHardening -join ' ') -ne 'commit-failfast-except-invalid-address allocation-failfast thread-failfast') { throw 'Unsupported private runtime recipe' }
 $pins = @{
 'mem_windows.go' = @('1F915E8B6034C4815FCD52BA9E878808A66F81DD196A29D4ACF8E202AC124837','1F209E990A7E624BF326D560453C0EDD7243F20052F744E7575A6F41E0122324')
 'os_windows.go' = @('E89FC1C8927F8A8BF0FFD862709A7CED6D751D221792329C0D75BB5616CB009D','EF6E303C8CCEA02634C7ADD4F2FE47397A8C6F57B50B217AE4ACF4B52CD45315')
 }
foreach ($name in $pins.Keys) {
 if ($r.originalRuntime.$name -ne $pins[$name][0] -or $r.patchedRuntime.$name -ne $pins[$name][1]) { throw 'Baseline or unknown runtime is forbidden' }
}
if (($r.flags -join ' ') -ne '-trimpath -tags sqlite_fts5,sqlite_preupdate_hook') { throw 'Unexpected worker build flags' }
if ($r.workerSHA256 -ne $TrustedWorkerSHA256 -or (Get-FileHash -LiteralPath $Worker -Algorithm SHA256).Hash -ne $TrustedWorkerSHA256) { throw 'Worker does not match trusted hardened build' }
Write-Output ([IO.Path]::GetFullPath($Worker))
