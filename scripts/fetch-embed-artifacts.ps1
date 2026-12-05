[CmdletBinding()]
param(
    [string]$Platform
)

$ErrorActionPreference = 'Stop'
$q3Root = Split-Path -Parent $PSScriptRoot
Push-Location $q3Root
try {
	$q3Go = Get-Command go -ErrorAction SilentlyContinue
	if ($q3Go) { $q3GoPath = $q3Go.Source } else { $q3GoPath = Join-Path $q3Root '.local\toolchains\go\bin\go.exe' }
	if (-not (Test-Path -LiteralPath $q3GoPath)) { throw 'Go 1.27+ is required on PATH or in .local/toolchains/go.' }
    $q3Args = @('run', './internal/embed/artifacts/cmd/fetch')
    if ($PSBoundParameters.ContainsKey('Platform')) { $q3Args += @('-platform', $Platform) }
    & $q3GoPath @q3Args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
