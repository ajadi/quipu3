param(
    [Parameter(Mandatory=$true)][string]$Out,
    [Parameter(Mandatory=$true)][string]$Iscc,
    # The product version the program reports and Setup displays: four numeric parts (0.0.1.20) or
    # SemVer with an optional pre-release (0.1.0-beta.1).
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+|-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?\z')][string]$Version,
    # The four-part numeric Windows file version of Setup. Required when $Version is not itself four
    # numeric parts (0.1.0-beta.1, internal build #20: 0.1.0.20); its first three parts must be those
    # of $Version.
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z')][string]$FileVersion,
    # A measurement build only: allow "[TO MEASURE" placeholders in the packaged manual. Recorded in
    # build-manifest.json; without it a manual that still has one is refused.
    [switch]$DraftDocs,
    # The official ONNX Runtime release archive pinned in internal/embed/artifacts/manifest.json,
    # or the official Microsoft.ML.OnnxRuntime 1.20.1 NuGet package pinned in tooling/solo-package.
    # tooling/solo-package checks its identity and packages its ThirdPartyNotices.txt.
    [Parameter(Mandatory=$true)][string]$OrtArchive
)
$ErrorActionPreference = 'Stop'
if (-not $FileVersion) {
    if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Specify -FileVersion: the product version is not four numeric parts' }
    $FileVersion = $Version
}
$core = ($Version -split '-', 2)[0].Split('.')[0..2] -join '.'
if (-not $FileVersion.StartsWith("$core.")) { throw "-FileVersion must start with $core., the first three parts of the product version" }
$repo = Split-Path -Parent $PSScriptRoot
$destination = [IO.Path]::GetFullPath($Out)
$compiler = (Get-Item -LiteralPath $Iscc).FullName
$ortArchivePath = (Get-Item -LiteralPath $OrtArchive).FullName
if (Test-Path -LiteralPath $destination) { throw 'Choose a new artifact directory' }
if ($env:QUIPU_SOURCE_COMMIT) { throw 'Build directly from the selected Git revision' }
if ($destination.StartsWith($repo + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Use an output directory outside the source checkout' }

function Git-Value([string[]]$Arguments) {
    $value = & git -C $repo @Arguments
    if ($LASTEXITCODE) { throw 'Cannot read Git source identity' }
    return $value
}
function Check-NativePE([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Invalid DOS signature in $Path" }
        $stream.Position = 60
        $header = $reader.ReadInt32()
        $stream.Position = $header
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw "Expected AMD64 in $Path" }
        $optional = $header + 24
        $stream.Position = $optional
        if ($reader.ReadUInt16() -ne 0x20b) { throw "Expected PE32+ in $Path" }
        $stream.Position = $optional + 108
        if ($reader.ReadUInt32() -ge 15) {
            $stream.Position = $optional + 112 + 14 * 8
            if ($reader.ReadUInt64() -ne 0) { throw "Unexpected CLR header in $Path" }
        }
    } finally { $reader.Dispose() }
}
function Artifact([string]$Path) {
    $f = Get-Item -LiteralPath $Path
    [ordered]@{ name=$f.Name; bytes=$f.Length; sha256=(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant() }
}
Push-Location $repo
try {
    $source = Git-Value @('rev-parse','HEAD')
    $tree = Git-Value @('rev-parse','HEAD^{tree}')
    if (Git-Value @('--no-optional-locks','status','--porcelain=v1','--untracked-files=all')) { throw 'Use a clean reviewed source checkout' }
    if (-not $DraftDocs -and ([IO.File]::ReadAllText((Join-Path $repo 'docs\windows-solo-colleague.md'))).Contains('[TO MEASURE')) {
        throw 'docs/windows-solo-colleague.md still has [TO MEASURE placeholders; fill them, or pass -DraftDocs for a measurement build'
    }
    [IO.Directory]::CreateDirectory($destination) | Out-Null
    $driverHeader = Join-Path $repo 'third_party\go-sqlite3\sqlite3-binding.h'
    $include = [IO.Directory]::CreateDirectory((Join-Path $destination 'build-inputs'))
    Copy-Item -LiteralPath $driverHeader -Destination (Join-Path $include.FullName 'sqlite3.h')
    $env:CGO_ENABLED = '1'
    $env:CPATH = $include.FullName
    $env:CGO_CFLAGS = '-DSQLITE_ENABLE_DBPAGE_VTAB'
    $payload = Join-Path $destination 'payload'
    & go run ./tooling/solo-package -colleague -colleague-version $Version -ort-archive $ortArchivePath -out $payload
    if ($LASTEXITCODE) { throw 'Unified CLI, integrity worker or inventory verification failed' }
    # Public file names carry Quipu3 and the version (owner decision 2026-11-29).
    $name = "Quipu3-Solo-$Version-windows-x64"
    $setupName = "Quipu3-Solo-$Version-windows-amd64-setup"
    & $compiler "/DColleagueVersion=$Version" "/DColleagueFileVersion=$FileVersion" "/DColleaguePayload=$payload" "/O$destination" "/F$setupName" (Join-Path $repo 'installer\QuipuSoloColleague.iss')
    if ($LASTEXITCODE) { throw 'Native setup compilation failed' }
    $setup = Join-Path $destination "$setupName.exe"
    # The version resource is checked by its four numbers (the text form may be
    # padded) and by the trimmed product text, which must be the display version.
    $info = (Get-Item -LiteralPath $setup).VersionInfo
    $parts = @($FileVersion.Split('.') | ForEach-Object { [int]$_ })
    if ($info.FileMajorPart -ne $parts[0] -or $info.FileMinorPart -ne $parts[1] -or $info.FileBuildPart -ne $parts[2] -or $info.FilePrivatePart -ne $parts[3]) { throw 'Setup file version differs from -FileVersion' }
    if ("$($info.ProductVersion)".Trim() -cne $Version) { throw 'Setup product version text differs from -Version' }
    foreach ($binary in @($setup,(Join-Path $payload 'quipu3.exe'),(Join-Path $payload 'quipu-solo-integrity.exe'))) { Check-NativePE $binary }
    $zip = Join-Path $destination "$name-portable.zip"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($payload,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
    if ($source -ne (Git-Value @('rev-parse','HEAD')) -or (Git-Value @('--no-optional-locks','status','--porcelain=v1','--untracked-files=all'))) { throw 'Source changed during packaging' }
    $inventory = Get-Content -Raw -LiteralPath (Join-Path $payload 'inventory.json') | ConvertFrom-Json
    if ($inventory.source_commit -cne $source) { throw 'Payload source differs from selected revision' }
    if ($inventory.product_version -cne $Version) { throw 'Payload version differs from the selected version' }
    $manifest = [ordered]@{
        version=$Version; file_version=$FileVersion; draft_docs=[bool]$DraftDocs; source_commit=$source; source_tree=$tree; go=$inventory.go;
        sqlite_header=(Artifact $driverHeader); onnxruntime_archive=(Artifact $ortArchivePath);
        inno_compiler=(Artifact $compiler); inventory=(Artifact (Join-Path $payload 'inventory.json'));
        artifacts=@((Artifact $setup),(Artifact $zip))
    }
    $json = $manifest | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $destination 'build-manifest.json'),$json+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
    $json
} finally { Pop-Location }
