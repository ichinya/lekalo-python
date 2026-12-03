# Build a path: package for the Windows x64 AppContainer using the pinned
# embeddable distribution. It needs no system interpreter or PATH changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$Archive,
    [ValidateSet('3.13.5', '3.13.17')][string]$Version = '3.13.17'
)
$ErrorActionPreference = 'Stop'
$checksums = @{
    '3.13.5' = '7d2650fd9d1b9d002d4a315d5f354247fd6a44f30517c7ef577b08f57a0fb6d9'
    '3.13.17' = '9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38'
}
$destinationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if (Test-Path -LiteralPath $destinationPath) { throw "Destination already exists: $destinationPath" }
$parent = [IO.Directory]::GetParent($destinationPath)
$stage = Join-Path $parent.FullName ('.lekalo-build-' + [guid]::NewGuid().ToString('N'))
$package = Join-Path $stage 'package'
$interpreter = Join-Path $package 'cpython'
$repo = Split-Path -Parent $PSScriptRoot
try {
    [IO.Directory]::CreateDirectory($interpreter) | Out-Null
    if (!$Archive) {
        $Archive = Join-Path $stage 'cpython.zip'
        Invoke-WebRequest -UseBasicParsing -Uri "https://www.python.org/ftp/python/$Version/python-$Version-embed-amd64.zip" -OutFile $Archive
    }
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $checksums[$Version]) {
        throw "Unexpected SHA-256 for the CPython $Version Windows x64 archive"
    }
    $assets = @('python.exe', 'python313.dll', 'python313.zip', 'python313._pth',
                'vcruntime140.dll', 'vcruntime140_1.dll', 'unicodedata.pyd', 'LICENSE.txt')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
    try {
        foreach ($asset in $assets) {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($asset), (Join-Path $interpreter $asset))
        }
    } finally { $zip.Dispose() }

    $manifest = Get-Content -Raw -LiteralPath (Join-Path $repo 'lekalo.package.json') | ConvertFrom-Json
    foreach ($path in $manifest.files) {
        $target = Join-Path $package $path
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
        [IO.File]::Copy((Join-Path $repo $path), $target)
    }
    $manifest.command[0] = 'cpython/python.exe'
    $manifest.files += @($assets | ForEach-Object { "cpython/$_" })
    [IO.File]::WriteAllText((Join-Path $package 'lekalo.package.json'), ($manifest | ConvertTo-Json -Depth 10))
    [IO.Directory]::Move($package, $destinationPath)
} finally {
    if ([IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage, $true) }
}
