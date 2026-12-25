# Builds rust\target\release\ATVLoader.exe without embedding local user paths.
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$remaps = @()
if ($env:USERPROFILE) {
    $remaps += "--remap-path-prefix=$($env:USERPROFILE)=/build"
}
if ($env:CARGO_HOME) {
    $remaps += "--remap-path-prefix=$($env:CARGO_HOME)=/cargo"
}
$remaps += "--remap-path-prefix=$repo=/atvloader"
$env:RUSTFLAGS = ($remaps -join " ")

Push-Location $repo
try {
    cargo build --release --manifest-path rust\Cargo.toml @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
