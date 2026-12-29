$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tools = if (Test-Path "$root\tools") { "$root\tools" } else { "$root\..\tools" }
$env:LLVM_PATH = "$tools\llvm"
$env:OO_PS4_TOOLCHAIN = "$tools\openorbis\OpenOrbis\PS4Toolchain"
$env:PATH = "$tools\llvm\bin;$tools\cmake\cmake-4.5.2-windows-x86_64\bin;$env:PATH"
$ninja = (Get-Command ninja -ErrorAction Stop | Select-Object -First 1).Source
$ssl = @((Get-Command openssl -ErrorAction SilentlyContinue).Source, "$env:ProgramFiles\Git\usr\bin\openssl.exe") | ? { $_ -and (Test-Path $_) } | select -First 1
python "$root\make_assets.py" $ssl
if ($LASTEXITCODE) { throw 'assets failed' }
cmake -S "$root\shadNet-PS4" -B "$root\shadNet-PS4\build" -G Ninja "-DCMAKE_MAKE_PROGRAM=$ninja" -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE) { throw 'configure failed' }
cmake --build "$root\shadNet-PS4\build" --parallel $(if ($env:BUILD_JOBS) { $env:BUILD_JOBS } else { 4 })
if ($LASTEXITCODE) { throw 'build failed' }
Get-FileHash "$root\shadNet-PS4\bin\plugins\prx_final\ds3coop.prx" | Format-List
