# Windows: runs scripts/build-all.sh in Git for Windows' bash, so every platform shares one
# build script. Not `bash` from PATH, which may be WSL's and would build for Linux. Needs Git
# for Windows, rustup with the MSVC toolchain and Visual Studio's C++ build tools (whose
# rc.exe embeds the icon). Options pass through, for example:
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-all.ps1 --platforms windows-x86_64
$ErrorActionPreference = 'Stop'
$candidates = @()
$reg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\GitForWindows' -ErrorAction SilentlyContinue
if ($reg) { $candidates += Join-Path $reg.InstallPath 'bin\bash.exe' }
$git = Get-Command git.exe -ErrorAction SilentlyContinue
if ($git) {
    # ...\Git\cmd\git.exe or ...\Git\mingw64\bin\git.exe
    $candidates += Join-Path (Split-Path (Split-Path $git.Source)) 'bin\bash.exe'
    $candidates += Join-Path (Split-Path (Split-Path (Split-Path $git.Source))) 'bin\bash.exe'
}
$bash = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $bash) { throw "build-all.ps1: Git for Windows' bash.exe not found (install Git for Windows)" }
& $bash ((Join-Path $PSScriptRoot 'build-all.sh') -replace '\\', '/') @args
exit $LASTEXITCODE
