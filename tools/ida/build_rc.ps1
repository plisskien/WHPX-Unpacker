# Builds a "recreated code" DLL for inject_recreated.py with the installed MSVC.
#   .\build_rc.ps1 -Src x.c -Out C:\folder -Arch x86|x64 -Base 0x10000000 [-Libs kernel32.lib,user32.lib] [-Defs ntoskrnl.def]
# No C runtime, no entry point, fixed base, /Od so the code keeps the shape of the C, /Zi + /DEBUG for a PDB with
# prototypes and local variable names. A .def file (LIBRARY name + EXPORTS list) becomes an import library, for DLLs or
# kernel modules without one in the SDK (ntoskrnl.exe, hal.dll, fltmgr.sys).
param([Parameter(Mandatory)][string]$Src, [Parameter(Mandatory)][string]$Out, [ValidateSet('x86', 'x64')][string]$Arch = 'x86',
      [Parameter(Mandatory)][string]$Base, [string[]]$Libs = @(), [string[]]$Defs = @(), [string[]]$Extra = @())
$ErrorActionPreference = 'Stop'
$Out = (New-Item -ItemType Directory -Force $Out).FullName
$Src = (Resolve-Path $Src).Path
$stem = [IO.Path]::GetFileNameWithoutExtension($Src)
$installer = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
$vs = & "$installer\vswhere.exe" -latest -products * -property installationPath
$vars = if ($Arch -eq 'x86') { "$vs\VC\Auxiliary\Build\vcvarsamd64_x86.bat" } else { "$vs\VC\Auxiliary\Build\vcvars64.bat" }
$machine = if ($Arch -eq 'x86') { 'X86' } else { 'X64' }
$lines = @("@set ""PATH=%PATH%;$installer""", "@call ""$vars"" >nul")
$deflibs = @()
foreach ($d in $Defs) {
    $d = (Resolve-Path $d).Path
    $lib = "$Out\" + [IO.Path]::GetFileNameWithoutExtension($d) + '.lib'
    $lines += "@lib /nologo /def:""$d"" /machine:$machine /out:""$lib"" || exit /b 1"
    $deflibs += """$lib"""
}
$cl = "@cl /nologo /c /W3 /Od /Oi- /GS- /Gs999999 /Zi /Zl /TC $($Extra -join ' ') /Fd""$Out\$stem.cl.pdb"" /Fo""$Out\$stem.obj"" ""$Src"" || exit /b 1"
$link = "@link /nologo /DLL /NOENTRY /NODEFAULTLIB /INCREMENTAL:NO /OPT:NOREF /OPT:NOICF /FIXED /DYNAMICBASE:NO /BASE:$Base /DEBUG /PDB:""$Out\$stem.pdb"" " +
        "/OUT:""$Out\$stem.dll"" ""$Out\$stem.obj"" $($Libs -join ' ') $($deflibs -join ' ') || exit /b 1"
$lines += $cl, $link
Set-Content -Encoding ascii "$Out\build_$stem.cmd" ($lines -join "`r`n")
cmd /c "$Out\build_$stem.cmd"
if ($LASTEXITCODE -ne 0) { throw "build failed for $stem" }
"built $Out\$stem.dll"
