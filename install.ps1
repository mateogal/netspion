# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
# Instalador de Netspion para Windows. Prepara WSL y Kali Linux y, dentro de Kali,
# ejecuta install.sh. Crea accesos directos en el escritorio y el menu Inicio.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Se puede repetir. Los textos van sin tildes: Windows PowerShell 5.1 leeria mal
# un archivo UTF-8 sin marca, y la marca romperia "irm ... | iex".

[CmdletBinding()]
param(
    [switch]$Minimal,      # solo el panel, sin herramientas
    [switch]$Full,         # tambien las herramientas de la CLI
    [switch]$NoAmassData,  # no descargar los datos de Amass (1,9 GB)
    [switch]$Yes,          # aceptar todo sin preguntar
    [switch]$NoStart,      # no abrir el panel al terminar
    [switch]$Check,        # mostrar el estado sin cambiar nada
    [switch]$Uninstall,    # quitar Netspion y conservar los resultados
    [string]$Distro = 'kali-linux'
)

function Install-Netspion {
    $source = 'https://raw.githubusercontent.com/mateogal/netspion/master/install.sh'
    $env:WSL_UTF8 = '1'  # sin esto wsl.exe responde en UTF-16

    function Write-Step([string]$Text) { Write-Host "`n$Text" -ForegroundColor Cyan }
    function Write-Good([string]$Text) { Write-Host "  OK  $Text" -ForegroundColor Green }
    # PowerShell 5.1 convierte en error los avisos redirigidos de un programa.
    function Test-Wsl { $ErrorActionPreference = 'Continue'; & wsl.exe --status *> $null; $LASTEXITCODE -eq 0 }
    function Test-Distro {
        $ErrorActionPreference = 'Continue'
        $names = & wsl.exe --list --quiet 2>$null | ForEach-Object { ($_ -replace "`0", '').Trim() }
        $names -contains $Distro
    }
    function Get-Shortcuts {
        foreach ($folder in 'Desktop', 'Programs') { Join-Path ([Environment]::GetFolderPath($folder)) 'Netspion.lnk' }
    }

    Write-Step 'Windows'
    $build = [Environment]::OSVersion.Version.Build
    if ($build -lt 19041) { throw 'Hace falta Windows 10 version 2004 o posterior, o Windows 11.' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'Hace falta Windows de 64 bits.' }
    Write-Good "Windows compilacion $build"

    Write-Step 'WSL y Kali Linux'
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue) -or -not (Test-Wsl)) {
        if ($Check -or $Uninstall) { Write-Host '  WSL no esta instalado.'; return }
        Write-Host '  WSL no esta instalado. Windows pedira permiso de administrador.'
        $setup = Start-Process wsl.exe -ArgumentList '--install', '--no-distribution' -Verb RunAs -Wait -PassThru
        if ($setup.ExitCode -ne 0) { throw 'No se pudo instalar WSL. Comprueba que la virtualizacion este activada en la BIOS.' }
        if (-not (Test-Wsl)) {
            Write-Host "`nWSL quedo instalado. Reinicia Windows y vuelve a ejecutar este instalador." -ForegroundColor Yellow
            return
        }
    }
    Write-Good 'WSL'
    if (-not (Test-Distro)) {
        if ($Check -or $Uninstall) { Write-Host "  $Distro no esta instalado en WSL."; return }
        Write-Host "  Descargo $Distro con WSL."
        & wsl.exe --install --distribution $Distro --no-launch
        if ($LASTEXITCODE -ne 0 -or -not (Test-Distro)) { throw "No se pudo instalar $Distro. Reinicia Windows y repite." }
        if (-not $Yes) {
            Write-Host "`n  Ahora Kali pedira un usuario y una contrasena nuevos." -ForegroundColor Yellow
            Write-Host "  Cuando aparezca la linea de comandos de Kali, escribe: exit`n" -ForegroundColor Yellow
            & wsl.exe --distribution $Distro
        }
    }
    & wsl.exe --distribution $Distro --exec true
    if ($LASTEXITCODE -ne 0) { throw "$Distro no arranca. Prueba: wsl --update" }
    Write-Good $Distro

    $options = @()
    if ($Minimal) { $options += '--minimal' }
    if ($Full) { $options += '--full' }
    if ($NoAmassData) { $options += '--no-amass-data' }
    if ($Yes) { $options += '--yes' }
    if ($Check) { $options += '--check' } elseif ($Uninstall) { $options += '--uninstall' } else { $options += '--no-start' }

    # Junto a este archivo si es una copia completa; si no, el publicado.
    $script = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'install.sh' }
    $temporary = $null
    if (-not $script -or -not (Test-Path -LiteralPath $script)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $temporary = Join-Path ([IO.Path]::GetTempPath()) "netspion-$([guid]::NewGuid().ToString('N')).sh"
        Invoke-WebRequest -UseBasicParsing -Uri $source -OutFile $temporary
        $script = $temporary
    }
    try {
        $inside = & wsl.exe --distribution $Distro --exec wslpath -a ($script -replace '\\', '/')
        if ($LASTEXITCODE -ne 0 -or -not $inside) { throw "Kali no puede leer $script. Revisa que el disco de Windows este montado en /mnt." }
        & wsl.exe --distribution $Distro --cd '~' --exec bash $inside @options
        $result = $LASTEXITCODE
    } finally {
        if ($temporary) { Remove-Item -LiteralPath $temporary -ErrorAction SilentlyContinue }
    }
    if ($Check) { return }
    if ($result -ne 0) { throw 'La instalacion dentro de Kali no termino. Corrige el error de arriba y repite.' }

    if ($Uninstall) {
        Get-Shortcuts | Where-Object { Test-Path -LiteralPath $_ } | Remove-Item
        Write-Good 'Accesos directos quitados. WSL y Kali siguen instalados.'
        return
    }

    Write-Step 'Accesos directos'
    $shell = New-Object -ComObject WScript.Shell
    foreach ($path in Get-Shortcuts) {
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = Join-Path $env:SystemRoot 'System32\wsl.exe'
        $link.Arguments = "--distribution $Distro --cd ~ --exec env NETSPION_PAUSE=1 .local/bin/netspion"
        $link.Description = 'Panel de pentesting Netspion'
        $link.Save()
    }
    Write-Good 'Netspion en el escritorio y en el menu Inicio'
    if (-not $NoStart) { Start-Process -FilePath (Get-Shortcuts | Select-Object -First 1) }
    Write-Host "`nListo. Abre Netspion desde su acceso directo.`n" -ForegroundColor Green
}

# Dentro de una funcion, para que una descarga cortada no ejecute nada.
$ErrorActionPreference = 'Stop'
try { Install-Netspion } catch {
    Write-Host "`nNo se pudo continuar: $($_.Exception.Message)" -ForegroundColor Red
    if ($PSCommandPath) { exit 1 }
}
