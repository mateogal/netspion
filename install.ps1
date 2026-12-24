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
    [switch]$Panel,        # sin las herramientas de la consola
    [switch]$Minimal,      # solo el panel, sin herramientas
    [switch]$Full,         # volver a la instalacion completa, la predeterminada
    [switch]$NoBloodHound, # sin BloodHound y su interfaz web
    [switch]$NoAmassData,  # no descargar los datos de Amass (1,9 GB)
    [switch]$Yes,          # aceptar todo sin preguntar
    [switch]$NoStart,      # no abrir el panel al terminar
    [switch]$Check,        # mostrar el estado sin cambiar nada
    [switch]$Uninstall,    # quitar Netspion y conservar los resultados
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$Distro = 'kali-linux'
)
$given = $PSBoundParameters

# Guarda el instalador y lo programa una sola vez para el proximo inicio de sesion.
function Register-Continuation {
    param([string]$Folder, [string]$Key, [string]$Source, [Collections.IDictionary]$Options)
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    foreach ($name in 'install.ps1', 'install.sh') {
        $target = Join-Path $Folder $name
        $local = if ($PSScriptRoot) { Join-Path $PSScriptRoot $name }
        if ($local -eq $target) { continue }
        if ($local -and (Test-Path -LiteralPath $local)) { Copy-Item -LiteralPath $local -Destination $target -Force }
        else { Invoke-WebRequest -UseBasicParsing -Uri "$Source/$name" -OutFile $target }
    }
    $line = "powershell -NoProfile -ExecutionPolicy Bypass -NoExit -File `"$(Join-Path $Folder 'install.ps1')`""
    foreach ($option in $Options.GetEnumerator()) {
        if ($option.Value -is [string]) { $line += " -$($option.Key) $($option.Value)" }
        elseif ($option.Value) { $line += " -$($option.Key)" }
    }
    if (-not (Test-Path $Key)) { New-Item -Force -Path $Key | Out-Null }
    # Windows borra esta entrada al ejecutarla.
    New-ItemProperty -Path $Key -Name 'Netspion' -Value $line -Force | Out-Null
}

function Install-Netspion {
    $source = 'https://raw.githubusercontent.com/mateogal/netspion/master'
    $folder = Join-Path $env:LOCALAPPDATA 'NetspionSetup'
    $runOnce = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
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
    function Test-Systemd { & wsl.exe --distribution $Distro --exec test -d /run/systemd/system; $LASTEXITCODE -eq 0 }
    function Confirm-Step([string]$Question) {
        if ($Yes) { return $true }
        (Read-Host "`n  $Question [S/n]") -match '^\s*(s|si|y|yes)?\s*$'
    }
    function Get-Shortcuts([string]$Name) {
        foreach ($place in 'Desktop', 'Programs') { Join-Path ([Environment]::GetFolderPath($place)) "$Name.lnk" }
    }

    Write-Step 'Windows'
    $build = [Environment]::OSVersion.Version.Build
    if ($build -lt 19041) { throw 'Hace falta Windows 10 version 2004 o posterior, o Windows 11.' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'Hace falta Windows de 64 bits.' }
    Write-Good "Windows compilacion $build"

    Write-Step 'WSL y Kali Linux'
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue) -or -not (Test-Wsl)) {
        if ($Check -or $Uninstall) { Write-Host '  WSL no esta instalado.'; return }
        $computer = Get-CimInstance Win32_ComputerSystem
        $enabled = (Get-CimInstance Win32_Processor | Select-Object -First 1).VirtualizationFirmwareEnabled
        if (-not $computer.HypervisorPresent -and -not $enabled) {
            throw 'La virtualizacion esta desactivada. Activala en la BIOS o UEFI (Intel VT-x, AMD-V o SVM) y repite.'
        }
        Write-Host '  WSL no esta instalado. Windows pedira permiso de administrador.'
        $setup = Start-Process wsl.exe -ArgumentList '--install', '--no-distribution' -Verb RunAs -Wait -PassThru
        if ($setup.ExitCode -ne 0) { throw 'No se pudo instalar WSL. Instala las actualizaciones de Windows pendientes y repite.' }
        if (-not (Test-Wsl)) {
            Register-Continuation -Folder $folder -Key $runOnce -Source $source -Options $given
            Write-Host "`n  WSL quedo instalado. Falta reiniciar Windows; el instalador seguira solo al iniciar sesion." -ForegroundColor Yellow
            # Nunca se reinicia sin preguntar, tampoco con -Yes: podria haber trabajo sin guardar.
            if (-not $Yes -and (Confirm-Step 'Guarda tu trabajo. Reiniciar ahora?')) { Restart-Computer }
            return
        }
    }
    if (-not $Check -and -not $Uninstall) {
        # Las versiones antiguas que venian con Windows no saben usar systemd.
        $ErrorActionPreference = 'Continue'
        & wsl.exe --version *> $null
        if ($LASTEXITCODE -ne 0) { Write-Host '  Actualizo WSL.'; & wsl.exe --update }
        $ErrorActionPreference = 'Stop'
    }
    Write-Good 'WSL'
    if (-not (Test-Distro)) {
        if ($Check -or $Uninstall) { Write-Host "  $Distro no esta instalado en WSL."; return }
        $free = [math]::Floor((Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free / 1GB)
        $needed = if ($Minimal) { 3 } else { 18 }
        if ($free -lt $needed) { throw "Hacen falta unos $needed GB libres en $env:SystemDrive y hay $free. Libera espacio, o usa -Minimal." }
        Write-Host "  Descargo $Distro con WSL."
        & wsl.exe --set-default-version 2 | Out-Null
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
    if (-not $Check -and -not $Uninstall -and (& wsl.exe --distribution $Distro --exec uname -r) -notmatch 'WSL2') {
        if (Confirm-Step "$Distro usa WSL 1, que no permite todas las pruebas. Convertirla a WSL 2? Tarda unos minutos.") {
            & wsl.exe --set-version $Distro 2
            if ($LASTEXITCODE -ne 0) { throw "No se pudo convertir $Distro a WSL 2." }
        }
    }
    Write-Good $Distro

    $options = @()
    if ($Minimal) { $options += '--minimal' }
    if ($Panel) { $options += '--panel' }
    if ($Full) { $options += '--full' }
    if ($NoBloodHound) { $options += '--no-bloodhound' }
    if ($NoAmassData) { $options += '--no-amass-data' }
    if ($Yes) { $options += '--yes' }
    if ($Check) { $options += '--check' } elseif ($Uninstall) { $options += '--uninstall' } else { $options += '--no-start' }

    # Junto a este archivo si es una copia completa; si no, el publicado.
    $script = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'install.sh' }
    $temporary = $null
    if (-not $script -or -not (Test-Path -LiteralPath $script)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $temporary = Join-Path ([IO.Path]::GetTempPath()) "netspion-$([guid]::NewGuid().ToString('N')).sh"
        Invoke-WebRequest -UseBasicParsing -Uri "$source/install.sh" -OutFile $temporary
        $script = $temporary
    }
    try {
        $inside = & wsl.exe --distribution $Distro --exec wslpath -a ($script -replace '\\', '/')
        if ($LASTEXITCODE -ne 0 -or -not $inside) { throw "Kali no puede leer $script. Revisa que el disco de Windows este montado en /mnt." }
        & wsl.exe --distribution $Distro --cd '~' --exec env NETSPION_FROM_WINDOWS=1 bash $inside @options
        $result = $LASTEXITCODE
    } finally {
        if ($temporary) { Remove-Item -LiteralPath $temporary -ErrorAction SilentlyContinue }
    }
    if ($Check) { return }
    if ($result -ne 0) { throw 'La instalacion dentro de Kali no termino. Corrige el error de arriba y repite.' }

    if ($Uninstall) {
        (Get-Shortcuts Netspion), (Get-Shortcuts 'BloodHound (Netspion)') | ForEach-Object { $_ } |
            Where-Object { Test-Path -LiteralPath $_ } | Remove-Item
        Write-Good 'Accesos directos quitados. WSL y Kali siguen instalados.'
        return
    }

    & wsl.exe --distribution $Distro --exec sh -c 'command -v bloodhound-setup >/dev/null'
    $programs = @{ Netspion = 'panel' }
    if ($LASTEXITCODE -eq 0) {
        $programs['BloodHound (Netspion)'] = 'bloodhound'
        if (-not (Test-Systemd)) {
            Write-Step 'BloodHound'
            if (Confirm-Step "Hay que reiniciar $Distro para activar sus servicios. Se cerraran sus ventanas abiertas. Continuar?") {
                & wsl.exe --terminate $Distro | Out-Null
                if (-not (Test-Systemd)) { throw "$Distro no activo systemd. Ejecuta: wsl --update, y repite." }
                Write-Good 'Servicios activados'
            } else { Write-Host "  Pendiente. Cuando puedas: wsl --terminate $Distro" -ForegroundColor Yellow }
        }
    }

    Write-Step 'Accesos directos'
    $shell = New-Object -ComObject WScript.Shell
    foreach ($name in $programs.Keys) {
        foreach ($path in Get-Shortcuts $name) {
            $link = $shell.CreateShortcut($path)
            $link.TargetPath = Join-Path $env:SystemRoot 'System32\wsl.exe'
            $link.Arguments = "--distribution $Distro --cd ~ --exec env NETSPION_PAUSE=1 .local/bin/netspion $($programs[$name])"
            $link.Description = "$name, dentro de $Distro"
            $link.Save()
        }
        Write-Good "$name en el escritorio y en el menu Inicio"
    }
    if ($PSScriptRoot -eq $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $NoStart) { Start-Process -FilePath (Get-Shortcuts Netspion | Select-Object -First 1) }
    Write-Host "`nListo. Abre Netspion desde su acceso directo.`n" -ForegroundColor Green
}

# Dentro de una funcion, para que una descarga cortada no ejecute nada.
$ErrorActionPreference = 'Stop'
try { Install-Netspion } catch {
    Write-Host "`nNo se pudo continuar: $($_.Exception.Message)" -ForegroundColor Red
    if ($PSCommandPath) { exit 1 }
}
