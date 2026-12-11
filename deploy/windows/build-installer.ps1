<#
.SYNOPSIS
  Сборка MSI-установщика VPN-клиента для Windows.

.DESCRIPTION
  Шаги:
    1. Собирает vpn-client.exe и vpn-tray.exe (те же флаги, что в Makefile).
    2. Проверяет wintun.dll рядом с exe; при отсутствии скачивает
       официальный Wintun 0.14.1 с wintun.net.
    3. Генерирует образцы сертификатов (ca-sample.crt, client-sample.crt,
       client-sample.key) одноразовым CA во временном каталоге: настоящий
       каталог certs\ не трогается, а одноразовый ключ живёт только до
       конца сборки.
    4. Вызывает WiX (wix build) — результат:
       bin\govpn-client-setup-<version>-x64.msi.

  В MSI попадают только образцы: настоящие client.yaml и сертификаты
  администратор кладёт в C:\ProgramData\govpn после установки.

.PARAMETER Version
  Версия продукта в формате major.minor.build (например, 1.0.0). По
  умолчанию — последний git-тег или 0.0.0.

.PARAMETER BinDir
  Каталог с vpn-client.exe, vpn-tray.exe и wintun.dll. По умолчанию bin\
  в корне репозитория.

.PARAMETER OutputPath
  Путь к MSI. По умолчанию bin\govpn-client-setup-<version>-x64.msi.

.PARAMETER SamplesDir
  Свой каталог образцов (client-sample.yaml и certs\). Если задан, шаг 3
  пропускается — например, для сборки с подготовленным набором.

.PARAMETER SkipBuild
  Не собирать exe (использовать уже лежащие в BinDir).

.EXAMPLE
  pwsh -File deploy/windows/build-installer.ps1 -Version 1.0.0

.EXAMPLE
  pwsh -File deploy/windows/build-installer.ps1 -Version 1.0.0 -SkipBuild
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$BinDir = "",
    [string]$OutputPath = "",
    [string]$SamplesDir = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

# WiX 5 и его расширение Util ставятся один раз:
#   dotnet tool install --global wix --version 5.0.2
#   wix extension add -g WixToolset.Util.wixext/5.0.2
$WixVersion = '5.0.2'
$WintunVersion = '0.14.1'
$WintunUrl = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"

function Write-Step([string]$Text) {
    Write-Host "==> $Text" -ForegroundColor Cyan
}

# --- Корень репозитория и версия --------------------------------------------
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $BinDir) { $BinDir = Join-Path $RepoRoot 'bin' }

if (-not $Version) {
    $Version = '0.0.0'
    try {
        $tag = (& git -C $RepoRoot describe --tags --abbrev=0 2>$null)
        if ($LASTEXITCODE -eq 0 -and $tag) { $Version = ($tag -replace '^v', '') }
    } catch {
        # Тегов нет или git недоступен — остаётся 0.0.0.
    }
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Версия '$Version' не в формате major.minor.build (например, 1.0.0)."
}

$ClientExe = Join-Path $BinDir 'vpn-client.exe'
$TrayExe = Join-Path $BinDir 'vpn-tray.exe'
$WintunDll = Join-Path $BinDir 'wintun.dll'
if (-not $OutputPath) {
    $OutputPath = Join-Path $BinDir "govpn-client-setup-$Version-x64.msi"
}

Write-Host "govpn Windows installer: version=$Version, bin=$BinDir"

# --- 1. Бинарники -----------------------------------------------------------
if (-not $SkipBuild) {
    Write-Step 'Сборка vpn-client.exe и vpn-tray.exe'
    # Кросс-сборка без CGO; tray — GUI-подсистема, как в Makefile.
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    Push-Location $RepoRoot
    try {
        & go build -o $ClientExe ./cmd/client
        if ($LASTEXITCODE -ne 0) { throw 'go build ./cmd/client failed' }
        & go build -trimpath -ldflags '-H=windowsgui' -o $TrayExe ./cmd/tray
        if ($LASTEXITCODE -ne 0) { throw 'go build ./cmd/tray failed' }
    } finally {
        Pop-Location
    }
}
foreach ($f in @($ClientExe, $TrayExe)) {
    if (-not (Test-Path $f)) { throw "Не найден $f — соберите бинарники (make build-client-windows build-tray-windows) или уберите -SkipBuild." }
}

# --- 2. wintun.dll ----------------------------------------------------------
if (-not (Test-Path $WintunDll)) {
    Write-Step "Скачивание Wintun $WintunVersion"
    $zip = Join-Path ([System.IO.Path]::GetTempPath()) "wintun-$WintunVersion-$([guid]::NewGuid().ToString('N')).zip"
    $extract = Join-Path ([System.IO.Path]::GetTempPath()) "wintun-$WintunVersion-$([guid]::NewGuid().ToString('N'))"
    try {
        Invoke-WebRequest -Uri $WintunUrl -OutFile $zip -UseBasicParsing
        Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
        $dll = Join-Path $extract 'wintun\bin\amd64\wintun.dll'
        if (-not (Test-Path $dll)) { throw "wintun.dll не найден в архиве $WintunUrl" }
        Copy-Item -LiteralPath $dll -Destination $WintunDll -Force
    } finally {
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "    wintun: $WintunDll"

# --- 3. Образцы -------------------------------------------------------------
# Временный каталог удаляется в finally: одноразовый ключ CA не должен
# остаться на диске после сборки.
$tempSamples = $null
if (-not $SamplesDir) {
    Write-Step 'Генерация образцов сертификатов (одноразовый CA)'
    $tempSamples = Join-Path ([System.IO.Path]::GetTempPath()) "govpn-samples-$([guid]::NewGuid().ToString('N'))"
    $sampleCerts = Join-Path $tempSamples 'certs'
    New-Item -ItemType Directory -Path $sampleCerts -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'client-sample.yaml') -Destination $tempSamples
    Push-Location $RepoRoot
    try {
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        & go run ./scripts/genca -name 'govpn sample CA (throwaway)' `
            -cert (Join-Path $sampleCerts 'ca-sample.crt') `
            -key (Join-Path $sampleCerts 'ca-sample.key')
        if ($LASTEXITCODE -ne 0) { throw 'genca failed' }
        # Флаги — до идентификатора клиента: пакет flag в Go прекращает
        # разбор флагов на первом аргументе без дефиса.
        & go run ./scripts/genclient `
            -ca-cert (Join-Path $sampleCerts 'ca-sample.crt') `
            -ca-key (Join-Path $sampleCerts 'ca-sample.key') `
            -cert (Join-Path $sampleCerts 'client-sample.crt') `
            -key (Join-Path $sampleCerts 'client-sample.key') sample
        if ($LASTEXITCODE -ne 0) { throw 'genclient failed' }
    } finally {
        Pop-Location
    }
    $SamplesDir = $tempSamples
} else {
    $SamplesDir = (Resolve-Path $SamplesDir).Path
}
foreach ($f in @('client-sample.yaml', 'certs\ca-sample.crt', 'certs\client-sample.crt', 'certs\client-sample.key')) {
    if (-not (Test-Path (Join-Path $SamplesDir $f))) { throw "В образцах нет $f (SamplesDir=$SamplesDir)." }
}

# --- 4. MSI -----------------------------------------------------------------
try {
    $wix = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wix) {
        throw "wix не найден в PATH. Установите WiX ${WixVersion}: dotnet tool install --global wix --version $WixVersion"
    }
    # Расширение ставится отдельно от самого WiX: без него wix build падает
    # с WIX0144 — на чистой машине ровно этот случай.
    $extensions = (& wix extension list -g 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $extensions -notmatch 'WixToolset\.Util\.wixext') {
        throw "Расширение WiX не установлено. Выполните один раз: wix extension add -g WixToolset.Util.wixext/$WixVersion"
    }

    Write-Step 'Сборка MSI (WiX)'
    # -pdbtype none: отладочный .wixpdb рядом с MSI не нужен — иначе он
    # попадает в состав релиза вместе с установщиком.
    & wix build -arch x64 -ext WixToolset.Util.wixext `
        -d "Version=$Version" `
        -d "BinDir=$BinDir" `
        -d "SamplesDir=$SamplesDir" `
        -pdbtype none `
        -out $OutputPath `
        (Join-Path $PSScriptRoot 'product.wxs')
    if ($LASTEXITCODE -ne 0) { throw "wix build failed (exit $LASTEXITCODE)" }

    Write-Step 'Проверка пакета (ICE)'
    & wix msi validate $OutputPath
    if ($LASTEXITCODE -ne 0) { throw "wix msi validate failed (exit $LASTEXITCODE)" }
} finally {
    if ($tempSamples) {
        # Повторяем удаление: только что закрытые файлы на Windows может
        # на мгновение удерживать антивирус или индексатор.
        for ($i = 0; $i -lt 20 -and (Test-Path $tempSamples); $i++) {
            Remove-Item -LiteralPath $tempSamples -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $tempSamples) { Start-Sleep -Milliseconds 100 }
        }
    }
}

Write-Host ''
Write-Host "OK: $OutputPath" -ForegroundColor Green
Write-Host "Установка: msiexec /i `"$OutputPath`" (запрос UAC)" -ForegroundColor Green
Write-Host 'После установки: скопировать client-sample.yaml в client.yaml,'
Write-Host 'заменить образцы certs\* настоящими и нажать Connect в tray.'
