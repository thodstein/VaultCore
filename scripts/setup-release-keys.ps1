<#
.SYNOPSIS
    Разовая генерация постоянных ключей подписи релиза VaultCore (Android + Windows Tauri)
    и безопасная загрузка в GitHub Secrets без использования Python.

.DESCRIPTION
    1. Проверяет наличие keytool (JDK 17/21), GitHub CLI (gh) и pnpm/cargo.
    2. Генерирует постоянный Android Release Keystore (vaultcore-release.jks, RSA 4096, 10000 дней).
       Защита: НЕ перезаписывает существующий keystore без явного флага -Force,
       чтобы не сломать автообновление установленных APK на Android.
    3. Генерирует пару ключей Ed25519 для Tauri Updater (Windows MSI/NSIS + latest.json).
    4. Сохраняет резервную копию ключей и паролей СТРОГО ВНЕ Git-репозитория:
       %USERPROFILE%\VaultCore_Release_Secrets_BACKUP\
    5. Загружает все 6 секретов в публичный GitHub-репозиторий через `gh secret set` (через stdin,
       без утечки паролей в аргументы командной строки).

.EXAMPLE
    .\scripts\setup-release-keys.ps1 -Repo "thodstein/VaultCore"

.EXAMPLE
    .\scripts\setup-release-keys.ps1 -Repo "thodstein/VaultCore" -SkipGitHubUpload
#>

[CmdletBinding()]
param(
    [string]$Repo = "thodstein/VaultCore",
    [string]$BackupDir = (Join-Path $env:USERPROFILE "VaultCore_Release_Secrets_BACKUP"),
    [string]$KeyAlias = "vaultcore",
    [switch]$SkipGitHubUpload,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Warn([string]$Message) {
    Write-Host "  [WARN] $Message" -ForegroundColor Yellow
}

function New-CryptoPassword {
    param([int]$Length = 32)
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#_-".ToCharArray()
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $bytes) {
        [void]$sb.Append($chars[$b % $chars.Length])
    }
    return $sb.ToString()
}

function Assert-Command([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Не найдена утилита '$Name'. $Hint"
    }
}

Write-Step "1. Проверка окружения"
Assert-Command "keytool" "Установите JDK 17 или JDK 21 (Adoptium Temurin) и добавьте bin в PATH."
if (-not $SkipGitHubUpload) {
    Assert-Command "gh" "Установите GitHub CLI: winget install GitHub.cli"
    & gh auth status | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub CLI не авторизован. Выполните: gh auth login"
    }
    Write-Ok "GitHub CLI авторизован"
}

$hasPnpm = [bool](Get-Command "pnpm" -ErrorAction SilentlyContinue)
$hasCargo = [bool](Get-Command "cargo" -ErrorAction SilentlyContinue)
if (-not $hasPnpm -and -not $hasCargo) {
    throw "Не найден ни pnpm, ни cargo для генерации ключей Tauri Updater."
}
Write-Ok "Необходимые утилиты найдены (keytool, $(if ($hasPnpm) {'pnpm'} else {'cargo'}))"

Write-Step "2. Подготовка защищенного каталога резервной копии (вне репозитория)"
$repoRoot = (Get-Location).Path
if ($BackupDir.StartsWith($repoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "ОПАСНО: Каталог бэкапа ($BackupDir) находится внутри репозитория ($repoRoot)! Укажите путь вне Git-папки."
}
if (-not (Test-Path $BackupDir)) {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
}
Write-Ok "Каталог бэкапа: $BackupDir"

$keystorePath = Join-Path $BackupDir "vaultcore-release.jks"
$tauriKeyPath = Join-Path $BackupDir "vaultcore-tauri.key"
$tauriPubPath = "$tauriKeyPath.pub"
$summaryPath  = Join-Path $BackupDir "SECRETS_BACKUP_DO_NOT_SHARE.txt"

if ((Test-Path $keystorePath) -and (-not $Force)) {
    throw @"
Android Keystore уже существует: $keystorePath
Перезапись ключа СЛОМАЕТ автообновление установленного APK на смартфоне!
Если вы точно хотите пересоздать ключи с нуля, запустите скрипт с флагом -Force.
"@
}

Write-Step "3. Генерация постоянного Android Release Keystore (RSA 4096)"
$androidStorePass = New-CryptoPassword -Length 32
$androidKeyPass   = $androidStorePass # PKCS12 использует один пароль для store и ключа

if (Test-Path $keystorePath) { Remove-Item $keystorePath -Force }

& keytool -genkeypair `
    -v `
    -keystore $keystorePath `
    -storetype PKCS12 `
    -alias $KeyAlias `
    -keyalg RSA `
    -keysize 4096 `
    -validity 10000 `
    -storepass $androidStorePass `
    -keypass $androidKeyPass `
    -dname "CN=VaultCore Personal, OU=VaultCore, O=Thodstein, L=Vanino, ST=Khabarovsk, C=RU"

if ($LASTEXITCODE -ne 0) {
    throw "Ошибка при генерации Android Keystore через keytool."
}

$keystoreBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($keystorePath))
Write-Ok "Создан Android Keystore: $keystorePath"

Write-Step "4. Генерация ключей подписи Tauri Updater (Ed25519)"
$tauriKeyPass = New-CryptoPassword -Length 32

if (Test-Path $tauriKeyPath) { Remove-Item $tauriKeyPath -Force }
if (Test-Path $tauriPubPath) { Remove-Item $tauriPubPath -Force }

if ($hasPnpm) {
    & pnpm dlx @tauri-apps/cli@2 signer generate -w $tauriKeyPath -p $tauriKeyPass --force
} else {
    & cargo tauri signer generate -w $tauriKeyPath -p $tauriKeyPass --force
}

if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tauriKeyPath) -or -not (Test-Path $tauriPubPath)) {
    throw "Ошибка при генерации ключей Tauri Updater."
}

$tauriPrivateKey = (Get-Content -Raw -Path $tauriKeyPath).Trim()
$tauriPublicKey  = (Get-Content -Raw -Path $tauriPubPath).Trim()
Write-Ok "Создана пара ключей Tauri: $tauriKeyPath и $tauriPubPath"

Write-Step "5. Сохранение локальной резервной копии (НЕ ЗАЛИВАТЬ В GIT)"
$backupContent = @"
====================================================================
VAULTCORE RELEASE SIGNING SECRETS — СТРОГО КОНФИДЕНЦИАЛЬНО
Дата генерации: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz")
Репозиторий:    $Repo
====================================================================
НИКОГДА НЕ КОММИТЬТЕ ЭТОТ ФАЙЛ И .jks/.key В ПУБЛИЧНЫЙ РЕПОЗИТОРИЙ!
Сохраните всю папку '$BackupDir' в зашифрованный архив / на резервную флешку.

[Android Release Keystore]
Файл:                      $keystorePath
ANDROID_KEY_ALIAS:         $KeyAlias
ANDROID_KEYSTORE_PASSWORD: $androidStorePass
ANDROID_KEY_PASSWORD:      $androidKeyPass

[Tauri Updater Signing Key]
Приватный ключ (файл):              $tauriKeyPath
TAURI_SIGNING_PRIVATE_KEY_PASSWORD: $tauriKeyPass

[Публичный ключ Tauri — БЕЗОПАСНО вставить в desktop-win/src-tauri/tauri.conf.json]
$tauriPublicKey
"@

Set-Content -Path $summaryPath -Value $backupContent -Encoding UTF8
Write-Ok "Сводка сохранена в $summaryPath"

if (-not $SkipGitHubUpload) {
    Write-Step "6. Загрузка 6 секретов в GitHub Secrets ($Repo)"

    & gh repo view $Repo | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Репозиторий '$Repo' не найден на GitHub. Сначала создайте его: gh repo create VaultCore --public"
    }

    $secrets = [ordered]@{
        "ANDROID_KEYSTORE_BASE64"            = $keystoreBase64
        "ANDROID_KEYSTORE_PASSWORD"          = $androidStorePass
        "ANDROID_KEY_ALIAS"                  = $KeyAlias
        "ANDROID_KEY_PASSWORD"               = $androidKeyPass
        "TAURI_SIGNING_PRIVATE_KEY"          = $tauriPrivateKey
        "TAURI_SIGNING_PRIVATE_KEY_PASSWORD" = $tauriKeyPass
    }

    foreach ($name in $secrets.Keys) {
        $secrets[$name] | & gh secret set $name --repo $Repo
        if ($LASTEXITCODE -ne 0) {
            throw "Не удалось загрузить секрет $name в $Repo"
        }
        Write-Ok "Секрет загружен: $name"
    }
} else {
    Write-Warn "Загрузка в GitHub Secrets пропущена (-SkipGitHubUpload). Выполните загрузку после создания репозитория."
}

Write-Step "ГОТОВО!"
Write-Host "1. Скопируйте публичный ключ Tauri в desktop-win/src-tauri/tauri.conf.json -> plugins.updater.pubkey:" -ForegroundColor White
Write-Host "`n$tauriPublicKey`n" -ForegroundColor Yellow
Write-Host "2. Сделайте офлайн-бэкап папки '$BackupDir' (на флешку или в свой VaultCore)." -ForegroundColor White
Write-Host "3. Проверьте список секретов: gh secret list --repo $Repo" -ForegroundColor White
