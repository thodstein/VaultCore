#Requires -Version 5.1
<#
.SYNOPSIS
    Скачивает ONNX-модели PP-OCRv4 (RapidOCR/PaddleOCR, Apache-2.0) для офлайн-OCR VaultCore (Android).
    Python не используется: только PowerShell (Invoke-WebRequest + Get-FileHash).

.DESCRIPTION
    Кладёт проверенные файлы в android-app/app/src/main/assets/ocr/:
      det_ppocrv4.onnx        <- RapidAI/RapidOCR (ModelScope) onnx/PP-OCRv4/det/ch_PP-OCRv4_det_mobile.onnx
      rec_cyrillic.onnx       <- RapidAI/RapidOCR (ModelScope) onnx/PP-OCRv4/rec/cyrillic_PP-OCRv3_rec_mobile.onnx
      rec_latin.onnx          <- RapidAI/RapidOCR (ModelScope) onnx/PP-OCRv4/rec/latin_PP-OCRv3_rec_mobile.onnx
      ppocr_keys_cyrillic.txt <- PaddlePaddle/PaddleOCR ppocr/utils/dict/cyrillic_dict.txt
      ppocr_keys_latin.txt    <- PaddlePaddle/PaddleOCR ppocr/utils/dict/latin_dict.txt
    Каждый файл проверяется по SHA-256: при совпадении существующего файла скачивание пропускается,
    скачанный файл сохраняется только после проверки хэша. Если сеть недоступна, можно указать
    локальный каталог с готовыми файлами через -ModelDir (хэши проверяются и там).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ocr-models.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ocr-models.ps1 -ModelDir D:\models\ocr
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$ModelDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $PSScriptRoot "..\android-app\app\src\main\assets\ocr"
}

$files = @(
    @{
        Name   = "det_ppocrv4.onnx"
        Url    = "https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/det/ch_PP-OCRv4_det_mobile.onnx"
        Sha256 = "d2a7720d45a54257208b1e13e36a8479894cb74155a5efe29462512d42f49da9"
    },
    @{
        Name   = "rec_cyrillic.onnx"
        Url    = "https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/rec/cyrillic_PP-OCRv3_rec_mobile.onnx"
        Sha256 = "1efb65bdc460af1c0e8733d005b20952b17ca5aac10ddb56c968333791c5eaa3"
    },
    @{
        Name   = "rec_latin.onnx"
        Url    = "https://modelscope.cn/models/RapidAI/RapidOCR/resolve/master/onnx/PP-OCRv4/rec/latin_PP-OCRv3_rec_mobile.onnx"
        Sha256 = "e9d7a33667e8aaa702862975186adf2012e3f390cc0f9422865957125f8071cf"
    },
    @{
        Name   = "ppocr_keys_cyrillic.txt"
        Url    = "https://raw.githubusercontent.com/PaddlePaddle/PaddleOCR/main/ppocr/utils/dict/cyrillic_dict.txt"
        Sha256 = "369a82c6c8c479784a5d726448b83b1eafb5fef0a4129a5eaa3929625ddcd132"
    },
    @{
        Name   = "ppocr_keys_latin.txt"
        Url    = "https://raw.githubusercontent.com/PaddlePaddle/PaddleOCR/main/ppocr/utils/dict/latin_dict.txt"
        Sha256 = "8e6d4e3629788c35c31f7e530287d6147b549bb7a265bd6708bb281134429e2c"
    }
)

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$failed = 0
foreach ($f in $files) {
    $name = $f.Name
    $target = Join-Path $OutDir $name
    $expected = $f.Sha256

    if (Test-Path -LiteralPath $target) {
        $actual = Get-Sha256 $target
        if ($actual -eq $expected) {
            Write-Host "OK (SHA-256 совпал): $name"
            continue
        }
        Write-Warning "SHA-256 не совпал для $name ($actual) — перекачиваем"
        Remove-Item -LiteralPath $target -Force
    }

    if ($ModelDir -ne "" -and (Test-Path -LiteralPath (Join-Path $ModelDir $name))) {
        $src = Join-Path $ModelDir $name
        $srcSha = Get-Sha256 $src
        if ($srcSha -eq $expected) {
            Copy-Item -LiteralPath $src -Destination $target -Force
            Write-Host "Скопировано из ModelDir: $name (SHA-256 OK)"
            continue
        }
        Write-Warning "Пропуск ModelDir для ${name}: SHA-256 не совпал ($srcSha)"
    }

    $tmp = "$target.part"
    try {
        Write-Step "Скачивание $name"
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        Invoke-WebRequest -Uri $f.Url -OutFile $tmp -UseBasicParsing -TimeoutSec 180
        $actual = Get-Sha256 $tmp
        if ($actual -ne $expected) {
            throw "SHA-256 не совпал: получен $actual, ожидался $expected"
        }
        Move-Item -LiteralPath $tmp -Destination $target -Force
        $size = (Get-Item -LiteralPath $target).Length
        Write-Host ("  OK: {0} ({1:N0} байт), SHA-256: {2}" -f $name, $size, $actual)
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        $failed++
        Write-Warning "Не удалось получить $name из $($f.Url): $($_.Exception.Message)"
        Write-Warning "Можно скачать файлы вручную и передать каталог с ними через -ModelDir <path>."
    }
}

$onnxNames = @($files | Where-Object { $_.Name -like "*.onnx" } | ForEach-Object { $_.Name })
$present = 0
$total = 0L
foreach ($name in $onnxNames) {
    $p = Join-Path $OutDir $name
    if (Test-Path -LiteralPath $p) {
        $present++
        $total += (Get-Item -LiteralPath $p).Length
    }
}
$mb = [Math]::Round($total / 1MB, 2)

Write-Host ""
Write-Step "Итоговая проверка SHA-256"
foreach ($f in $files) {
    $p = Join-Path $OutDir $f.Name
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Host ("  {0}: ОТСУТСТВУЕТ" -f $f.Name)
        continue
    }
    $ok = (Get-Sha256 $p) -eq $f.Sha256
    Write-Host ("  {0}: {1}" -f $f.Name, $(if ($ok) { "OK" } else { "MISMATCH" }))
}

if ($failed -gt 0) {
    Write-Warning "Не все файлы получены (ошибок: $failed). ONNX: $present из $($onnxNames.Count), $mb МБ в $OutDir"
    exit 1
}
Write-Host "Готово: ONNX-моделей $present из $($onnxNames.Count), $mb МБ в $OutDir"
Write-Host "Пересоберите APK: cd android-app && ./gradlew assembleRelease"
