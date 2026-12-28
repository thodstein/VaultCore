#Requires -Version 5.1
<#
.SYNOPSIS
    Скачивание открытых ONNX-моделей PP-OCRv4 (RapidOCR/PaddleOCR, Apache-2.0) для офлайн-OCR VaultCore (Android).
    Python НЕ используется: только PowerShell (Invoke-WebRequest + Get-FileHash).

.DESCRIPTION
    Кладёт модели в android-app/app/src/main/assets/ocr/:
      rec_cyrillic.onnx, rec_latin.onnx, ppocr_keys_cyrillic.txt, ppocr_keys_latin.txt
    Источники — публичные релизы RapidAI/RapidOCR (ONNX) и словари PaddleOCR.
    Если ссылка недоступна, скрипт сообщает об ошибке и предлагает указать локальный путь через -ModelDir.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ocr-models.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "..\android-app\app\src\main\assets\ocr"),
    [string]$ModelDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$models = @(
    @{ Name = "rec_cyrillic.onnx"; Url = "https://github.com/RapidAI/RapidOCR/releases/download/v1.3.0/cyrillic_PP-OCRv4_rec_infer.onnx" },
    @{ Name = "rec_latin.onnx";    Url = "https://github.com/RapidAI/RapidOCR/releases/download/v1.3.0/latin_PP-OCRv4_rec_infer.onnx" },
    @{ Name = "ppocr_keys_cyrillic.txt"; Url = "https://raw.githubusercontent.com/PaddlePaddle/PaddleOCR/main/ppocr/utils/cyrillic_dict.txt" },
    @{ Name = "ppocr_keys_latin.txt";    Url = "https://raw.githubusercontent.com/PaddlePaddle/PaddleOCR/main/ppocr/utils/en_dict.txt" }
)

function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

foreach ($m in $models) {
    $target = Join-Path $OutDir $m.Name
    if ($ModelDir -ne "" -and (Test-Path (Join-Path $ModelDir $m.Name))) {
        Copy-Item (Join-Path $ModelDir $m.Name) $target -Force
        Write-Host "Скопировано из ModelDir: $($m.Name)"
        continue
    }
    if (Test-Path $target) {
        Write-Host "Уже существует: $($m.Name)"
        continue
    }
    try {
        Write-Step "Скачивание $($m.Name)"
        Invoke-WebRequest -Uri $m.Url -OutFile $target -UseBasicParsing -TimeoutSec 120
        $size = (Get-Item $target).Length
        $sha = (Get-FileHash $target -Algorithm SHA256).Hash.ToLower()
        Write-Host ("  OK: {0} ({1:N0} байт), SHA-256: {2}" -f $m.Name, $size, $sha)
    } catch {
        Write-Warning "Не удалось скачать $($m.Name) по $($m.Url): $($_.Exception.Message)"
        Write-Warning "Укажите локальную папку с моделями: -ModelDir <path> (или скачайте ONNX PP-OCRv4 из RapidOCR/PaddleOCR вручную)."
        if (Test-Path $target) { Remove-Item $target -Force -ErrorAction SilentlyContinue }
    }
}

$found = Get-ChildItem $OutDir -Filter "*.onnx" -ErrorAction SilentlyContinue
if ($found.Count -gt 0) {
    $mb = [Math]::Round((($found | Measure-Object Length -Sum).Sum / 1MB), 2)
    Write-Host "Готово: $($found.Count) ONNX-модел(ей), $mb МБ в $OutDir"
} else {
    Write-Host "ONNX-модели не найдены. Приложение соберётся без них (QR/ручной OCR работают)."
}
