$ErrorActionPreference = "Stop"

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "Не найден компилятор C# (.NET Framework 4.x): $csc"
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$outPath = Join-Path $root "build"
if (-not (Test-Path $outPath)) {
    New-Item -ItemType Directory -Path $outPath | Out-Null
}

$testExe = Join-Path $outPath "CheckpointBlocker.Tests.exe"

$sources = @(
    "src\Models\AppConfig.cs",
    "src\Models\CheckpointModels.cs",
    "src\Models\IpInputParser.cs",
    "src\Services\ConfigStorage.cs",
    "src\Services\CheckpointApiClient.cs",
    "src\Services\BlockWorkflowService.cs",
    "tests\IntegrationTests.cs"
) | ForEach-Object { Join-Path $root $_ }

$refDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$refs = @(
    "System.dll",
    "System.Core.dll",
    "System.Net.Http.dll",
    "System.Net.Http.WebRequest.dll",
    "System.Web.Extensions.dll",
    "System.Security.dll"
) | ForEach-Object { "/r:" + (Join-Path $refDir $_) }

$args = @(
    "/nologo",
    "/target:exe",
    "/utf8output",
    "/out:$testExe"
) + $refs + $sources

Write-Host "Компиляция тестов..." -ForegroundColor Cyan
& $csc @args
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка компиляции тестов (exit code $LASTEXITCODE)."
}

Write-Host "Запуск тестов..." -ForegroundColor Cyan
& $testExe
if ($LASTEXITCODE -ne 0) {
    throw "Некоторые тесты не прошли (exit code $LASTEXITCODE)."
}
