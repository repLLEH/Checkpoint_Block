param(
    [string]$OutputDir = "build"
)

$ErrorActionPreference = "Stop"

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "Не найден компилятор C# (.NET Framework 4.x): $csc"
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$outPath = Join-Path $root $OutputDir
if (-not (Test-Path $outPath)) {
    New-Item -ItemType Directory -Path $outPath | Out-Null
}

$exePath = Join-Path $outPath "CheckpointBlocker.exe"
$iconPath = Join-Path $root "assets\Zaslon.ico"

$sources = @(
    "src\Program.cs",
    "src\Models\AppConfig.cs",
    "src\Models\CheckpointModels.cs",
    "src\Models\IpInputParser.cs",
    "src\Services\ConfigStorage.cs",
    "src\Services\CheckpointApiClient.cs",
    "src\Services\BlockWorkflowService.cs",
    "src\UI\MainForm.cs"
) | ForEach-Object { Join-Path $root $_ }

$refDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$refs = @(
    "System.dll",
    "System.Core.dll",
    "System.Drawing.dll",
    "System.Windows.Forms.dll",
    "System.Net.Http.dll",
    "System.Net.Http.WebRequest.dll",
    "System.Web.Extensions.dll",
    "System.Security.dll"
) | ForEach-Object { "/r:" + (Join-Path $refDir $_) }

$args = @(
    "/nologo",
    "/target:winexe",
    "/optimize+",
    "/utf8output",
    "/win32icon:$iconPath",
    "/out:$exePath"
) + $refs + $sources

Write-Host "Сборка CheckpointBlocker.exe..." -ForegroundColor Cyan
& $csc @args
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка компиляции (exit code $LASTEXITCODE)."
}

Write-Host "Готово: $exePath" -ForegroundColor Green
