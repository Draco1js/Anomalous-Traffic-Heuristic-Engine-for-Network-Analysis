param(
  [Parameter(Mandatory = $true)]
  [string[]]$LogsDir,

  [string]$OutputDir = "ml/artifacts",

  [int]$WindowSeconds = 60,

  [double]$Contamination = 0.05,

  [string]$RunId = "local-run"
)

$ErrorActionPreference = "Stop"

foreach ($dir in $LogsDir) {
  if (-not (Test-Path -LiteralPath $dir)) {
    throw "Zeek logs directory not found: $dir"
  }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$featuresPath = Join-Path $OutputDir "host_windows.csv"
$modelPath = Join-Path $OutputDir "isolation_forest.joblib"
$manifestPath = Join-Path $OutputDir "feature_manifest.json"

$logPaths = foreach ($dir in $LogsDir) {
  Get-ChildItem -LiteralPath $dir -Recurse -File -Filter "*.log"
}

if (-not $logPaths) {
  throw "No Zeek .log files were found under the provided directory or directories."
}

Write-Host "Found $($logPaths.Count) Zeek log file(s)."

$exportArgs = @(
  "-m", "ml.datasets.export_features",
  "--output", $featuresPath,
  "--feature-type", "host_window",
  "--format", "csv",
  "--window-seconds", $WindowSeconds,
  "--run-id", $RunId
)

foreach ($logPath in $logPaths) {
  $exportArgs += "--log"
  $exportArgs += $logPath.FullName
}

python @exportArgs

Write-Host "Training IsolationForest..."
python -m ml.training.train_isolation_forest `
  --input $featuresPath `
  --output $modelPath `
  --manifest-output $manifestPath `
  --window-seconds $WindowSeconds `
  --contamination $Contamination

Write-Host "Done."
Write-Host "Model: $modelPath"
Write-Host "Manifest: $manifestPath"
Write-Host "Features: $featuresPath"