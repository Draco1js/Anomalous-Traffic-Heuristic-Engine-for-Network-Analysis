param(
  [Parameter(Mandatory = $true)]
  [string]$PcapDir,

  [string]$OutputDir = "ml/artifacts",

  [string]$LogsRoot = "data/zeek_logs/training",

  [int]$WindowSeconds = 60,

  [double]$Contamination = 0.05,

  [switch]$Recursive,

  [string]$FeatureType = "host_window",

  [switch]$SkipFailed
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $PcapDir)) {
  throw "PCAP directory not found: $PcapDir"
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogsRoot | Out-Null

$featuresPath = Join-Path $OutputDir "host_windows.csv"
$modelPath = Join-Path $OutputDir "isolation_forest.joblib"
$manifestPath = Join-Path $OutputDir "feature_manifest.json"

$exportArgs = @(
  "-m", "ml.datasets.export_pcaps",
  "--pcap-dir", $PcapDir,
  "--output", $featuresPath,
  "--feature-type", $FeatureType,
  "--format", "csv",
  "--window-seconds", $WindowSeconds,
  "--logs-root", $LogsRoot
)

if ($Recursive) {
  $exportArgs += "--recursive"
}

if ($SkipFailed) {
  $exportArgs += "--skip-failed"
}

Write-Host "Exporting Zeek-derived features from PCAPs..."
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
