param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][string]$ExpectedSHA256
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$source = (Resolve-Path -LiteralPath $Executable).Path
if ($ExpectedSHA256 -notmatch '^[a-fA-F0-9]{64}$' -or
    (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $ExpectedSHA256) {
    throw 'Executable SHA-256 does not match the supplied trusted checksum.'
}
function Select-Folder([string]$Title) {
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = $Title
    $dialog.ShowNewFolderButton = $true
    try {
        if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
            throw 'Installation cancelled.'
        }
        return $dialog.SelectedPath
    } finally { $dialog.Dispose() }
}
$installRoot = Select-Folder 'Choose the application installation folder'
$exports = Select-Folder 'Choose a private folder for JWT and key TXT exports'
$destination = Join-Path $installRoot 'jwt-sentinel-gui.exe'
if ([System.IO.File]::Exists($destination)) {
    throw 'An executable already exists at this location. Select another folder.'
}
$preferences = Join-Path $env:LOCALAPPDATA 'JWT Sentinel'
New-Item -ItemType Directory -Path $preferences -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $destination
if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $ExpectedSHA256) {
    Remove-Item -LiteralPath $destination
    throw 'Installed executable checksum failed.'
}
@{ export_folder = $exports } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $preferences 'preferences.json') -Encoding UTF8
$desktop = [Environment]::GetFolderPath('Desktop')
$shortcutPath = Join-Path $desktop 'JWT Sentinel.lnk'
if (-not (Test-Path -LiteralPath $shortcutPath)) {
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $destination
    $shortcut.WorkingDirectory = $installRoot
    $shortcut.Description = 'JWT Sentinel - Maloy Roy Orko | Web Security Insights'
    $shortcut.Save()
}
Write-Host "Installed: $destination"
Write-Host "TXT export folder: $exports"
