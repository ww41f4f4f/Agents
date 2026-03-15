[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourcePath,

    [Parameter(Mandatory = $true)]
    [string]$DestinationSubdir,

    [string]$CommitMessage = "Sync files to Agents",

    [switch]$Mirror,

    [switch]$NoPush,

    [string[]]$ExtraBlockGlobs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-NormalizedPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    return [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path).Path)
}

function Test-ChildPath {
    param(
        [Parameter(Mandatory = $true)][string]$ParentPath,
        [Parameter(Mandatory = $true)][string]$ChildPath
    )

    $parent = [System.IO.Path]::TrimEndingDirectorySeparator(
        [System.IO.Path]::GetFullPath($ParentPath)
    )
    $child = [System.IO.Path]::GetFullPath($ChildPath)

    return $child.StartsWith($parent + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -or
        $child.Equals($parent, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-RelativePath {
    param(
        [Parameter(Mandatory = $true)][string]$BasePath,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )

    return [System.IO.Path]::GetRelativePath($BasePath, $TargetPath)
}

function Test-SafeFileName {
    param([Parameter(Mandatory = $true)][string]$RelativePath)

    $blockedNames = @(
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "id_rsa",
        "id_dsa",
        "known_hosts"
    )

    $blockedExtensions = @(
        ".pem",
        ".key",
        ".pfx",
        ".p12",
        ".cer",
        ".crt",
        ".jks",
        ".keystore"
    )

    $fileName = [System.IO.Path]::GetFileName($RelativePath)
    $extension = [System.IO.Path]::GetExtension($fileName)

    if ($blockedNames -contains $fileName.ToLowerInvariant()) {
        return @{
            Safe = $false
            Reason = "blocked filename"
        }
    }

    if ($blockedExtensions -contains $extension.ToLowerInvariant()) {
        return @{
            Safe = $false
            Reason = "blocked certificate or key extension"
        }
    }

    return @{
        Safe = $true
        Reason = ""
    }
}

function Test-ExtraBlockRule {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $true)][string[]]$Patterns
    )

    foreach ($pattern in $Patterns) {
        if (-not [string]::IsNullOrWhiteSpace($pattern) -and $RelativePath -like $pattern) {
            return $pattern
        }
    }

    return $null
}

function Test-SuspiciousContent {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $textExtensions = @(
        ".txt", ".md", ".json", ".jsonc", ".yml", ".yaml", ".toml", ".ini", ".cfg",
        ".conf", ".ps1", ".psm1", ".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".css",
        ".scss", ".less", ".xml", ".csv", ".env", ".bat", ".cmd", ".sh", ".sql", ".java",
        ".cs", ".go", ".rs", ".php", ".rb"
    )

    $extension = [System.IO.Path]::GetExtension($FilePath).ToLowerInvariant()
    $fileInfo = Get-Item -LiteralPath $FilePath

    if (($textExtensions -notcontains $extension) -or $fileInfo.Length -gt 5MB) {
        return $null
    }

    $content = Get-Content -LiteralPath $FilePath -Raw
    $patterns = @(
        "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY",
        "ghp_[A-Za-z0-9]{20,}",
        "github_pat_[A-Za-z0-9_]{20,}",
        "AKIA[0-9A-Z]{16}",
        "AIza[0-9A-Za-z\-_]{35}",
        "xox[baprs]-[A-Za-z0-9\-]{10,}",
        "-----BEGIN CERTIFICATE-----"
    )

    foreach ($pattern in $patterns) {
        if ($content -match $pattern) {
            return "matched pattern: $pattern"
        }
    }

    return $null
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = [System.IO.Path]::GetFullPath($repoRoot)
$sourceRoot = Get-NormalizedPath -Path $SourcePath

if (-not (Test-Path -LiteralPath (Join-Path $repoRoot ".git"))) {
    throw "Current script location is not inside a Git repository."
}

$trimmedDestination = $DestinationSubdir.Trim()
if ([string]::IsNullOrWhiteSpace($trimmedDestination) -or $trimmedDestination -eq ".") {
    throw "DestinationSubdir must point to a subfolder inside the repository, not the repository root."
}

$destinationRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $trimmedDestination))

if (-not (Test-ChildPath -ParentPath $repoRoot -ChildPath $destinationRoot)) {
    throw "DestinationSubdir must stay inside the repository."
}

if (Test-ChildPath -ParentPath $sourceRoot -ChildPath $repoRoot) {
    throw "SourcePath cannot contain the repository itself."
}

$allFiles = Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -Force
$filesToCopy = New-Object System.Collections.Generic.List[object]
$blockedItems = New-Object System.Collections.Generic.List[string]

foreach ($file in $allFiles) {
    $relativePath = Get-RelativePath -BasePath $sourceRoot -TargetPath $file.FullName
    $segments = $relativePath -split "[/\\]"

    if ($segments -contains ".git" -or $segments -contains ".svn" -or $segments -contains ".hg") {
        continue
    }

    if ($file.Name -in @("Thumbs.db", "Desktop.ini", ".DS_Store")) {
        continue
    }

    $safeName = Test-SafeFileName -RelativePath $relativePath
    if (-not $safeName.Safe) {
        $blockedItems.Add("$relativePath [$($safeName.Reason)]")
        continue
    }

    $extraMatch = Test-ExtraBlockRule -RelativePath $relativePath -Patterns $ExtraBlockGlobs
    if ($null -ne $extraMatch) {
        $blockedItems.Add("$relativePath [matched extra block rule: $extraMatch]")
        continue
    }

    $suspicious = Test-SuspiciousContent -FilePath $file.FullName
    if ($null -ne $suspicious) {
        $blockedItems.Add("$relativePath [$suspicious]")
        continue
    }

    $filesToCopy.Add([pscustomobject]@{
        Source = $file.FullName
        RelativePath = $relativePath
        Destination = [System.IO.Path]::GetFullPath((Join-Path $destinationRoot $relativePath))
    })
}

if ($blockedItems.Count -gt 0) {
    Write-Host "Blocked files detected. Review these items before uploading:" -ForegroundColor Yellow
    $blockedItems | ForEach-Object { Write-Host " - $_" -ForegroundColor Yellow }
    throw "Upload cancelled because potential private or sensitive files were found."
}

if (-not (Test-Path -LiteralPath $destinationRoot)) {
    New-Item -ItemType Directory -Path $destinationRoot | Out-Null
}

foreach ($item in $filesToCopy) {
    $parentDir = Split-Path -Parent $item.Destination
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    Copy-Item -LiteralPath $item.Source -Destination $item.Destination -Force
}

if ($Mirror) {
    $expectedRelativePaths = @{}
    foreach ($item in $filesToCopy) {
        $expectedRelativePaths[$item.RelativePath] = $true
    }

    $existingFiles = Get-ChildItem -LiteralPath $destinationRoot -File -Recurse -Force
    foreach ($existingFile in $existingFiles) {
        $existingRelativePath = Get-RelativePath -BasePath $destinationRoot -TargetPath $existingFile.FullName
        if (-not $expectedRelativePaths.ContainsKey($existingRelativePath)) {
            Remove-Item -LiteralPath $existingFile.FullName -Force
        }
    }
}

git -C $repoRoot add --all -- $trimmedDestination | Out-Null
$statusOutput = git -C $repoRoot status --short -- $trimmedDestination

if (-not $statusOutput) {
    Write-Host "No changes detected after sync."
    exit 0
}

git -C $repoRoot commit -m $CommitMessage | Out-Null

if (-not $NoPush) {
    git -C $repoRoot push | Out-Null
}

Write-Host "Sync completed."
Write-Host "Source: $sourceRoot"
Write-Host "Destination: $destinationRoot"
Write-Host "Committed with message: $CommitMessage"
if ($NoPush) {
    Write-Host "Push skipped because -NoPush was specified."
}
