# Agents Upload Workflow

This repository is prepared for folder-based uploads with privacy checks.

## What I need from you each time

1. The local folder path you want uploaded.
2. The target subfolder path inside this repository.
3. Whether to overwrite only, or mirror-delete files that no longer exist in the source folder.
4. The commit message you want to use.
5. Any extra files or patterns that must never be uploaded.

## Default safety rules

The sync script blocks or skips:

- Git metadata folders such as `.git`
- System junk such as `Thumbs.db`, `Desktop.ini`, `.DS_Store`
- Common secret files such as `.env`, `.npmrc`, `id_rsa`, `.pem`, `.key`, `.pfx`
- Text files containing patterns that look like private keys, tokens, or certificates

If a blocked file is found, the upload stops instead of partially pushing files.

## Script location

`scripts/Sync-FolderToRepo.ps1`

## Example

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Sync-FolderToRepo.ps1 `
  -SourcePath "C:\Users\33852\Desktop\source-folder" `
  -DestinationSubdir "uploads\source-folder" `
  -CommitMessage "Upload source-folder"
```

Add `-Mirror` if the destination should exactly match the source folder, including deletions.
Add `-ExtraBlockGlobs "*.psd1","private\*"` to stop extra files from being uploaded.
