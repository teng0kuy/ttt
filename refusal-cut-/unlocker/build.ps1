$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
  $shareDir = Join-Path $root '..\share'
  $shareConfig = Join-Path $shareDir 'config'
  New-Item -ItemType Directory -Force -Path build, dist, dist\config, $shareDir | Out-Null

  # Verify embedded src/assets flags match share/config before bundling.
  foreach ($fname in @('flags.json', 'flags-deny.json')) {
    $assetFile = Join-Path $root "src\assets\$fname"
    $shareFile = Join-Path $shareConfig $fname
    if ((Test-Path $assetFile) -and (Test-Path $shareFile)) {
      $aTxt = (Get-Content -Raw -LiteralPath $assetFile).Trim()
      $sTxt = (Get-Content -Raw -LiteralPath $shareFile).Trim()
      if ($aTxt -ne $sTxt) {
        throw "Asset mismatch between src\assets\$fname and share\config\$fname"
      }
    }
  }

  npx.cmd esbuild src/unlocker.js --bundle --platform=node --format=cjs `
    --outfile=build/unlocker.cjs
  if ($LASTEXITCODE -ne 0) { throw "esbuild failed: $LASTEXITCODE" }

  node --check build/unlocker.cjs
  if ($LASTEXITCODE -ne 0) { throw "node --check failed: $LASTEXITCODE" }

  # Regenerating the SEA blob is mandatory so the standalone exe always embeds fresh code.
  node --experimental-sea-config sea-config.json
  if ($LASTEXITCODE -ne 0) { throw "sea-prep failed: $LASTEXITCODE" }

  $node = (Get-Command node).Source
  Copy-Item $node dist/CodexUnlock.exe -Force
  npx.cmd postject dist/CodexUnlock.exe NODE_SEA_BLOB build/sea-prep.blob `
    --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2
  if ($LASTEXITCODE -ne 0) { throw "postject failed: $LASTEXITCODE" }

  # Clear invalidated Node.js Authenticode PE security directory entry so Windows does not stall on a broken signature.
  node -e "
    const fs = require('fs');
    const p = 'dist/CodexUnlock.exe';
    const fd = fs.openSync(p, 'r+');
    try {
      const hdr = Buffer.alloc(0x400);
      fs.readSync(fd, hdr, 0, hdr.length, 0);
      const pe = hdr.readUInt32LE(0x3c);
      if (hdr.readUInt32LE(pe) === 0x00004550) {
        const magic = hdr.readUInt16LE(pe + 24);
        const ddOff = pe + 24 + (magic === 0x20b ? 112 : 96);
        const zero8 = Buffer.alloc(8);
        const zero4 = Buffer.alloc(4);
        fs.writeSync(fd, zero8, 0, 8, ddOff + 4 * 8);
        fs.writeSync(fd, zero4, 0, 4, pe + 24 + 64);
      }
    } finally { fs.closeSync(fd); }
  "
  if ($LASTEXITCODE -ne 0) { throw "PE security-dir cleanup failed: $LASTEXITCODE" }

  if (Test-Path $shareConfig) {
    Copy-Item (Join-Path $shareConfig '*') dist/config -Force
  }

  & dist/CodexUnlock.exe --version
  if ($LASTEXITCODE -ne 0) { throw "built exe --version failed: $LASTEXITCODE" }

  $shareExe = Join-Path $shareDir 'CodexUnlock.exe'
  Get-ChildItem $shareDir -Filter 'CodexUnlock.exe.old*' -ErrorAction SilentlyContinue | ForEach-Object {
    try { Remove-Item $_.FullName -Force -ErrorAction Stop } catch {}
  }
  try {
    Copy-Item dist/CodexUnlock.exe $shareExe -Force -ErrorAction Stop
    Get-Item dist/CodexUnlock.exe, $shareExe |
      Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
  } catch [System.IO.IOException] {
    try {
      if (Test-Path $shareExe) {
        $oldExe = "$shareExe.old.$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())"
        Move-Item -LiteralPath $shareExe -Destination $oldExe -Force -ErrorAction Stop
      }
      Copy-Item dist/CodexUnlock.exe $shareExe -Force -ErrorAction Stop
      Write-Host "Updated $shareExe via atomic rename (existing process still running)."
      Get-Item dist/CodexUnlock.exe, $shareExe |
        Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
    } catch {
      Write-Warning "share\CodexUnlock.exe is in use and could not be renamed; dist\CodexUnlock.exe is up to date."
      Get-Item dist/CodexUnlock.exe |
        Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
    }
  }
} finally {
  Pop-Location
}
exit 0
