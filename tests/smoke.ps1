# Compiles the scanner with the inbox C# compiler, runs it against the runner's
# own drive in scan mode and in export mode, and validates the artifact the way
# the field note describes: the gzipped line count must equal the RECORDS value
# in the summary and the file's SHA-256 must equal the SHA256 value in the summary.
param([string]$Drive = 'C:')
$ErrorActionPreference = 'Stop'
$script:pass = 0
$script:fail = 0
function Check([string]$name, [bool]$cond) { if ($cond) { $script:pass++; Write-Output ('PASS|' + $name) } else { $script:fail++; Write-Output ('FAIL|' + $name) } }

$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
Check 'csc-present' (Test-Path $csc)
$src = Join-Path (Join-Path $PSScriptRoot '..') 'mftinv.cs'
$exe = Join-Path ([IO.Path]::GetTempPath()) ('mftinv-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.exe')
$compile = & $csc /nologo /optimize+ /out:$exe $src 2>&1 | Out-String
Check 'compiles-csharp5' ($LASTEXITCODE -eq 0 -and (Test-Path $exe))
if (-not (Test-Path $exe)) { Write-Output $compile; Write-Output ('RESULT|pass=' + $script:pass + '|fail=' + $script:fail); exit 1 }

try {
  $scan = & $exe $Drive 2>&1 | Out-String
  Check 'scan-dirs' ($scan -match '(?m)^DIRS=\d+')
  Check 'scan-records' ($scan -match '(?m)^RECORDS=\d+' -and [int64]([regex]::Match($scan, '(?m)^RECORDS=(\d+)').Groups[1].Value) -gt 0)
  Check 'scan-files' ($scan -match '(?m)^FILES=\d+')
  Check 'scan-exes' ($scan -match '(?m)^EXES=\d+')
  Check 'scan-exedirs' ($scan -match '(?m)^EXEDIRS=\d+')

  # The README's own example passes the drive with a trailing backslash.
  $scanBs = & $exe ($Drive + '\') 2>&1 | Out-String
  Check 'scan-accepts-trailing-backslash' ($scanBs -match '(?m)^RECORDS=\d+' -and $scanBs -notmatch 'ERR_')
  $scanNoColon = & $exe $Drive.TrimEnd(':') 2>&1 | Out-String
  Check 'scan-accepts-bare-letter' ($scanNoColon -match '(?m)^RECORDS=\d+' -and $scanBs -notmatch 'ERR_')

  $out = Join-Path ([IO.Path]::GetTempPath()) ('mftinv-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.jsonl.gz')
  $exp = & $exe $Drive $out 2>&1 | Out-String
  Check 'export-ok' ($exp -match '(?m)^OK ')
  Check 'export-file-written' (Test-Path $out)
  $records = [int64]([regex]::Match($exp, 'RECORDS=(\d+)').Groups[1].Value)
  $shaSum = [regex]::Match($exp, '(?m)^SHA256=([0-9A-F]+)').Groups[1].Value

  $fs = [IO.File]::OpenRead($out)
  try { $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)
        $lines = 0; $last = $null
        while ($null -ne ($last = $sr.ReadLine())) { $lines++ }
        $sr.Close() } finally { $fs.Dispose() }
  Check 'lines-equal-records' ($lines -eq $records)

  $shaFile = (Get-FileHash -Algorithm SHA256 $out).Hash
  Check 'sha256-matches-summary' ($shaFile -eq $shaSum)

  # Parse every line as JSON; one broken escape fails the whole artifact.
  $bad = 0
  $fs2 = [IO.File]::OpenRead($out)
  try { $gz2 = New-Object IO.Compression.GZipStream($fs2, [IO.Compression.CompressionMode]::Decompress)
        $sr2 = New-Object IO.StreamReader($gz2, [Text.Encoding]::UTF8)
        while ($null -ne ($l = $sr2.ReadLine())) { try { $null = $l | ConvertFrom-Json } catch { $bad++ } }
        $sr2.Close() } finally { $fs2.Dispose() }
  Check 'every-line-parses' ($bad -eq 0)
  Remove-Item $out -Force -ErrorAction SilentlyContinue
  Write-Output ('INFO|records=' + $records + ' lines=' + $lines)
} finally {
  Remove-Item $exe -Force -ErrorAction SilentlyContinue
}
Write-Output ('RESULT|pass=' + $script:pass + '|fail=' + $script:fail)
if ($script:fail -gt 0) { exit 1 }
