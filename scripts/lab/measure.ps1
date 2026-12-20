# Run from the repository root while the VM processes a batch.
param([Parameter(Mandatory)][string]$OutFile,[ValidateRange(1,180)][int]$Samples=60)
$ErrorActionPreference='Stop'
if(Test-Path $OutFile){throw 'Use a new evidence filename'}
1..$Samples | ForEach-Object {
  $cpu=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
  $m=Get-CimInstance Win32_OperatingSystem
  [PSCustomObject]@{utc=[datetime]::UtcNow.ToString('o');cpu=$cpu.PercentProcessorTime;freeKiB=$m.FreePhysicalMemory;totalKiB=$m.TotalVisibleMemorySize;freeD=(Get-PSDrive D).Free} | Export-Csv -Append -Path $OutFile
  Start-Sleep -Seconds 2
}
