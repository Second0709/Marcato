<#
 Mide memoria y CPU del cliente (shell + todos sus procesos de WebView2), según la sección 6.5.
 Uso:  powershell -File tools\measure-memory.ps1 -DurationMinutes 60 -IntervalSeconds 10 -Out memoria.csv
 Con el shell ya abierto. Escribe una fila por muestra.
 Nota: "WS" (working set) incluye memoria compartida; "Privada" es el dato más cercano al coste real.
#>
param(
    [int]$DurationMinutes = 60,
    [int]$IntervalSeconds = 10,
    [string]$Out = "memoria.csv",
    [string]$ShellName = "CallCenter.Shell"
)

$cores = [Environment]::ProcessorCount
$rootProc = Get-Process -Name $ShellName -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $rootProc) { Write-Error "No se encontró el proceso $ShellName. Abre el shell primero."; exit 1 }
$rootPid = $rootProc.Id

function Get-Tree([int]$rootId) {
    $all = Get-CimInstance Win32_Process
    $ids = New-Object System.Collections.Generic.HashSet[int]
    [void]$ids.Add($rootId)
    $added = $true
    while ($added) {
        $added = $false
        foreach ($p in $all) {
            if ($ids.Contains([int]$p.ParentProcessId) -and -not $ids.Contains([int]$p.ProcessId)) {
                [void]$ids.Add([int]$p.ProcessId); $added = $true
            }
        }
    }
    $all | Where-Object { $ids.Contains([int]$_.ProcessId) }
}

"hora,procesos,ws_mb,privada_mb,cpu_pct" | Out-File -FilePath $Out -Encoding utf8
$prev = @{}
$prevTime = Get-Date
$end = (Get-Date).AddMinutes($DurationMinutes)

while ((Get-Date) -lt $end) {
    $now = Get-Date
    $tree = @(Get-Tree $rootPid)
    if ($tree.Count -eq 0) { Write-Host "El shell terminó."; break }

    $ws = ($tree | Measure-Object -Property WorkingSetSize -Sum).Sum / 1MB
    $priv = ($tree | Measure-Object -Property PrivatePageCount -Sum).Sum / 1MB

    $cur = @{}
    foreach ($p in $tree) { $cur[[int]$p.ProcessId] = [double]$p.KernelModeTime + [double]$p.UserModeTime }
    $delta = 0.0
    foreach ($k in $cur.Keys) { if ($prev.ContainsKey($k)) { $delta += ($cur[$k] - $prev[$k]) } }
    $elapsed = ($now - $prevTime).TotalSeconds
    $cpu = 0.0
    if ($elapsed -gt 0 -and $prev.Count -gt 0) { $cpu = ($delta / 1e7) / ($elapsed * $cores) * 100 }

    $line = [string]::Format([Globalization.CultureInfo]::InvariantCulture, "{0},{1},{2:F1},{3:F1},{4:F1}", $now.ToString("s"), $tree.Count, $ws, $priv, $cpu)
    $line | Out-File -FilePath $Out -Append -Encoding utf8
    Write-Host $line

    $prev = $cur; $prevTime = $now
    Start-Sleep -Seconds $IntervalSeconds
}
