namespace KeySecurity.Sandbox;

/// <summary>
/// Script PowerShell exécuté À L'INTÉRIEUR de Windows Sandbox (jamais sur la machine hôte).
/// Il pose des fichiers piège, lance l'échantillon, observe pendant N secondes puis écrit result.json et éteint la machine isolée
/// (sauf avec -NoShutdown, utilisé par le backend VMware qui pilote l'arrêt de la machine depuis l'hôte).
/// </summary>
public static class GuestScript
{
    public const string Content = """
param([string]$Sample, [string]$Out, [int]$Seconds = 30, [switch]$NoShutdown)
$ErrorActionPreference = 'SilentlyContinue'
$execExt = @('.exe','.dll','.bat','.cmd','.ps1','.vbs','.vbe','.js','.jse','.wsf','.hta','.scr','.msi','.com')
$result = [ordered]@{
    executed = $false; timedOut = $false; spawnedProcesses = @(); filesCreatedCount = 0
    droppedExecutables = @(); canaryModified = 0; runKeys = @(); scheduledTasks = @()
    startupFiles = @(); network = @(); error = $null
}

function Save-Result {
    $tmp = Join-Path $Out 'result.tmp'
    $result | ConvertTo-Json -Depth 4 | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination (Join-Path $Out 'result.json') -Force
}

try {
    $watchRoots = @($env:USERPROFILE, $env:ProgramData)

    function Get-FileSet {
        $set = @{}
        foreach ($root in $watchRoots) {
            Get-ChildItem -Path $root -Recurse -File -Force | ForEach-Object { $set[$_.FullName] = $true }
        }
        return $set
    }

    function Get-RunValues {
        $values = @()
        $keys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        foreach ($key in $keys) {
            $props = Get-ItemProperty -Path $key
            if ($props) {
                $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
                    $values += "$key\$($_.Name)=$($_.Value)"
                }
            }
        }
        return $values
    }

    $docs = Join-Path $env:USERPROFILE 'Documents'
    New-Item -ItemType Directory -Path $docs -Force | Out-Null
    $canaries = @{}
    1..20 | ForEach-Object {
        $file = Join-Path $docs "canary_$_.txt"
        $content = "KEYSECURITY-CANARY-$_"
        Set-Content -Path $file -Value $content -Encoding ASCII
        $canaries[$file] = $content
    }

    $baseFiles = Get-FileSet
    $baseRun = @(Get-RunValues)
    $baseTasks = @(Get-ScheduledTask | ForEach-Object { $_.TaskPath + $_.TaskName })
    $baseProcIds = @{}
    Get-Process | ForEach-Object { $baseProcIds[[int]$_.Id] = $true }

    $extension = [IO.Path]::GetExtension($Sample).ToLowerInvariant()
    switch ($extension) {
        '.ps1' { $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$Sample) -PassThru }
        { $_ -in '.bat','.cmd' } { $proc = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c',$Sample) -PassThru }
        { $_ -in '.vbs','.vbe','.js','.jse','.wsf' } { $proc = Start-Process -FilePath 'wscript.exe' -ArgumentList @('//B','//NoLogo',$Sample) -PassThru }
        '.hta' { $proc = Start-Process -FilePath 'mshta.exe' -ArgumentList @($Sample) -PassThru }
        default { $proc = Start-Process -FilePath $Sample -PassThru }
    }
    if (-not $proc) { throw 'Lancement impossible.' }
    $result.executed = $true

    $tracked = @{}
    $tracked[[int]$proc.Id] = $true
    $spawned = New-Object System.Collections.Generic.List[string]
    $net = New-Object System.Collections.Generic.HashSet[string]
    $deadline = (Get-Date).AddSeconds($Seconds)

    while ((Get-Date) -lt $deadline) {
        Get-CimInstance Win32_Process | ForEach-Object {
            $procId = [int]$_.ProcessId
            if (-not $baseProcIds.ContainsKey($procId) -and -not $tracked.ContainsKey($procId) -and $tracked.ContainsKey([int]$_.ParentProcessId)) {
                $tracked[$procId] = $true
                $cmd = "$($_.CommandLine)"
                if ($cmd.Length -gt 200) { $cmd = $cmd.Substring(0, 200) }
                if ($spawned.Count -lt 100) { $spawned.Add("$($_.Name)|$cmd") }
            }
        }
        Get-NetTCPConnection | Where-Object { $_.State -in 'SynSent','Established' -and $_.RemoteAddress -notin '127.0.0.1','::1','0.0.0.0','::' } | ForEach-Object {
            if ($net.Count -lt 100) { [void]$net.Add("$($_.RemoteAddress):$($_.RemotePort)") }
        }
        Start-Sleep -Seconds 1
    }

    $result.timedOut = (-not $proc.HasExited)

    $afterFiles = Get-FileSet
    $created = @($afterFiles.Keys | Where-Object { -not $baseFiles.ContainsKey($_) })
    $result.filesCreatedCount = $created.Count
    $result.droppedExecutables = @($created | Where-Object { $execExt -contains [IO.Path]::GetExtension($_).ToLowerInvariant() } | Select-Object -First 50)

    $modified = 0
    foreach ($file in $canaries.Keys) {
        if (-not (Test-Path $file)) { $modified++ }
        else {
            $text = Get-Content -Path $file -Raw
            if ($null -eq $text -or $text.Trim() -ne $canaries[$file]) { $modified++ }
        }
    }
    $result.canaryModified = $modified

    $result.runKeys = @(Get-RunValues | Where-Object { $baseRun -notcontains $_ })
    $result.scheduledTasks = @(Get-ScheduledTask | ForEach-Object { $_.TaskPath + $_.TaskName } | Where-Object { $baseTasks -notcontains $_ })
    $startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
    $result.startupFiles = @($created | Where-Object { $_ -like "$startup*" })
    $result.spawnedProcesses = @($spawned)
    $result.network = @($net)
}
catch {
    $result.error = "$($_.Exception.Message)"
}

Save-Result
if (-not $NoShutdown) { shutdown.exe /s /t 0 }
""";
}
