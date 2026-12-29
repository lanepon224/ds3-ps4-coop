# SPDX-License-Identifier: GPL-2.0-or-later
# Puts ds3coop.prx on a PS4 with GoldHEN and adds it to plugins.ini. -Check only looks, -Remove takes it out of plugins.ini.
param([string]$Ip, [switch]$Check, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$Prx = '/data/GoldHEN/plugins/ds3coop.prx'; $Ini = '/data/GoldHEN/plugins.ini'; $Section = '[CUSA08155]'
function Say($text, $color = "White") { Write-Host "  $text" -ForegroundColor $color }
function Request($path, $method) {
    $r = [Net.FtpWebRequest]::Create("ftp://${script:Ip}:2121/%2F" + $path.TrimStart("/")); $r.Method = $method; $r.Credentials = New-Object Net.NetworkCredential("anonymous", "a")
    $r.UseBinary = $true; $r.UsePassive = $true; $r.KeepAlive = $false; $r.Timeout = 20000; $r.ReadWriteTimeout = 60000; $r.Proxy = $null; $r
}
function Get-Bytes($path) { $a = (Request $path "RETR").GetResponse(); $m = New-Object IO.MemoryStream; $a.GetResponseStream().CopyTo($m); $a.Close(); , $m.ToArray() }
function Put-Bytes($path, [byte[]]$data) { $r = Request $path "STOR"; $s = $r.GetRequestStream(); $s.Write($data, 0, $data.Length); $s.Close(); $r.GetResponse().Close() }
function Get-List($path) { $a = (Request $path "LIST").GetResponse(); $t = (New-Object IO.StreamReader($a.GetResponseStream())).ReadToEnd(); $a.Close(); $t }
function Get-Size($folder, $name) { foreach ($l in (Get-List $folder) -split "`n") { $w = $l.Trim() -split "\s+", 9; if ($w.Count -eq 9 -and $w[8] -eq $name) { return [long]$w[4] } }; -1 }
function Same([byte[]]$a, [byte[]]$b) { $a.Length -eq $b.Length -and [Convert]::ToBase64String($a) -eq [Convert]::ToBase64String($b) }
function Find-Ps4 {
    $found = @()
    $nets = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ? { $_.OperationalStatus -eq "Up" -and $_.GetIPProperties().GatewayAddresses.Count } | % { $_.GetIPProperties().UnicastAddresses } | ? { $_.Address.AddressFamily -eq "InterNetwork" } | % { $_.Address.ToString() -replace "\d+$" } | select -Unique
    foreach ($net in $nets) {
        $tries = 1..254 | % { $c = New-Object Net.Sockets.TcpClient; [pscustomobject]@{ Ip = "$net$_"; Client = $c; Task = $c.ConnectAsync("$net$_", 2121) } }
        Start-Sleep -Milliseconds 2500
        $tries | % { if ($_.Task.Status -eq "RanToCompletion") { $found += $_.Ip }; $_.Client.Close() }
    }
    $found
}
Write-Host ""; Say "DARK SOULS 3 CO-OP" "Yellow"; Write-Host ""
try {
    if (-not $Ip) {
        Say "Looking for your PS4..."; $all = @(Find-Ps4)
        if ($all.Count -eq 1) { $Ip = $all[0] }
        elseif ($all.Count -gt 1) { Say "I found more than one:"; $all | % { Say $_ }; $Ip = Read-Host "  Type the number of your PS4 (Settings > Network > View Connection Status)" }
        else { Say "No PS4 found. Is FTP turned on in GoldHEN, and is the PS4 on the same Wi-Fi?" "Yellow"; $Ip = Read-Host "  Type the IP address of your PS4, or press Enter to stop"; if (-not $Ip) { return } }
    }
    $Ip = "$Ip".Trim(); if ($Ip -notmatch "^\d{1,3}(\.\d{1,3}){3}$") { Say "No address typed. Start this again and type the number of your PS4." "Red"; return }
    Say "PS4: $Ip" "Green"
    if ((Get-List "/mnt/sandbox/pfsmnt") -match "CUSA08155") { if (-not $Check) { Say "Close Dark Souls 3 on the PS4 first, then start this again." "Red"; return } else { Say "Dark Souls 3 is open" "Yellow" } }
    if ((Get-List "/user/app") -notmatch "CUSA08155") { Say "This PS4 does not have the right Dark Souls 3 (it must be CUSA08155)." "Red"; return }
    try { $old = [Text.Encoding]::UTF8.GetString((Get-Bytes $Ini)) } catch { $old = "" }
    $lines = @($old -replace "`r" -split "`n"); $new = New-Object Collections.Generic.List[string]; $in = $false; $others = @()
    foreach ($l in $lines) {
        if ($l.Trim().StartsWith("[")) { $in = $l.Trim() -eq $Section }
        if ($in -and $l.Trim() -match "(ds3coop|shadNet-PS4)\.prx$") { if ($l -match "shadNet") { $others += $l.Trim() }; continue } # never two of them
        $new.Add($l)
    }
    if (-not $Remove) { $at = -1; for ($i = 0; $i -lt $new.Count; $i++) { if ($new[$i].Trim() -eq $Section) { $at = $i; break } }; if ($at -ge 0) { $new.Insert($at + 1, $Prx) } else { while ($new.Count -and -not $new[$new.Count - 1].Trim()) { $new.RemoveAt($new.Count - 1) }; $new.Add($Section); $new.Add($Prx) } }
    $text = ($new -join "`n").TrimEnd("`n") + "`n"
    if ($Check) { Say "Right game found, plugins.ini read ($($old.Length) letters)" "Green"; if ($others) { Say "Another version of the mod is active and would be switched off" "Yellow" }; Say "It would look like this:"; $text -split "`n" | ? { $_ } | % { Say "    $_" "Gray" }; Say "Only looked, nothing was changed." "Green"; return }
    if ($old) { [IO.File]::WriteAllText((Join-Path $PSScriptRoot ("plugins-backup-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".ini")), $old) }
    if (-not $Remove) { Say "Copying the mod..."; $data = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot "ds3coop.prx")); Put-Bytes $Prx $data; if ((Get-Size "/data/GoldHEN/plugins" "ds3coop.prx") -ne $data.Length) { # GoldHEN unpacks plugins when they are read, so compare the size
            throw "the copy is not complete, try again" } }
    $bytes = [Text.Encoding]::UTF8.GetBytes($text); Put-Bytes $Ini $bytes; if (-not (Same (Get-Bytes $Ini) $bytes)) { throw "plugins.ini was not saved, try again" }
    if ($Remove) { Say "The mod is switched off." "Green" } else { Write-Host ""; Say "DONE!" "Green"; Say "Start Dark Souls 3, then hold L3 + R3 to see your code." }
} catch { Say "That did not work: $($_.Exception.Message)" "Red"; Say "Check that GoldHEN is loaded and FTP is on, then try again." }
