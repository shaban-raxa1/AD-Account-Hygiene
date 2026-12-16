<#
.SYNOPSIS
    Active Directory account hygiene report: stale, risky and over-privileged accounts.

.DESCRIPTION
    Read-only. Uses the ActiveDirectory module (RSAT) and finds:
      - enabled users and computers not logged on for N days
      - accounts with passwords that never expire, or not changed in N days
      - accounts that don't require a password (PASSWD_NOTREQD)
      - Kerberos pre-auth disabled (AS-REP roastable)
      - user accounts with SPNs (Kerberoastable), flagged if privileged
      - reversible encryption, DES-only Kerberos
      - members of privileged groups (recursive), and stale/old-password admins
      - adminCount=1 orphans (protected once, no longer in a privileged group)
      - unconstrained delegation on non-DC computers
      - krbtgt password age
    Writes one CSV per finding type plus an HTML summary.

.PARAMETER StaleDays
    Days without logon to call an account stale. Default 90.

.PARAMETER PasswordAgeDays
    Days since password change to flag. Default 365.

.PARAMETER OutputDir
    Default: .\ad-hygiene-<date>

.PARAMETER Server
    Domain controller to query. Default: discovered automatically.

.EXAMPLE
    .\Get-ADHygieneReport.ps1
    .\Get-ADHygieneReport.ps1 -StaleDays 60 -PasswordAgeDays 180 -Server dc01.example.internal
#>
[CmdletBinding()]
param(
    [int]$StaleDays = 90,
    [int]$PasswordAgeDays = 365,
    [string]$OutputDir = (Join-Path (Get-Location) ("ad-hygiene-" + (Get-Date -Format 'yyyyMMdd'))),
    [string]$Server
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$common = @{}
if ($Server) { $common.Server = $Server }

$domain = Get-ADDomain @common
$now = Get-Date
$staleCut = $now.AddDays(-$StaleDays)
$pwdCut = $now.AddDays(-$PasswordAgeDays)
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
Write-Host "Domain $($domain.DNSRoot)  stale>$StaleDays d  password>$PasswordAgeDays d  -> $OutputDir"

# UAC flags
$UF_PASSWD_NOTREQD = 0x0020
$UF_ENCRYPTED_TEXT_PWD_ALLOWED = 0x0080
$UF_DONT_EXPIRE_PASSWD = 0x10000
$UF_TRUSTED_FOR_DELEGATION = 0x80000
$UF_USE_DES_KEY_ONLY = 0x200000
$UF_DONT_REQ_PREAUTH = 0x400000

$userProps = 'SamAccountName','Enabled','LastLogonTimestamp','PasswordLastSet','userAccountControl',
             'servicePrincipalName','adminCount','whenCreated','Description','DistinguishedName','MemberOf'
$users = Get-ADUser -Filter * -Properties $userProps @common
$computers = Get-ADComputer -Filter * -Properties 'LastLogonTimestamp','OperatingSystem','userAccountControl',
             'PasswordLastSet','PrimaryGroupID','DistinguishedName','Enabled' @common

function ConvertFrom-LLT($v) { if ($v) { [DateTime]::FromFileTime($v) } else { $null } }

# ---------------------------------------------------------------- privileged membership
$privGroups = 'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators',
              'Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners'
$privMembers = @{}
foreach ($g in $privGroups) {
    try {
        Get-ADGroupMember -Identity $g -Recursive @common | Where-Object objectClass -eq 'user' | ForEach-Object {
            if (-not $privMembers.ContainsKey($_.SamAccountName)) { $privMembers[$_.SamAccountName] = @() }
            $privMembers[$_.SamAccountName] += $g
        }
    } catch { Write-Verbose "group $g not found" }
}

function New-Row($u, [string]$why) {
    $llt = ConvertFrom-LLT $u.LastLogonTimestamp
    [pscustomobject]@{
        Account       = $u.SamAccountName
        Enabled       = $u.Enabled
        LastLogon     = if ($llt) { $llt.ToString('yyyy-MM-dd') } else { 'never' }
        PasswordSet   = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'never' }
        Privileged    = ($privMembers[$u.SamAccountName] -join ', ')
        Finding       = $why
        Description   = $u.Description
        DN            = $u.DistinguishedName
    }
}

$findings = [ordered]@{}
function Add-Finding([string]$name, $rows) { $findings[$name] = @($rows) }

$enabledUsers = $users | Where-Object Enabled

Add-Finding 'stale_users' ($enabledUsers | Where-Object {
    $l = ConvertFrom-LLT $_.LastLogonTimestamp
    ($l -and $l -lt $staleCut) -or (-not $l -and $_.whenCreated -lt $staleCut) } | ForEach-Object { New-Row $_ "No logon in $StaleDays+ days" })

Add-Finding 'password_never_expires' ($enabledUsers | Where-Object { $_.userAccountControl -band $UF_DONT_EXPIRE_PASSWD } |
    ForEach-Object { New-Row $_ 'Password never expires' })

Add-Finding 'old_passwords' ($enabledUsers | Where-Object { $_.PasswordLastSet -and $_.PasswordLastSet -lt $pwdCut } |
    ForEach-Object { New-Row $_ "Password older than $PasswordAgeDays days" })

Add-Finding 'password_not_required' ($enabledUsers | Where-Object { $_.userAccountControl -band $UF_PASSWD_NOTREQD } |
    ForEach-Object { New-Row $_ 'PASSWD_NOTREQD set: account may have an empty password' })

Add-Finding 'asrep_roastable' ($enabledUsers | Where-Object { $_.userAccountControl -band $UF_DONT_REQ_PREAUTH } |
    ForEach-Object { New-Row $_ 'Kerberos pre-authentication disabled (AS-REP roasting)' })

Add-Finding 'kerberoastable' ($enabledUsers | Where-Object { $_.servicePrincipalName -and $_.SamAccountName -ne 'krbtgt' } |
    ForEach-Object {
        $r = New-Row $_ ("SPN on user account (Kerberoastable): " + (($_.servicePrincipalName | Select-Object -First 2) -join ', '))
        if ($r.Privileged) { $r.Finding = "PRIVILEGED " + $r.Finding }
        $r })

Add-Finding 'weak_crypto' ($enabledUsers | Where-Object { ($_.userAccountControl -band $UF_ENCRYPTED_TEXT_PWD_ALLOWED) -or
                                                         ($_.userAccountControl -band $UF_USE_DES_KEY_ONLY) } |
    ForEach-Object { New-Row $_ 'Reversible encryption or DES-only Kerberos' })

Add-Finding 'privileged_accounts' ($users | Where-Object { $privMembers.ContainsKey($_.SamAccountName) } | ForEach-Object {
    $issues = @()
    if (-not $_.Enabled) { $issues += 'disabled but still in privileged group' }
    $l = ConvertFrom-LLT $_.LastLogonTimestamp
    if ($l -and $l -lt $staleCut) { $issues += "stale ($StaleDays+ days)" }
    if ($_.PasswordLastSet -and $_.PasswordLastSet -lt $pwdCut) { $issues += "password > $PasswordAgeDays days" }
    if ($_.userAccountControl -band $UF_DONT_EXPIRE_PASSWD) { $issues += 'password never expires' }
    if ($_.servicePrincipalName) { $issues += 'has SPN' }
    New-Row $_ $(if ($issues) { $issues -join '; ' } else { 'member of privileged group' }) })

Add-Finding 'admincount_orphans' ($users | Where-Object { $_.adminCount -eq 1 -and -not $privMembers.ContainsKey($_.SamAccountName) -and
                                                         $_.SamAccountName -ne 'krbtgt' } |
    ForEach-Object { New-Row $_ 'adminCount=1 but no longer privileged: ACL inheritance still disabled (clear adminCount, re-enable inheritance)' })

Add-Finding 'stale_computers' ($computers | Where-Object { $_.Enabled } | Where-Object {
    $l = ConvertFrom-LLT $_.LastLogonTimestamp; (-not $l) -or $l -lt $staleCut } | ForEach-Object {
    $l = ConvertFrom-LLT $_.LastLogonTimestamp
    [pscustomobject]@{ Account = $_.Name; Enabled = $_.Enabled; LastLogon = if ($l) { $l.ToString('yyyy-MM-dd') } else { 'never' }
                       OS = $_.OperatingSystem; Finding = "No logon in $StaleDays+ days"; DN = $_.DistinguishedName } })

Add-Finding 'unconstrained_delegation' ($computers | Where-Object { ($_.userAccountControl -band $UF_TRUSTED_FOR_DELEGATION) -and $_.PrimaryGroupID -ne 516 } |
    ForEach-Object { [pscustomobject]@{ Account = $_.Name; OS = $_.OperatingSystem
                                        Finding = 'Unconstrained delegation on a non-DC (TGT theft risk)'; DN = $_.DistinguishedName } })

$eol = $computers | Where-Object { $_.Enabled -and $_.OperatingSystem -match 'Windows (XP|Vista|7|8 |8\.1|Server 2003|Server 2008|Server 2012)' }
Add-Finding 'end_of_life_os' ($eol | ForEach-Object { [pscustomobject]@{ Account = $_.Name; OS = $_.OperatingSystem; Finding = 'Unsupported OS'; DN = $_.DistinguishedName } })

$krbtgt = Get-ADUser krbtgt -Properties PasswordLastSet @common
$krbAge = ($now - $krbtgt.PasswordLastSet).Days

# ---------------------------------------------------------------- output
foreach ($k in $findings.Keys) {
    if ($findings[$k].Count) { $findings[$k] | Export-Csv (Join-Path $OutputDir "$k.csv") -NoTypeInformation -Encoding UTF8 }
}

$severity = @{ password_not_required = 'High'; asrep_roastable = 'High'; kerberoastable = 'High'; weak_crypto = 'High'
               unconstrained_delegation = 'High'; privileged_accounts = 'Review'; admincount_orphans = 'Medium'
               stale_users = 'Medium'; stale_computers = 'Low'; password_never_expires = 'Medium'; old_passwords = 'Medium'
               end_of_life_os = 'High' }
$summary = foreach ($k in $findings.Keys) {
    [pscustomobject]@{ Finding = $k; Severity = $severity[$k]; Count = $findings[$k].Count; File = if ($findings[$k].Count) { "$k.csv" } else { '' } }
}
$summary += [pscustomobject]@{ Finding = 'krbtgt_password_age_days'; Severity = $(if ($krbAge -gt 180) { 'High' } else { 'OK' }); Count = $krbAge; File = '' }

$summary | Format-Table -AutoSize
$enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
$rows = ($summary | ForEach-Object { "<tr><td>$(& $enc $_.Finding)</td><td>$($_.Severity)</td><td>$($_.Count)</td><td>$($_.File)</td></tr>" }) -join "`n"
@"
<!doctype html><html><head><meta charset="utf-8"><title>AD hygiene $($domain.DNSRoot)</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:6px 10px}th{background:#f3f3f3}</style>
</head><body><h2>AD account hygiene: $($domain.DNSRoot)</h2>
<p>$(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $($users.Count) users, $($computers.Count) computers &middot; stale = $StaleDays days, password age = $PasswordAgeDays days</p>
<table><tr><th>Finding</th><th>Severity</th><th>Count</th><th>Detail</th></tr>
$rows
</table>
<p>krbtgt password last set $($krbtgt.PasswordLastSet.ToString('yyyy-MM-dd')) ($krbAge days). Rotate twice, with replication time in between, at least every 180 days.</p>
</body></html>
"@ | Set-Content (Join-Path $OutputDir 'summary.html') -Encoding UTF8

Write-Host "`nReports written to $OutputDir"
