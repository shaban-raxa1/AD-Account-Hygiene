# ad-account-hygiene

A read-only Active Directory report that finds the stale, risky and over-privileged accounts attackers look for first, with one CSV per finding and an HTML summary.

Most AD compromises don't need a zero-day. They use an old service account with an SPN and a 2015 password, a disabled admin that's still in Domain Admins, an account with pre-auth turned off, or a forgotten server with unconstrained delegation. All of that can be found with one LDAP read, so this script reads it regularly and turns it into a cleanup list.

## Findings

| Finding | Why it matters | Severity |
|---|---|---|
| `password_not_required` | PASSWD_NOTREQD: the account may have an empty password | High |
| `asrep_roastable` | Pre-auth disabled: offline password cracking without credentials | High |
| `kerberoastable` | SPN on a user account: offline cracking of the service password (flagged if privileged) | High |
| `weak_crypto` | Reversible encryption or DES-only Kerberos | High |
| `unconstrained_delegation` | Non-DC computers that cache users' TGTs | High |
| `end_of_life_os` | Unsupported Windows still joined and active | High |
| `privileged_accounts` | Recursive members of Domain/Enterprise/Schema Admins, Administrators, operators, DnsAdmins, GPO creators, with their issues (disabled, stale, old password, SPN) | Review |
| `admincount_orphans` | adminCount=1 left behind after leaving a privileged group (ACL inheritance still off) | Medium |
| `stale_users` | Enabled, no logon in N days | Medium |
| `password_never_expires` / `old_passwords` | Long-lived credentials | Medium |
| `stale_computers` | Enabled computer objects not seen in N days | Low |
| krbtgt password age | Over 180 days means old golden tickets stay valid | High |

## Usage

```powershell
# any domain-joined machine with RSAT AD tools; a normal domain user can read all of this
.\Get-ADHygieneReport.ps1
.\Get-ADHygieneReport.ps1 -StaleDays 60 -PasswordAgeDays 180
.\Get-ADHygieneReport.ps1 -Server dc01.example.internal -OutputDir \\fileserver\reports$\ad
```

Output in `ad-hygiene-YYYYMMDD\`: `summary.html` and one CSV per non-empty finding.

## Notes

- `LastLogonTimestamp` replicates with up to ~14 days of lag. That's fine for 60–90 day staleness, but not for "logged on yesterday".
- The script is read-only. Disable stale accounts first, then delete them after a waiting period (30–90 days) in case something breaks.
- Managed service accounts (gMSA) are the fix for most Kerberoastable service accounts.
- Run it monthly and keep the CSVs. The trend over time is the evidence auditors look for.

## Requirements

Windows PowerShell 5.1 with the ActiveDirectory module (RSAT), read access to the domain.

## License

MIT
