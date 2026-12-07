# Microsoft Entra Passkey and Phone Authentication Reports

PowerShell scripts for inventorying passkeys and phone authentication methods
registered in a Microsoft Entra tenant.

`Get-TenantPasskeyReport.ps1` enumerates enabled users, queries their
authentication methods through Microsoft Graph, and maps AAGUID values to
human-readable passkey provider names. Results are displayed in the console
and can optionally be exported to CSV.

`MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1` inventories mobile
and alternate-mobile phone methods, registration preferences, and alternative
authentication methods. It supports a tenant-wide report or a bounded sample,
and exports separate inventory and failure CSVs when problems occur.

## Scripts

### Get-TenantPasskeyReport.ps1

- Enumerates users with `accountEnabled eq true`.
- Retrieves FIDO2 methods in Microsoft Graph `$batch` requests.
- Associates each passkey with its user.
- Resolves provider names from the FIDO Alliance Metadata Service and a
  community AAGUID list.
- Displays progress and warnings for users or AAGUID lookups that fail.
- Offers CSV export to the current directory.

### MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1

- Enumerates enabled Member users, or enabled Guest users when `-IncludeGuests`
  is specified.
- Retrieves mobile, alternate-mobile, and office phone methods through
  Microsoft Graph. Office methods are excluded from the inventory.
- Joins user registration details by object ID to report system and
  user-preferred MFA methods and registered alternative methods.
- Records Graph and SDK failures in a separate CSV instead of silently
  omitting failed queries.
- Marks complete tenant reports, partial reports, and `-MaxUsers` samples so
  exports are not mistaken for complete removal input.
- Prompts for CSV export and does not change authentication methods.

Phone numbers are not copied from successful Graph method responses.

### Get-FidoMdsAaguidList.ps1

A reusable PowerShell function that loads and merges two public AAGUID
sources:

1. The signed FIDO Alliance Metadata Service MDS3 BLOB.
2. The
   [passkey-authenticator-aaguids](https://github.com/passkeydeveloper/passkey-authenticator-aaguids)
   community list.

MDS entries take precedence when an AAGUID exists in both sources. The merged
data is cached locally in `mds3-aaguids.json`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 for the passkey scripts
- PowerShell 7 or later for `MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1`
- [Microsoft Graph PowerShell SDK](https://www.microsoft.com/powershell/microsoftgraph/)
- Internet access for Graph and public AAGUID metadata
- An account with permission to read tenant users and authentication methods

Install the passkey modules:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Install the modules used by the phone report:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module Microsoft.Graph.Users -Scope CurrentUser
Install-Module Microsoft.Graph.Reports -Scope CurrentUser
Install-Module Microsoft.Graph.Beta.Identity.SignIns -Scope CurrentUser
```

The passkey report requires the following delegated Microsoft Graph permissions:

- `User.Read.All`
- `UserAuthenticationMethod.Read.All`

The phone report requires:

- `User.Read.All`
- `UserAuthMethod-Phone.Read.All`
- `AuditLog.Read.All`

When an existing delegated session has missing phone-report permissions, the
script stops and asks you to reconnect explicitly; it does not change the
current session.

The passkey and phone method scripts use Microsoft Graph beta endpoints.
Tenant-wide phone reporting also depends on Microsoft Graph reporting
capabilities and the appropriate Entra directory roles or licenses.

## Usage

Clone or download this repository, open PowerShell in the repository directory,
and run the passkey report:

```powershell
.\Get-TenantPasskeyReport.ps1
```

When no valid Graph context exists, the script prompts for sign-in and requests
the required scopes. If it detects an existing delegated session with missing
scopes, it starts a new connection with the required permissions.

At the end of the run, enter `Y` when prompted to export the report as:

```text
Passkey-Report-yyyyMMdd-HHmmss.csv
```

Example Graph sign-in:

```powershell
Connect-MgGraph `
  -Scopes "User.Read.All","UserAuthenticationMethod.Read.All" `
  -NoWelcome
.\Get-TenantPasskeyReport.ps1
```

Run the phone report for all enabled Member users:

```powershell
.\MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1
```

Include enabled Guest users:

```powershell
.\MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1 -IncludeGuests
```

Limit the phone report to a sample of the first matching users returned by
Graph:

```powershell
.\MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1 -MaxUsers 50
```

Sample exports are named `*-SAMPLE-*` and set `InventoryComplete` to `False`.
Graph's default ordering is not a stable sampling order.

Example phone-report sign-in:

```powershell
Connect-MgGraph `
  -Scopes "User.Read.All","UserAuthMethod-Phone.Read.All","AuditLog.Read.All" `
  -NoWelcome
.\MobilePhone\Get-TenantPhoneAuthenticationMethodReport.ps1
```

## Passkey report columns

| Column | Description |
|---|---|
| `UserPrincipalName` | Sign-in name of the passkey owner |
| `DisplayName` | User display name |
| `ObjectID` | Microsoft Entra object ID |
| `AAGUID` | Lowercase authenticator AAGUID |
| `PasskeyFriendlyName` | Provider or model name |
| `PasskeyType` | `Device-bound`, `Synced`, or `Unknown` |

Users without passkeys are omitted. AAGUID names not found in either public
source fall back to the model reported by Microsoft Graph, or `Unknown`.

## Phone report columns

The phone inventory is one row per mobile or alternate-mobile method.
`PhoneType` is `mobile` or `alternateMobile`; office methods are omitted.

| Column | Description |
|---|---|
| `UserPrincipalName` | Sign-in name of the method owner |
| `DisplayName` | User display name |
| `ObjectID` | Microsoft Entra object ID |
| `UserType` | Graph user type, such as `Member` or `Guest` |
| `PhoneMethodId` | Microsoft Graph phone-method ID |
| `PhoneType` | `mobile` or `alternateMobile` |
| `lastUsedDateTime` | Last-used timestamp from Graph beta, or blank if unknown |
| `HasAlternateMobile` | Whether the user also has an alternate-mobile method |
| `MustRemoveAlternateFirst` | Advisory flag for a mobile row when an alternate-mobile method exists |
| `HasAlternativeAuthenticationMethod` | `True`, `False`, or blank when registration data is unknown |
| `AlternativeAuthenticationMethods` | Distinct registered non-phone alternatives, separated by semicolons |
| `SystemPreferredAuthenticationMethods` | Reported system-preferred methods, separated by semicolons |
| `UserPreferredMethodForSecondaryAuthentication` | Reported user preference |
| `InventoryComplete` | `True` only for an unsampled inventory with no failures |
| `ReportGeneratedAtUtc` | UTC inventory generation timestamp |

Phone preferences and alternative-method data come from the Microsoft Graph
authentication-method registration report. Unknown or missing data is marked
as `Unknown` or blank and creates a failure record. A registration preference
does not prove that policy permits the method or that it works.

The phone report exports a separate failure CSV containing
`TenantId`, `UserPrincipalName`, `ObjectID`, `HttpStatus`, `ErrorCode`,
`ErrorMessage`, and `ReportGeneratedAtUtc` whenever Graph or SDK operations
fail. Failure and partial-report CSVs are generated for diagnostics and must
not be used as complete removal input.

| Parameter | Default | Purpose |
|---|---|---|
| `-IncludeGuests` | False | Include enabled Guest users in addition to Members |
| `-MaxUsers` | None | Limit the run to the first matching users; creates a sample report |

## AAGUID lookup

Dot-source the lookup script to load `Get-FidoMdsAaguidList`:

```powershell
. .\Get-FidoMdsAaguidList.ps1

# Display all merged entries
Get-FidoMdsAaguidList | Format-Table AAGUID, Description, Source, CertificationStatus

# Build a case-insensitive lookup table
$Lookup = Get-FidoMdsAaguidList -AsHashtable
$Lookup['fbfc3007-154e-4ecc-8c0b-6e020557d7bd'].Description

# Return signed MDS entries only
Get-FidoMdsAaguidList -ExcludeCommunity
```

The lookup validates the MDS JWT signature and certificate chain by default.
Use `-SkipSignatureValidation` only for a trusted local test scenario.

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-CachePath` | `mds3-aaguids.json` in the script directory | Merged cache location |
| `-JwtPath` | None | Parse a local MDS3 JWT instead of downloading it |
| `-Force` | False | Refresh both AAGUID sources |
| `-AsHashtable` | False | Return a case-insensitive hashtable keyed by AAGUID |
| `-ExcludeCommunity` | False | Return MDS entries only |
| `-CommunityMaxAgeDays` | `7` | Maximum community-list cache age |
| `-SkipSignatureValidation` | False | Skip MDS JWT validation |

The MDS cache refreshes after its `nextUpdate` date, normally about once per
month. The community cache refreshes after seven days. Failed source downloads
fall back to previously cached entries when available.

## Security and privacy

- The scripts do not send tenant user or authentication-method data to FIDO services.
- Microsoft Graph receives only authentication method queries.
- Public AAGUID sources receive no tenant data.
- Reports can contain names and object IDs; protect exported CSV files
  appropriately.
- The phone report does not export phone numbers from successful method
  responses, but Graph error messages in failure CSVs can contain sensitive
  information.
- No authentication methods are added, changed, or removed by these scripts.
- Partial and sample phone reports are not authoritative removal input.
- The community list is unsigned and should not be used by itself for
  authentication decisions. Use MDS-only results for signed metadata and
  allow-list trust decisions.

## Troubleshooting

**`Connect-MgGraph` or Graph SDK commands are unavailable**

Install and import the authentication module:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Import-Module Microsoft.Graph.Authentication
```

**An MDS or community source cannot be downloaded**

The scripts warn and continue with cached data where possible. Delete the cache
and run again to rebuild it if stale or malformed cache data is suspected:

```powershell
Remove-Item .\mds3-aaguids.json -ErrorAction SilentlyContinue
```

**The report shows many HTTP failures**

Verify the account's Graph permissions and tenant policy. Failed batch requests
are reported individually and do not stop the remaining batches.

**The phone report says existing Graph access is missing**

Reconnect explicitly with the required delegated scopes:

```powershell
Connect-MgGraph `
  -Scopes "User.Read.All","UserAuthMethod-Phone.Read.All","AuditLog.Read.All" `
  -NoWelcome
```

App-only sessions are not changed or disconnected by the script. For
delegated sessions, directory role requirements for phone-method and
registration-report access still apply separately from OAuth scopes.
