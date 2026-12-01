# Microsoft Entra Passkey Report

PowerShell scripts for discovering FIDO2 passkeys registered in a Microsoft
Entra tenant and producing an inventory of passkeys and their owners.

`Get-TenantPasskeyReport.ps1` enumerates enabled users, queries their
authentication methods through Microsoft Graph, and maps AAGUID values to
human-readable passkey provider names. Results are displayed in the console
and can optionally be exported to CSV.

## Scripts

### Get-TenantPasskeyReport.ps1

- Enumerates users with `accountEnabled eq true`.
- Retrieves FIDO2 methods in Microsoft Graph `$batch` requests.
- Associates each passkey with its user.
- Resolves provider names from the FIDO Alliance Metadata Service and a
  community AAGUID list.
- Displays progress and warnings for users or AAGUID lookups that fail.
- Offers CSV export to the current directory.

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

- Windows PowerShell 5.1 or PowerShell 7
- [Microsoft Graph PowerShell SDK](https://www.microsoft.com/powershell/microsoftgraph/)
- Internet access for Graph and public AAGUID metadata
- An account with permission to read tenant users and authentication methods

Install the Graph SDK module:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

The report requires the following delegated Microsoft Graph permissions:

- `User.Read.All`
- `UserAuthenticationMethod.Read.All`

The scripts use Microsoft Graph beta endpoints.

## Usage

Clone or download this repository, open PowerShell in the repository directory,
and run:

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

## Report columns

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

- The scripts do not send tenant user or passkey data to FIDO services.
- Microsoft Graph receives only authentication method queries.
- Public AAGUID sources receive no tenant data.
- The report can contain names and object IDs; protect exported CSV files
  appropriately.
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
