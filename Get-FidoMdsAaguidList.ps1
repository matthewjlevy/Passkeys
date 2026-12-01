<#
.SYNOPSIS
    Defines Get-FidoMdsAaguidList, which returns FIDO2 authenticators (AAGUIDs) from the
    FIDO Alliance Metadata Service (MDS3), supplemented by the community passkey provider
    list, with a local cache.

.DESCRIPTION
    Dot-source this file to load the function into your script or session:

        . "$PSScriptRoot\Get-FidoMdsAaguidList.ps1"

    Sources (merged; MDS wins when both list an AAGUID):

    1. FIDO Alliance MDS3 (https://mds3.fidoalliance.org/), Source = 'MDS'.
       A signed JWT (header.payload.signature), each part base64url-encoded. The payload's
       'entries' array covers FIDO2 ('aaguid'), UAF ('aaid') and U2F
       ('attestationCertificateKeyIdentifiers') authenticators; only AAGUID entries are kept.
       The signature is validated against the x5c chain (leaf must be mds.fidoalliance.org
       and chain to a trusted root). Includes certification and revocation status.

    2. Community list (passkeydeveloper/passkey-authenticator-aaguids aaguid.json),
       Source = 'Community'. Names synced/software passkey providers that are not in MDS,
       such as iCloud Keychain, Google Password Manager, Microsoft Authenticator and
       1Password. It is unsigned and name-only, so use it for display labels; use
       -ExcludeCommunity for trust decisions such as AAGUID allow lists.

    Caching (-CachePath): MDS is re-downloaded once its 'nextUpdate' date passes (typically
    monthly). The community list is refreshed after -CommunityMaxAgeDays. -Force refreshes
    both. If a download fails, previously cached entries for that source are kept with a
    warning. -SkipSignatureValidation does not write to the cache. If this option was used
    with an earlier version, delete the existing cache and rebuild it with validation enabled.
    MDS rate-limits repeated downloads (HTTP 429), so avoid -Force in loops.

    No tenant data is sent to either source; only public lists are downloaded.

.EXAMPLE
    . .\Get-FidoMdsAaguidList.ps1
    Get-FidoMdsAaguidList | Format-Table AAGUID, Description, Source, CertificationStatus -AutoSize

.EXAMPLE
    # Lookup table keyed by AAGUID (case-insensitive), for enriching Graph fido2Methods results
    $Lookup = Get-FidoMdsAaguidList -AsHashtable
    $Lookup['fbfc3007-154e-4ecc-8c0b-6e020557d7bd'].Description   # iCloud Keychain

.EXAMPLE
    # MDS-only entries (signed source) for allow-list work
    Get-FidoMdsAaguidList -ExcludeCommunity | Where-Object { -not $_.IsRevoked }

.EXAMPLE
    # Rebuild the cache, parsing a previously downloaded MDS BLOB instead of downloading it
    Get-FidoMdsAaguidList -JwtPath .\mds3.jwt -Force -Verbose
#>

function Get-FidoMdsAaguidList {
    [CmdletBinding()]
    param (
        # Location of the merged JSON cache.
        [string]$CachePath = (Join-Path $PSScriptRoot 'mds3-aaguids.json'),

        # Parse a local MDS3 JWT file instead of downloading.
        [string]$JwtPath,

        # Refresh both sources regardless of cache age.
        [switch]$Force,

        # Return a case-insensitive hashtable keyed by lowercase AAGUID.
        [switch]$AsHashtable,

        # Return only MDS entries (omit community-sourced names).
        [switch]$ExcludeCommunity,

        # Days before the cached community list is refreshed.
        [ValidateRange(0, 365)]
        [int]$CommunityMaxAgeDays = 7,

        # Skip MDS JWT signature/certificate validation (not recommended).
        [switch]$SkipSignatureValidation,

        [string]$Uri = 'https://mds3.fidoalliance.org/',

        [string]$CommunityUri = 'https://raw.githubusercontent.com/passkeydeveloper/passkey-authenticator-aaguids/main/aaguid.json'
    )

    function ConvertFrom-Base64Url ([string]$Value) {
        $Value = $Value.Replace('-', '+').Replace('_', '/')
        [System.Convert]::FromBase64String($Value.PadRight($Value.Length + ((4 - $Value.Length % 4) % 4), '='))
    }

    function New-Entry ([string]$AAGUID, [string]$Description, [string]$Source) {
        [PSCustomObject]@{
            AAGUID                 = $AAGUID.ToLowerInvariant()
            Description            = $Description
            Source                 = $Source
            AuthenticatorVersion   = $null
            CertificationStatus    = $null
            LatestStatus           = $null
            LatestStatusDate       = $null
            IsRevoked              = $false
            KeyProtection          = $null
            AttachmentHint         = $null
            TimeOfLastStatusChange = $null
        }
    }

    function Get-MdsData {
        if ($JwtPath) {
            Write-Verbose "Reading MDS JWT from '$JwtPath'."
            $Jwt = Get-Content -Path $JwtPath -Raw -ErrorAction Stop
        } else {
            Write-Verbose "Downloading MDS JWT from $Uri ..."
            $Response = Invoke-WebRequest -Uri $Uri -TimeoutSec 120 -ErrorAction Stop
            $Jwt = if ($Response.Content -is [byte[]]) {
                [System.Text.Encoding]::UTF8.GetString($Response.Content)
            } else {
                [string]$Response.Content
            }
        }

        $Parts = $Jwt.Trim().Split('.')
        if ($Parts.Count -ne 3) { throw 'The MDS data is not a three-part JWT.' }

        #region Validate signature (signed by mds.fidoalliance.org)
        $Header = [System.Text.Encoding]::UTF8.GetString((ConvertFrom-Base64Url $Parts[0])) | ConvertFrom-Json
        if (-not $SkipSignatureValidation) {
            $Certs = @($Header.x5c | ForEach-Object {
                    [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([System.Convert]::FromBase64String($_))
                })
            if ($Certs.Count -eq 0) { throw 'MDS JWT header has no x5c certificate chain.' }
            $Leaf = $Certs[0]

            if ($Leaf.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false) -ne 'mds.fidoalliance.org') {
                throw "MDS signing certificate subject is '$($Leaf.Subject)', expected mds.fidoalliance.org."
            }

            $Chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
            $Chain.ChainPolicy.RevocationMode = 'Online'
            $Chain.ChainPolicy.RevocationFlag = 'EntireChain'
            if ($Certs.Count -gt 1) { $Chain.ChainPolicy.ExtraStore.AddRange($Certs[1..($Certs.Count - 1)]) }
            if (-not $Chain.Build($Leaf)) {
                $Status = ($Chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; '
                throw "MDS signing certificate chain is not trusted: $Status"
            }

            $SignedBytes = [System.Text.Encoding]::ASCII.GetBytes("$($Parts[0]).$($Parts[1])")
            $Signature = ConvertFrom-Base64Url $Parts[2]
            $HashAlg = [System.Security.Cryptography.HashAlgorithmName]::SHA256
            $Valid = switch ($Header.alg) {
                # GetRSAPublicKey/GetECDsaPublicKey are .NET extension methods, so call them statically
                'RS256' {
                    [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Leaf).VerifyData(
                        $SignedBytes, $Signature, $HashAlg, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                }
                'ES256' {
                    [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Leaf).VerifyData(
                        $SignedBytes, $Signature, $HashAlg)
                }
                default { throw "Unsupported MDS JWT algorithm '$($Header.alg)'." }
            }
            if (-not $Valid) { throw 'MDS JWT signature is invalid.' }
            Write-Verbose 'MDS JWT signature and certificate chain validated.'
        }
        #endregion

        $Payload = [System.Text.Encoding]::UTF8.GetString((ConvertFrom-Base64Url $Parts[1])) |
            ConvertFrom-Json -Depth 100 -ErrorAction Stop

        $Entries = foreach ($Entry in $Payload.entries) {
            if ([string]::IsNullOrWhiteSpace($Entry.aaguid)) { continue }  # skip UAF (aaid) and U2F entries

            $Ms = $Entry.metadataStatement
            $Reports = @($Entry.statusReports | Sort-Object { [datetime]$_.effectiveDate } -Descending)
            $Latest = $Reports | Select-Object -First 1
            $Cert = $Reports | Where-Object { $_.status -match '^(NOT_)?FIDO_CERTIFIED' } | Select-Object -First 1

            $Item = New-Entry $Entry.aaguid $Ms.description 'MDS'
            $Item.AuthenticatorVersion = $Ms.authenticatorVersion
            $Item.CertificationStatus = $Cert.status
            $Item.LatestStatus = $Latest.status
            $Item.LatestStatusDate = $Latest.effectiveDate
            $Item.IsRevoked = [bool]($Reports.status -contains 'REVOKED')
            $Item.KeyProtection = $Ms.keyProtection -join ', '
            $Item.AttachmentHint = $Ms.attachmentHint -join ', '
            $Item.TimeOfLastStatusChange = $Entry.timeOfLastStatusChange
            $Item
        }
        if (@($Entries).Count -eq 0) { throw 'The MDS BLOB contains no AAGUID entries.' }

        [PSCustomObject]@{
            source     = if ($JwtPath) { (Resolve-Path $JwtPath).Path } else { $Uri }
            blobNumber = $Payload.no
            nextUpdate = $Payload.nextUpdate
            entries    = @($Entries)
        }
    }

    function Get-CommunityEntries {
        Write-Verbose "Downloading community AAGUID list from $CommunityUri ..."
        $Data = Invoke-RestMethod -Uri $CommunityUri -TimeoutSec 60 -ErrorAction Stop
        # Format: { "<aaguid>": { "name": "...", "icon_dark": "...", "icon_light": "..." }, ... }
        $Entries = foreach ($Property in $Data.PSObject.Properties) {
            if ($Property.Name -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' -and $Property.Value.name) {
                New-Entry $Property.Name $Property.Value.name 'Community'
            }
        }
        if (@($Entries).Count -eq 0) { throw 'The community list contains no AAGUID entries.' }
        @($Entries)
    }

    function Format-Output ($Cache) {
        $Entries = @($Cache.entries)
        if ($ExcludeCommunity) { $Entries = @($Entries | Where-Object Source -NE 'Community') }
        Write-Verbose "MDS BLOB #$($Cache.mds.blobNumber) (nextUpdate $($Cache.mds.nextUpdate)); returning $($Entries.Count) AAGUID entries."
        if ($AsHashtable) {
            $Lookup = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($Entry in $Entries) { $Lookup[$Entry.AAGUID] = $Entry }
            return $Lookup
        }
        $Entries
    }

    #region Load cache and decide what needs refreshing
    $Cache = $null
    if (Test-Path -Path $CachePath -PathType Leaf) {
        try {
            $Cache = Get-Content -Path $CachePath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop
            if (-not $Cache.entries -or -not $Cache.mds) { throw 'unrecognized cache format.' }
        } catch {
            Write-Warning "Ignoring unreadable cache '$CachePath'. Error: $_"
            $Cache = $null
        }
    }

    $RefreshMds = $Force -or -not $Cache -or [datetime]::Today -ge [datetime]$Cache.mds.nextUpdate
    $RefreshCommunity = $Force -or -not $Cache -or -not $Cache.community.retrievedUtc -or
        ([datetime]::UtcNow - [datetime]$Cache.community.retrievedUtc).TotalDays -ge $CommunityMaxAgeDays
    if ($ExcludeCommunity -and $Cache) { $RefreshCommunity = $false }

    if (-not $RefreshMds -and -not $RefreshCommunity) {
        Write-Verbose "Using cached AAGUID list '$CachePath'."
        return Format-Output $Cache
    }
    #endregion

    #region Refresh sources, falling back to cached entries per source
    $MdsInfo = $Cache.mds
    $MdsEntries = @($Cache.entries | Where-Object Source -EQ 'MDS')
    if ($RefreshMds) {
        try {
            $Mds = Get-MdsData
            $MdsInfo = [PSCustomObject]@{
                source       = $Mds.source
                blobNumber   = $Mds.blobNumber
                nextUpdate   = $Mds.nextUpdate
                retrievedUtc = [datetime]::UtcNow.ToString('o')
            }
            $MdsEntries = $Mds.entries
        } catch {
            if ($MdsEntries.Count -eq 0) { throw "Failed to load FIDO MDS. Error: $_" }
            Write-Warning "Failed to refresh FIDO MDS; using cached MDS entries. Error: $_"
        }
    }

    $CommunityInfo = $Cache.community
    $CommunityEntries = @($Cache.entries | Where-Object Source -EQ 'Community')
    if ($RefreshCommunity) {
        try {
            $CommunityEntries = Get-CommunityEntries
            $CommunityInfo = [PSCustomObject]@{
                source       = $CommunityUri
                retrievedUtc = [datetime]::UtcNow.ToString('o')
            }
        } catch {
            Write-Warning "Failed to refresh community AAGUID list; using cached community entries ($($CommunityEntries.Count)). Error: $_"
        }
    }

    # MDS takes precedence; add community entries only for AAGUIDs MDS doesn't list
    $MdsSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($MdsEntries.AAGUID), [System.StringComparer]::OrdinalIgnoreCase)
    $Merged = @($MdsEntries) + @($CommunityEntries | Where-Object { -not $MdsSet.Contains($_.AAGUID) })

    $Cache = [PSCustomObject]@{
        mds       = $MdsInfo
        community = $CommunityInfo
        entries   = @($Merged | Sort-Object Description)
    }
    #endregion

    if (-not $SkipSignatureValidation) {
        try {
            $Cache | ConvertTo-Json -Depth 5 | Set-Content -Path $CachePath -Encoding UTF8 -ErrorAction Stop
            Write-Verbose "Saved $($Cache.entries.Count) AAGUID entries ($($MdsEntries.Count) MDS) to '$CachePath'."
        } catch {
            Write-Warning "Could not write cache '$CachePath'. Error: $_"
        }
    }

    Format-Output $Cache
}
