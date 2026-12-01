<#
.SYNOPSIS
    Reports all passkeys (FIDO2) registered in the tenant, one row per passkey, exported to CSV.

.DESCRIPTION
    Combines the logic of 'Get existing FIDO2 AAGUIDS in a tenant.ps1' and Fabian Bader's
    Get-PasskeyDeviceBoundAAGUID (https://cloudbrothers.info/passkeyPreview):

    1. Enumerates enabled tenant users (accountEnabled eq true) with pagination. Disabled
       users are excluded to keep run time manageable in large tenants.
    2. Retrieves each user's FIDO2 methods using Graph $batch requests (20 per batch),
       keeping the association between each passkey and its owner. Progress displays
       the percentage and number of users processed. Throttled requests are retried
       up to three times, respecting Retry-After. Unresolved failures are reported and
       any partial CSV is labeled incomplete.
    3. After collecting Entra data, resolves each AAGUID's friendly name using
       Get-FidoMdsAaguidList (Get-FidoMdsAaguidList.ps1 in this folder). It merges the
       signature-validated FIDO Alliance MDS BLOB (https://mds3.fidoalliance.org/) with the
       community passkey provider list (passkeydeveloper/passkey-authenticator-aaguids),
       which names synced providers such as Apple Passwords and Google Password Manager,
       and caches the result in mds3-aaguids.json. AAGUIDs in neither list use the Model
       reported by Graph (e.g., Microsoft Authenticator), or 'Unknown' when no model is
       available, with a warning.

    AAGUID lookup is best-effort: download or parsing errors produce a warning, but the
    report can still be exported using Graph's Model or 'Unknown' for friendly names.
    Only public lists are downloaded; no tenant data is sent to either source.

    Output columns: UserPrincipalName, DisplayName, ObjectID, AAGUID, PasskeyFriendlyName,
    PasskeyType ('Device-bound' or 'Synced'). Users without a passkey are not included.

    Required Graph scopes: User.Read.All, UserAuthenticationMethod.Read.All

.EXAMPLE
    Connect-MgGraph -Scopes "User.Read.All","UserAuthenticationMethod.Read.All" -NoWelcome
    .\Get-TenantPasskeyReport.ps1
#>
[CmdletBinding()]
param ()

#region Connect to Microsoft Graph
$RequiredScopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All')
$Context = Get-MgContext
if (-not $Context) {
    Connect-MgGraph -Scopes $RequiredScopes -NoWelcome -ErrorAction Stop
 } elseif ($Context.AuthType -eq 'Delegated') {
     $MissingScopes = @($RequiredScopes | Where-Object { $_ -notin $Context.Scopes })
     if ($MissingScopes.Count -gt 0) {
         Connect-MgGraph -TenantId $Context.TenantId -Scopes $RequiredScopes -NoWelcome -ErrorAction Stop
     }
}
#endregion

#region Enumerate enabled users
$PasskeyUsers = [System.Collections.Generic.List[System.Object]]::new()
$NextUri = "https://graph.microsoft.com/beta/users?`$filter=accountEnabled eq true&`$select=id,userPrincipalName,displayName&`$top=999"
try {
    do {
        Write-Progress "Enumerating enabled users" -Status "$($PasskeyUsers.Count) users retrieved; total not yet known" -PercentComplete -1
        $Result = Invoke-MgGraphRequest -Uri $NextUri -Verbose:$false
        $NextUri = $Result['@odata.nextLink']
        $Result['value'] | ForEach-Object {
            $PasskeyUsers.Add([PSCustomObject]@{
                    Id                = $_.id
                    UserPrincipalName = $_.userPrincipalName
                    DisplayName       = $_.displayName
                })
        }
    } while (-not [string]::IsNullOrWhiteSpace($NextUri))
} catch {
    throw "Failed to enumerate users. Error: $_"
}
Write-Progress "Enumerating enabled users" -Completed

Write-Host "Found $($PasskeyUsers.Count) user(s) to check for registered passkeys."
#endregion

#region Retrieve FIDO2 methods per user via Graph $batch (keeps user <-> passkey association)
$Report = [System.Collections.Generic.List[System.Object]]::new()
$FailedUsers = [System.Collections.Generic.List[System.Object]]::new()
$MgBatchSize = 20
$MaxRetries = 3

if ($PasskeyUsers.Count -gt 0) {
    Write-Progress "Getting passkey details for enumerated users" -Status "0% (0 of $($PasskeyUsers.Count) users queried)" -PercentComplete 0
}
for ($i = 0; $i -lt $PasskeyUsers.Count; $i += $MgBatchSize) {
    $LastItem = [math]::Min($i + $MgBatchSize - 1, $PasskeyUsers.Count - 1)
    $Batch = $PasskeyUsers[$i..$LastItem]

    # Map batch request ids back to users so each passkey keeps its owner
    $RequestMap = @{}
    $id = 0
    $Requests = foreach ($User in $Batch) {
        $id++
        $RequestMap["$id"] = $User
        [PSCustomObject]@{
            'Id'     = "$id"
            'Method' = 'GET'
            'Url'    = "/users/$($User.Id)/authentication/fido2Methods"
        }
    }

    for ($Attempt = 0; $Requests.Count -gt 0; $Attempt++) {
        $PendingMap = @{}
        foreach ($Request in $Requests) {
            $PendingMap[$Request.Id] = $Request
        }
        $RequestParams = @{
            'Method'      = 'Post'
            'Uri'         = 'https://graph.microsoft.com/beta/$batch'
            'ContentType' = 'application/json'
            'Body'        = @{ 'requests' = @($Requests) } | ConvertTo-Json -Depth 5
        }

        try {
            $Result = Invoke-MgGraphRequest @RequestParams -Verbose:$false -ErrorAction Stop
        } catch {
            throw "Batch request for FIDO2 methods failed. Error: $_"
        }

        $RetryRequests = [System.Collections.Generic.List[System.Object]]::new()
        $RetryDelay = 0
        foreach ($Response in $Result.responses) {
            $ResponseId = "$($Response.id)"
            if (-not $PendingMap.ContainsKey($ResponseId)) {
                throw "Batch response contained an unexpected or duplicate request ID '$ResponseId'."
            }
            $Request = $PendingMap[$ResponseId]
            $PendingMap.Remove($ResponseId)
            $User = $RequestMap[$ResponseId]

            if ($Response.status -eq 429 -and $Attempt -lt $MaxRetries) {
                $Delay = [int][math]::Pow(2, $Attempt)
                $RetryAfter = "$($Response.headers.'Retry-After')"
                $Seconds = 0
                $RetryDate = [DateTimeOffset]::MinValue
                if ([int]::TryParse($RetryAfter, [ref]$Seconds) -and $Seconds -ge 0) {
                    $Delay = $Seconds
                } elseif ([DateTimeOffset]::TryParse($RetryAfter, [ref]$RetryDate)) {
                    $Delay = [int][math]::Min([int]::MaxValue, [math]::Max(0, [math]::Ceiling(($RetryDate - [DateTimeOffset]::UtcNow).TotalSeconds)))
                }
                $RetryDelay = [math]::Max($RetryDelay, $Delay)
                $RetryRequests.Add($Request)
                continue
            }
            if ($Response.status -ne 200) {
                $FailedUsers.Add($User)
                Write-Warning "Failed to get FIDO2 methods for $($User.UserPrincipalName) (HTTP $($Response.status))."
                continue
            }
            foreach ($Fido in $Response.body.value) {
                $AAGUID = "$($Fido.aaGuid)".ToLowerInvariant()

                $FriendlyName = if (-not [string]::IsNullOrWhiteSpace($Fido.model)) {
                    $Fido.model
                } else {
                    'Unknown'
                }

                $PasskeyType = switch ("$($Fido.passkeyType)") {
                    'deviceBound' { 'Device-bound' }
                    'synced' { 'Synced' }
                    default { 'Unknown' }
                }

                $Report.Add([PSCustomObject]@{
                        UserPrincipalName   = $User.UserPrincipalName
                        DisplayName         = $User.DisplayName
                        ObjectID            = $User.Id
                        AAGUID              = $AAGUID
                        PasskeyFriendlyName = $FriendlyName
                        PasskeyType         = $PasskeyType
                    })
            }
        }
        foreach ($MissingId in $PendingMap.Keys) {
            $User = $RequestMap[$MissingId]
            $FailedUsers.Add($User)
            Write-Warning "No FIDO2 methods response was returned for $($User.UserPrincipalName)."
        }

        $Requests = $RetryRequests.ToArray()
        if ($Requests.Count -gt 0) {
            Write-Warning "Retrying $($Requests.Count) throttled request(s) after $RetryDelay second(s) (retry $($Attempt + 1) of $MaxRetries)."
            Start-Sleep -Seconds $RetryDelay
        }
    }
    $ProcessedUsers = $LastItem + 1
    $PercentComplete = [int][math]::Floor($ProcessedUsers * 100.0 / $PasskeyUsers.Count)
    Write-Progress "Getting passkey details for enumerated users" -Status "$PercentComplete% ($ProcessedUsers of $($PasskeyUsers.Count) users processed; $($FailedUsers.Count) failed)" -PercentComplete $PercentComplete
}
Write-Progress "Getting passkey details for enumerated users" -Completed
#endregion

if ($FailedUsers.Count -gt 0) {
    Write-Warning "INCOMPLETE inventory: failed to retrieve passkeys for $($FailedUsers.Count) of $($PasskeyUsers.Count) user(s)."
}
if ($Report.Count -eq 0) {
    if ($FailedUsers.Count -gt 0) {
        Write-Host "No registered passkeys found among successfully queried users; the inventory is incomplete."
    } else {
        Write-Host "No registered passkeys found in the tenant."
    }
    return
}

#region Resolve friendly names from FIDO Alliance MDS and community AAGUID list
$AAGUIDLookup = @{}
try {
    . (Join-Path $PSScriptRoot 'Get-FidoMdsAaguidList.ps1')
    $AAGUIDLookup = Get-FidoMdsAaguidList -AsHashtable -ErrorAction Stop
} catch {
    $AAGUIDLookup = @{}
    Write-Warning "Failed to load AAGUID friendly names. Continuing with Graph's model where available, otherwise 'Unknown'. Error: $_"
}

$MissingAAGUIDs = [System.Collections.Generic.HashSet[string]]::new()
foreach ($Row in $Report) {
    if ($AAGUIDLookup.ContainsKey($Row.AAGUID) -and $AAGUIDLookup[$Row.AAGUID].Description) {
        $Row.PasskeyFriendlyName = $AAGUIDLookup[$Row.AAGUID].Description
    } elseif ($AAGUIDLookup.Count -gt 0 -and $MissingAAGUIDs.Add($Row.AAGUID)) {
        Write-Warning "AAGUID '$($Row.AAGUID)' is not listed in FIDO MDS or the community AAGUID list. Using Graph's model where available, otherwise 'Unknown'."
    }
}
#endregion

#region Output and export
$Report = $Report | Sort-Object UserPrincipalName, PasskeyFriendlyName
Write-Host "`nFound $($Report.Count) registered passkey(s) across $(($Report | Select-Object -Unique ObjectID).Count) user(s):`n"
$Report | Format-Table UserPrincipalName, DisplayName, AAGUID, PasskeyFriendlyName, PasskeyType -AutoSize

$ExportChoice = Read-Host "Export results to CSV? (Y/N)"
if ($ExportChoice -match '^[Yy]') {
    $Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $FileName = if ($FailedUsers.Count -gt 0) { "Passkey-Report-Incomplete-$Timestamp.csv" } else { "Passkey-Report-$Timestamp.csv" }
    $Report | Export-Csv -Path ".\$FileName" -NoTypeInformation -Encoding UTF8
    Write-Host "Exported to .\$FileName"
}
#endregion
