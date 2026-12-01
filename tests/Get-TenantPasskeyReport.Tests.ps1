$ErrorActionPreference = 'Stop'
$TestDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ("PasskeyReportTests-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $TestDirectory | Out-Null
Copy-Item (Join-Path $PSScriptRoot '../Get-TenantPasskeyReport.ps1') $TestDirectory
Set-Content (Join-Path $TestDirectory 'Get-FidoMdsAaguidList.ps1') 'function Get-FidoMdsAaguidList { param([switch]$AsHashtable) return @{} }'

function Get-MgContext { return @{ Scopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All') } }
function Write-Progress { param($Activity, $Status, $PercentComplete, [switch]$Completed) }
function Start-Sleep { param($Seconds) $global:TestState.Delays.Add($Seconds) }
function Read-Host { param($Prompt) return 'Y' }
function Invoke-MgGraphRequest {
    param($Uri, $Method, $ContentType, $Body)
    if ($Uri -notlike '*$batch') {
        return @{ value = $global:TestState.Users }
    }
    $Requests = (ConvertFrom-Json $Body).requests
    $global:TestState.Batches.Add(@($Requests))
    return @{ responses = @(& $global:TestState.Respond $Requests $global:TestState.Batches.Count) }
}
function Assert($Condition, $Message) {
    if (-not $Condition) { throw $Message }
}
function Run-Report($Users, $Respond) {
    Get-ChildItem -Path $TestDirectory -Filter 'Passkey-Report-*.csv' | Remove-Item
    $global:TestState = @{
        Users = $Users
        Respond = $Respond
        Batches = [System.Collections.Generic.List[object]]::new()
        Delays = [System.Collections.Generic.List[int]]::new()
    }
    return (& (Join-Path $TestDirectory 'Get-TenantPasskeyReport.ps1') *>&1 | Out-String)
}

$Users = @(
    @{ id = 'a'; userPrincipalName = 'a@example.com'; displayName = 'A' }
    @{ id = 'b'; userPrincipalName = 'b@example.com'; displayName = 'B' }
    @{ id = 'c'; userPrincipalName = 'c@example.com'; displayName = 'C' }
)
$Passkey = @{ aaGuid = 'ABC'; model = 'Key'; passkeyType = 'deviceBound' }

Push-Location $TestDirectory
try {
    $Output = Run-Report $Users {
        param($Requests, $Attempt)
        foreach ($Request in $Requests) {
            if ($Attempt -eq 1 -and $Request.Id -eq '2') {
                @{ id = $Request.Id; status = 429; headers = @{ 'Retry-After' = '2' } }
            } elseif ($Attempt -eq 1 -and $Request.Id -eq '3') {
                @{ id = $Request.Id; status = 429; headers = @{ 'retry-after' = '4' } }
            } else {
                @{ id = $Request.Id; status = 200; body = @{ value = @($Passkey) } }
            }
        }
    }
    Assert ($global:TestState.Batches.Count -eq 2) 'Expected one retry batch.'
    Assert (($global:TestState.Batches[1].Id -join ',') -eq '2,3') 'Only throttled requests should be retried.'
    Assert ($global:TestState.Delays[0] -eq 4) 'The retry must wait for the longest Retry-After.'
    Assert ($Output -notmatch 'INCOMPLETE inventory') 'Recovered throttling must not mark the inventory incomplete.'
    $Csv = @(Get-ChildItem -Filter 'Passkey-Report-*.csv')
    Assert ($Csv.Count -eq 1 -and $Csv[0].Name -notmatch 'Incomplete') 'Expected a complete CSV.'
    Assert (@(Import-Csv $Csv[0].FullName).Count -eq 3) 'Expected one passkey per user without duplicates.'

    $Output = Run-Report @($Users[0]) {
        param($Requests, $Attempt)
        if ($Attempt -eq 1) {
            @{ id = '1'; status = 429; headers = @{ 'Retry-After' = [DateTimeOffset]::UtcNow.AddSeconds(120).ToString('R') } }
        } else {
            @{ id = '1'; status = 200; body = @{ value = @() } }
        }
    }
    Assert ($global:TestState.Delays[0] -ge 118 -and $global:TestState.Delays[0] -le 120) 'An HTTP-date Retry-After must be honored.'
    Assert ($Output -notmatch 'INCOMPLETE inventory') 'A successful retry after an HTTP date must not be marked incomplete.'

    $Output = Run-Report $Users {
        param($Requests, $Attempt)
        foreach ($Request in $Requests) {
            if ($Request.Id -eq '1') {
                @{ id = $Request.Id; status = 200; body = @{ value = @($Passkey) } }
            } elseif ($Request.Id -eq '2') {
                @{ id = $Request.Id; status = 429; headers = @{} }
            } else {
                @{ id = $Request.Id; status = 403 }
            }
        }
    }
    Assert ($global:TestState.Batches.Count -eq 4) 'Throttled requests must stop after three retries.'
    Assert (($global:TestState.Delays -join ',') -eq '1,2,4') 'Missing Retry-After should use bounded exponential backoff.'
    Assert ($Output -match 'INCOMPLETE inventory: failed to retrieve passkeys for 2 of 3') 'Exhausted and non-throttled failures must be counted.'
    Assert (@(Get-ChildItem -Filter 'Passkey-Report-Incomplete-*.csv').Count -eq 1) 'Partial CSV must be labeled incomplete.'

    $Output = Run-Report @($Users[0]) { param($Requests, $Attempt) @{ id = '1'; status = 429; headers = @{} } }
    Assert ($Output -match 'inventory is incomplete' -and $Output -notmatch 'No registered passkeys found in the tenant') 'All failed requests must not be reported as a successful empty inventory.'
    Assert (@(Get-ChildItem -Filter 'Passkey-Report-*.csv').Count -eq 0) 'No CSV should be exported when no passkeys were found.'

    $Output = Run-Report @($Users[0]) { param($Requests, $Attempt) @{ id = '1'; status = 200; body = @{ value = @() } } }
    Assert ($Output -match 'No registered passkeys found in the tenant' -and $Output -notmatch 'INCOMPLETE inventory') 'A successful empty inventory must remain distinguishable.'

    $Output = Run-Report @($Users[0]) { param($Requests, $Attempt) }
    Assert ($Output -match 'INCOMPLETE inventory' -and $Output -match 'No FIDO2 methods response was returned') 'A missing batch response must be recorded as a failure.'

    $ManyUsers = @(1..21 | ForEach-Object { @{ id = "u$_"; userPrincipalName = "u$_@example.com"; displayName = "U$_" } })
    $Output = Run-Report $ManyUsers {
        param($Requests, $Attempt)
        foreach ($Request in $Requests) {
            @{ id = $Request.Id; status = 200; body = @{ value = @($Passkey) } }
        }
    }
    Assert ($global:TestState.Batches.Count -eq 2 -and $global:TestState.Batches[1].Count -eq 1) 'A single-user final batch must be processed.'
    $Csv = @(Get-ChildItem -Filter 'Passkey-Report-*.csv')
    Assert (@(Import-Csv $Csv[0].FullName).Count -eq 21) 'All users across multiple batches must appear in the report.'

    Write-Host 'All passkey report tests passed.'
} finally {
    Pop-Location
    Remove-Item -LiteralPath $TestDirectory -Recurse -Force
    Remove-Variable TestState -Scope Global -ErrorAction SilentlyContinue
}
