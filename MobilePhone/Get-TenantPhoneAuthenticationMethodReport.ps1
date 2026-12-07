#Requires -Version 7.0
<#
.SYNOPSIS
    Reports mobile and alternate mobile authentication methods, one CSV row per method.

.DESCRIPTION
    Uses Get-MgUser -All to enumerate enabled users, Get-MgBetaUserAuthenticationPhoneMethod
    to retrieve their phone methods, and Get-MgReportAuthenticationMethodUserRegistrationDetail
    -All to retrieve MFA preferences and registered methods. SDK cmdlets handle pagination and
    built-in throttling retries; failures remaining after SDK retries are recorded.
    Guests are excluded unless IncludeGuests is specified. Office methods are excluded,
    but users with other authentication methods are still included.
    By default, all users in scope are enumerated. MaxUsers limits a test run to the first
    N in-scope users returned by Graph (not N phone methods or N matching users). Limited
    runs retrieve preferences individually for those users rather than loading the full
    registration report. Graph's default ordering is not a stable sampling order.

    Reuses an existing Graph connection. Connects only when there is no context, requesting
    User.Read.All, UserAuthMethod-Phone.Read.All, and AuditLog.Read.All. User.Read.All is
    needed for accountEnabled and userType. Existing broader scopes are accepted; missing
    permissions require explicitly reconnecting. App-only sessions are reused and Graph
    determines their authorization. This script never disconnects the session.

    Delegated phone-method access requires Global Reader, Authentication Administrator,
    or Privileged Authentication Administrator. Registration reporting additionally needs
    Reports Reader, Security Reader, Security Administrator, or Global Reader and the
    applicable reporting license. Protected users can require Privileged Authentication
    Administrator. OAuth permission scopes are distinct from these Entra directory roles.

    Phone queries use beta for lastUsedDateTime. Microsoft does not support beta APIs for
    production applications, and they are subject to change. User/report cmdlets use v1.0.
    A blank lastUsedDateTime means unknown usage, NOT never used.

    Preference records are joined by user object ID, not UPN. SystemPreferredAuthenticationMethods
    is semicolon-separated; UserPreferredMethodForSecondaryAuthentication is the reported
    user selection, which is not necessarily effective under system-preferred MFA.
    SDK-returned values are preserved without restricting them to a hard-coded enum list.
    Empty values returned by Graph remain empty. A missing record/property is marked Unknown,
    recorded as a failure, and makes the inventory PARTIAL. Reports can lag recent changes.

    HasAlternativeAuthenticationMethod is True/False based on MethodsRegistered in the
    same registration report. AlternativeAuthenticationMethods lists all distinct registered
    non-phone MFA/passwordless methods, using Graph's names separated by semicolons.
    Phone methods, email, password, and security questions do not count as alternatives.
    Missing/unknown registered-method data leaves the boolean blank and the list Unknown,
    records a failure, and is excluded from the confirmed no-alternative summary count.
    Registered alternatives are not proof that policy permits their use or that they work.

    HasAlternateMobile applies to all rows for a user. MustRemoveAlternateFirst is true
    only for mobile when an alternateMobile exists. These are advisory snapshots: a future
    removal script must recheck methods and remove an approved alternate before mobile.
    Default MFA phone methods cannot be deleted until the default is changed separately.
    Fixed phone method IDs cannot detect a registered number replaced since this report.

    Displays summary counts only (users in scope, users with mobile/alternate mobile
    methods, and users with query failures), not individual inventory rows. Also counts
    distinct users in the phone inventory with SMS or any voice method as their user or
    system preference (sms, voice, voiceMobile, voiceAlternateMobile, voiceOffice).
    Unknown/empty preferences are excluded. Then prompts
    "Export results to CSV? (Y/N)" and writes timestamped UTF-8 CSVs to the current
    directory. Successful rows can be exported as PARTIAL with a separate failure CSV.
    Fatal user enumeration or registration-report errors are also recorded; only a failure
    CSV is offered because no reliable inventory can be completed.
    Limited runs use SAMPLE filenames and InventoryComplete=False even if no queries fail;
    they are not complete tenant inventories or removal input.

    Inventory columns: UserPrincipalName, DisplayName, ObjectID, UserType,
    PhoneMethodId, PhoneType, lastUsedDateTime, HasAlternateMobile, MustRemoveAlternateFirst,
    HasAlternativeAuthenticationMethod, AlternativeAuthenticationMethods,
    SystemPreferredAuthenticationMethods, UserPreferredMethodForSecondaryAuthentication,
    InventoryComplete, ReportGeneratedAtUtc.

    TenantId is omitted from the inventory but retained in failure diagnostics.
    Failure columns: TenantId, UserPrincipalName, ObjectID, HttpStatus, ErrorCode,
    ErrorMessage, ReportGeneratedAtUtc. Graph error codes/messages are retained as returned,
    including permission and throttling diagnostics. Non-Graph failures use the exception
    message and PowerShell error ID. Treat failure CSVs as sensitive: server messages can
    include personal data. Phone numbers are not copied from successful method responses.
    No authentication methods are changed, and incomplete reports are not removal input.

.PARAMETER IncludeGuests
    Includes enabled Guest users in addition to enabled Members. This userType filter is
    not a full external-identity classification. Guest methods are queried in the connected
    tenant, not their home tenant.

.PARAMETER MaxUsers
    Positive maximum number of in-scope users to collect for a sample run. Omit this
    parameter to enumerate all users in scope. All matching mobile methods belonging to
    the selected users are included, so the CSV can have more or fewer rows than MaxUsers.

.EXAMPLE
    .\Get-TenantPhoneAuthenticationMethodReport.ps1

.EXAMPLE
    .\Get-TenantPhoneAuthenticationMethodReport.ps1 -MaxUsers 50
    Tests the report with only the first 50 enabled Members returned by Graph.

.EXAMPLE
    Connect-MgGraph -Scopes 'User.Read.All','UserAuthMethod-Phone.Read.All','AuditLog.Read.All' -NoWelcome
    .\Get-TenantPhoneAuthenticationMethodReport.ps1 -IncludeGuests

.NOTES
    Requires Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports,
    Microsoft.Graph.Beta.Identity.SignIns, and PowerShell 7+.
    https://learn.microsoft.com/graph/api/resources/phoneauthenticationmethod?view=graph-rest-beta
    https://learn.microsoft.com/graph/api/resources/userregistrationdetails
#>
[CmdletBinding()]
param (
    [switch]$IncludeGuests,

    [ValidateRange(1, [int]::MaxValue)]
    [int]$MaxUsers
)

$IsSample = $PSBoundParameters.ContainsKey('MaxUsers')

function Add-PhoneReportFailure {
    param (
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord]$Record,
        $User
    )

    $Exception = $Record.Exception
    $Status = $Exception.ResponseStatusCode
    if ($null -eq $Status) { $Status = $Exception.Response.StatusCode }
    if ($null -eq $Status) { $Status = $Exception.StatusCode }
    $Code = [string]$Exception.Error.Code
    if ([string]::IsNullOrWhiteSpace($Code)) { $Code = [string]$Exception.Code }
    $Message = [string]$Exception.Error.Message
    $Details = [string]$Record.ErrorDetails.Message

    # SDK versions expose either a structured error body or a formatted error string.
    if ($Details.TrimStart().StartsWith('{')) {
        try {
            $Body = ConvertFrom-Json -InputObject $Details -ErrorAction Stop
            if ($Body.error.code) { $Code = [string]$Body.error.code }
            if ($Body.error.message) { $Message = [string]$Body.error.message }
        } catch {
            Write-Warning "Could not parse Graph error JSON; retaining the original diagnostics. $($_.Exception.Message)"
        }
    }
    if ([string]::IsNullOrWhiteSpace($Code) -and $Details -match '(?m)^\s*\[([A-Za-z][A-Za-z0-9_.]*)\]\s*:') {
        $Code = $Matches[1]
    }
    if ([string]::IsNullOrWhiteSpace($Code) -and $Details -match '(?m)^\s*ErrorCode:\s*(\S+)') {
        $Code = $Matches[1]
    }
    if ($null -eq $Status -and $Details -match '(?m)^\s*Status:\s*(\d{3})') {
        $Status = [int]$Matches[1]
    }
    if ([string]::IsNullOrWhiteSpace($Code)) { $Code = $Record.FullyQualifiedErrorId }
    if ([string]::IsNullOrWhiteSpace($Message)) {
        $Message = if ([string]::IsNullOrWhiteSpace($Details)) { $Exception.Message } else { $Details }
    }
    $Failures.Add([pscustomobject]@{
            TenantId             = $TenantId
            UserPrincipalName    = $User.UserPrincipalName
            ObjectID             = $User.Id
            HttpStatus           = if ($null -ne $Status) { [int]$Status } else { $null }
            ErrorCode            = $Code
            ErrorMessage         = $Message
            ReportGeneratedAtUtc = $ReportGeneratedAtUtc
        })
    Write-Warning "Query failed for '$($User.UserPrincipalName)' [$($User.Id)]: $Code. $Message"
}

$RequiredCommands = @{
    'Get-MgContext'                                        = 'Microsoft.Graph.Authentication'
    'Connect-MgGraph'                                      = 'Microsoft.Graph.Authentication'
    'Get-MgUser'                                           = 'Microsoft.Graph.Users'
    'Get-MgReportAuthenticationMethodUserRegistrationDetail' = 'Microsoft.Graph.Reports'
    'Get-MgBetaUserAuthenticationPhoneMethod'               = 'Microsoft.Graph.Beta.Identity.SignIns'
}
foreach ($Command in $RequiredCommands.Keys) {
    if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
        throw "Required command '$Command' is unavailable. Install $($RequiredCommands[$Command]) before running this script."
    }
}
$RequiredScopes = @('User.Read.All', 'UserAuthMethod-Phone.Read.All', 'AuditLog.Read.All')
$Context = Get-MgContext -ErrorAction Stop
if (-not $Context) {
    Connect-MgGraph -Scopes $RequiredScopes -NoWelcome -ErrorAction Stop
    $Context = Get-MgContext -ErrorAction Stop
}
if (-not $Context) { throw 'No Microsoft Graph context is available after connecting.' }
if ($Context.AuthType -eq 'Delegated') {
    $UserScopes = @('User.Read.All', 'User.ReadWrite.All', 'Directory.Read.All', 'Directory.ReadWrite.All')
    $PhoneScopes = @(
        'UserAuthMethod-Phone.Read.All', 'UserAuthMethod-Phone.ReadWrite.All',
        'UserAuthenticationMethod.Read.All', 'UserAuthenticationMethod.ReadWrite.All'
    )
    $HasUserAccess = @($Context.Scopes | Where-Object { $_ -in $UserScopes }).Count -gt 0
    $HasPhoneAccess = @($Context.Scopes | Where-Object { $_ -in $PhoneScopes }).Count -gt 0
    if (-not $HasUserAccess -or -not $HasPhoneAccess -or $Context.Scopes -notcontains 'AuditLog.Read.All') {
        throw "The existing Graph connection lacks required access. Reconnect explicitly with Connect-MgGraph -Scopes 'User.Read.All','UserAuthMethod-Phone.Read.All','AuditLog.Read.All' -NoWelcome. The current connection was not changed."
    }
}
$TenantGuid = [guid]::Empty
if (-not [guid]::TryParse([string]$Context.TenantId, [ref]$TenantGuid) -or $TenantGuid -eq [guid]::Empty) {
    throw 'The Graph context does not contain a valid tenant ID.'
}
$TenantId = $TenantGuid.ToString()
$ReportGeneratedAtUtc = [datetime]::UtcNow.ToString('o')
$Report = [System.Collections.Generic.List[object]]::new()
$Failures = [System.Collections.Generic.List[object]]::new()
$FatalError = $null
$Filter = 'accountEnabled eq true'
if (-not $IncludeGuests) { $Filter += " and userType eq 'Member'" }

try {
    Write-Host 'Getting enabled users...'
    $UserQuery = @{
        Filter      = $Filter
        Property    = @('Id', 'UserPrincipalName', 'DisplayName', 'UserType', 'AccountEnabled')
        All         = $true
        ErrorAction = 'Stop'
    }
    if ($IsSample) {
        $UserQuery.Top = $MaxUsers
        $UserQuery.PageSize = [math]::Min(999, $MaxUsers)
        $Users = @(Get-MgUser @UserQuery |
                Where-Object { $_.AccountEnabled -eq $true -and ($IncludeGuests -or $_.UserType -eq 'Member') } |
                Select-Object -First $MaxUsers)
        Write-Warning "SAMPLE run: querying only the first $($Users.Count) in-scope users (requested maximum: $MaxUsers). This is not a complete tenant inventory."
    } else {
        $Users = @(Get-MgUser @UserQuery |
                Where-Object { $_.AccountEnabled -eq $true -and ($IncludeGuests -or $_.UserType -eq 'Member') })
    }
    $Preferences = @{}
    $PreferenceErrors = @{}
    if ($Users.Count -gt 0) {
        Write-Host 'Getting authentication registration details...'
        if ($IsSample) {
            foreach ($User in $Users) {
                try {
                    $Detail = Get-MgReportAuthenticationMethodUserRegistrationDetail -UserRegistrationDetailsId $User.Id -ErrorAction Stop
                    if ($null -eq $Detail -or $Detail.Id -ne $User.Id) {
                        throw 'Authentication registration details did not return the requested user ID.'
                    }
                    $Preferences[$User.Id] = $Detail
                } catch {
                    $PreferenceErrors[$User.Id] = $_
                    Write-Warning "Could not retrieve sample authentication preferences for '$($User.UserPrincipalName)': $($_.Exception.Message)"
                }
            }
        } else {
            Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop | ForEach-Object {
                if ([string]::IsNullOrWhiteSpace($_.Id)) {
                    throw 'Authentication registration details returned an empty user ID.'
                }
                if ($Preferences.ContainsKey($_.Id)) {
                    throw "Authentication registration details returned a duplicate user ID: $($_.Id)"
                }
                $Preferences[$_.Id] = $_
            }
        }
    }
} catch {
    $FatalError = $_
    Add-PhoneReportFailure -Record $_
}

if (-not $FatalError) {
    Write-Warning 'Phone methods use Graph beta for lastUsedDateTime. A missing timestamp means unknown usage, not never used.'
    $PhoneMethodIds = @{
        mobile          = '3179e48a-750b-4051-897c-87b9720928f7'
        alternateMobile = 'b6332ec1-7057-4abe-9331-3d72feddfe41'
        office          = 'e37fc753-ff3b-4958-9484-eaa9425c82bc'
    }
    $ExcludedAlternativeMethods = @(
        'mobilePhone', 'alternateMobilePhone', 'alternatePhone', 'otherMobile', 'officePhone',
        'phone', 'mobile', 'alternateMobile', 'office', 'sms', 'voice',
        'voiceMobile', 'voiceAlternateMobile', 'voiceOffice',
        'email', 'password', 'securityQuestions', 'securityQuestion', 'none'
    )
    try {
        for ($Index = 0; $Index -lt $Users.Count; $Index++) {
            $User = $Users[$Index]
            Write-Progress -Activity 'Querying phone authentication methods' -Status "$Index of $($Users.Count) users queried" -PercentComplete ([int]($Index * 100.0 / $Users.Count))
            try {
                $Phones = @(Get-MgBetaUserAuthenticationPhoneMethod -UserId $User.Id -All -ErrorAction Stop)
                $UserRows = [System.Collections.Generic.List[object]]::new()
                $SeenTypes = [System.Collections.Generic.HashSet[string]]::new()
                foreach ($Phone in $Phones) {
                    if ($Phone.PhoneType -notin @('mobile', 'alternateMobile', 'office') -or
                        $Phone.Id -ne $PhoneMethodIds[[string]$Phone.PhoneType] -or -not $SeenTypes.Add([string]$Phone.PhoneType)) {
                        throw 'Graph returned an invalid or duplicate phone method ID/type.'
                    }
                    if ($Phone.PhoneType -eq 'office') { continue }
                    $LastUsedValue = $Phone.LastUsedDateTime
                    if ($null -eq $LastUsedValue -and $Phone.AdditionalProperties) {
                        $LastUsedValue = $Phone.AdditionalProperties['lastUsedDateTime']
                    }
                    $LastUsedDateTime = $null
                    if ($null -ne $LastUsedValue) {
                        $LastUsedDateTime = ([datetimeoffset]$LastUsedValue).UtcDateTime.ToString('o')
                    }
                    $UserRows.Add([pscustomobject]@{
                            UserPrincipalName                             = $User.UserPrincipalName
                            DisplayName                                   = $User.DisplayName
                            ObjectID                                      = $User.Id
                            UserType                                      = $User.UserType
                            PhoneMethodId                                 = $Phone.Id
                            PhoneType                                     = [string]$Phone.PhoneType
                            lastUsedDateTime                              = $LastUsedDateTime
                            HasAlternateMobile                            = $false
                            MustRemoveAlternateFirst                      = $false
                            HasAlternativeAuthenticationMethod            = $null
                            AlternativeAuthenticationMethods              = 'Unknown'
                            SystemPreferredAuthenticationMethods          = 'Unknown'
                            UserPreferredMethodForSecondaryAuthentication = 'Unknown'
                            InventoryComplete                             = $false
                            ReportGeneratedAtUtc                          = $ReportGeneratedAtUtc
                        })
                }
            } catch {
                Add-PhoneReportFailure -Record $_ -User $User
                continue
            }
            if ($UserRows.Count -eq 0) { continue }
            $Preference = $Preferences[$User.Id]
            $HasSystemPreference = $null -ne $Preference.SystemPreferredAuthenticationMethods
            $HasUserPreference = $null -ne $Preference.UserPreferredMethodForSecondaryAuthentication
            $HasRegisteredMethods = $null -ne $Preference.MethodsRegistered -and
                @($Preference.MethodsRegistered | Where-Object {
                        [string]::IsNullOrWhiteSpace($_) -or $_ -eq 'unknownFutureValue'
                    }).Count -eq 0
            $AlternativeMethods = @()
            if ($HasRegisteredMethods) {
                $AlternativeMethods = @($Preference.MethodsRegistered |
                        Where-Object { $_ -notin $ExcludedAlternativeMethods } | Sort-Object -Unique)
            }
            if (-not $HasSystemPreference -or -not $HasUserPreference -or -not $HasRegisteredMethods) {
                $MissingPreference = if ($PreferenceErrors.ContainsKey($User.Id)) {
                    $PreferenceErrors[$User.Id]
                } else {
                    [System.Management.Automation.ErrorRecord]::new(
                        [System.InvalidOperationException]::new('The registration report did not return all preference properties and a known registered-method list for this user. Unknown information does not mean no preference or no alternative methods.'),
                        'AuthenticationRegistrationDetailsUnavailable',
                        [System.Management.Automation.ErrorCategory]::InvalidData,
                        $User.Id
                    )
                }
                Add-PhoneReportFailure -Record $MissingPreference -User $User
            }
            foreach ($Row in $UserRows) {
                $Row.HasAlternateMobile = $SeenTypes.Contains('alternateMobile')
                $Row.MustRemoveAlternateFirst = $Row.PhoneType -eq 'mobile' -and $Row.HasAlternateMobile
                if ($HasRegisteredMethods) {
                    $Row.HasAlternativeAuthenticationMethod = $AlternativeMethods.Count -gt 0
                    $Row.AlternativeAuthenticationMethods = $AlternativeMethods -join ';'
                }
                if ($HasSystemPreference) {
                    $Row.SystemPreferredAuthenticationMethods = $Preference.SystemPreferredAuthenticationMethods -join ';'
                }
                if ($HasUserPreference) {
                    $Row.UserPreferredMethodForSecondaryAuthentication = [string]$Preference.UserPreferredMethodForSecondaryAuthentication
                }
                $Report.Add($Row)
            }
        }
    } finally {
        Write-Progress -Activity 'Querying phone authentication methods' -Completed
    }
}

$InventoryComplete = -not $IsSample -and $Failures.Count -eq 0
foreach ($Row in $Report) { $Row.InventoryComplete = $InventoryComplete }
$SortedReport = @($Report | Sort-Object UserPrincipalName, PhoneType, ObjectID, PhoneMethodId)
if ($FatalError) {
    Write-Warning 'User enumeration or registration reporting failed. Only failure diagnostics can be exported.'
} else {
    $MatchedUsers = @($Report | Select-Object -ExpandProperty ObjectID -Unique).Count
    $MobileUsers = @($Report | Where-Object PhoneType -EQ 'mobile' | Select-Object -ExpandProperty ObjectID -Unique).Count
    $AlternateMobileUsers = @($Report | Where-Object PhoneType -EQ 'alternateMobile' | Select-Object -ExpandProperty ObjectID -Unique).Count
    $FailedUsers = @($Failures | Select-Object -ExpandProperty ObjectID -Unique).Count
    $PreferenceUsers = @($Report | Select-Object ObjectID, UserPreferredMethodForSecondaryAuthentication, SystemPreferredAuthenticationMethods -Unique)
    $SmsOrVoicePattern = '(^|[;,])\s*(sms|voice|voiceMobile|voiceAlternateMobile|voiceOffice)\s*([;,]|$)'
    $UserPreferredSmsOrVoiceUsers = @($PreferenceUsers | Where-Object { $_.UserPreferredMethodForSecondaryAuthentication -match $SmsOrVoicePattern }).Count
    $SystemPreferredSmsOrVoiceUsers = @($PreferenceUsers | Where-Object { $_.SystemPreferredAuthenticationMethods -match $SmsOrVoicePattern }).Count
    $UsersWithoutAlternatives = @($Report | Where-Object { $_.HasAlternativeAuthenticationMethod -eq $false } |
            Select-Object -ExpandProperty ObjectID -Unique).Count
    $UsersWithUnknownAlternatives = @($Report | Where-Object { $null -eq $_.HasAlternativeAuthenticationMethod } |
            Select-Object -ExpandProperty ObjectID -Unique).Count
    Write-Host "`nInventory summary"
    Write-Host "Users in scope: $($Users.Count)"
    Write-Host "Users with MobilePhone: $MobileUsers"
    Write-Host "Users with AlternateMobile: $AlternateMobileUsers"
    Write-Host "Reported users without alternative authentication methods: $UsersWithoutAlternatives"
    Write-Host "Reported users with unknown alternative authentication methods: $UsersWithUnknownAlternatives"
    Write-Host "Reported users with SMS or voice as user-preferred method: $UserPreferredSmsOrVoiceUsers"
    Write-Host "Reported users with SMS or voice as system-preferred method: $SystemPreferredSmsOrVoiceUsers"
    Write-Host "Users with query failures: $FailedUsers"
    Write-Host "Users with complete query results: $($Users.Count - $FailedUsers)"
    if ($IsSample) {
        Write-Warning 'SAMPLE inventory: the user limit was applied. InventoryComplete is False regardless of query success.'
    }
    if ($Failures.Count -gt 0) {
        Write-Warning 'PARTIAL inventory: some phone-method or registration details are unavailable. This is NOT complete removal input.'
    } elseif ($Report.Count -eq 0) {
        Write-Host 'No mobile or alternate mobile authentication methods were found for the selected enabled users.'
    }
}

$ExportChoice = Read-Host 'Export results to CSV? (Y/N)'
if ($ExportChoice -match '^[Yy]') {
    $Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    if ($Failures.Count -gt 0) {
        $FailureSuffix = if ($IsSample) { '-SAMPLE' } else { '' }
        $FailureName = "Phone-Authentication-Methods-Failures$FailureSuffix-$Timestamp.csv" -replace '[\\/:*?"<>|]', '-'
        $FailurePath = Join-Path '.' $FailureName
        $Failures | Sort-Object UserPrincipalName, ObjectID | Export-Csv -LiteralPath $FailurePath -NoTypeInformation -Encoding utf8 -NoClobber -ErrorAction Stop
    }
    if (-not $FatalError) {
        $Suffix = if ($IsSample) { '-SAMPLE' } else { '' }
        if ($Failures.Count -gt 0) { $Suffix += '-PARTIAL' }
        $FileName = "Phone-Authentication-Methods-Report$Suffix-$Timestamp.csv" -replace '[\\/:*?"<>|]', '-'
        $CsvPath = Join-Path '.' $FileName
        if ($SortedReport.Count -gt 0) {
            $SortedReport | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding utf8 -NoClobber -ErrorAction Stop
        } else {
            $EmptyRow = [pscustomobject][ordered]@{
                UserPrincipalName = ''; DisplayName = ''; ObjectID = ''; UserType = ''
                PhoneMethodId = ''; PhoneType = ''; lastUsedDateTime = ''; HasAlternateMobile = ''
                MustRemoveAlternateFirst = ''; HasAlternativeAuthenticationMethod = ''
                AlternativeAuthenticationMethods = ''; SystemPreferredAuthenticationMethods = ''
                UserPreferredMethodForSecondaryAuthentication = ''; InventoryComplete = ''; ReportGeneratedAtUtc = ''
            }
            $Header = @($EmptyRow | ConvertTo-Csv -NoTypeInformation)[0]
            New-Item -ItemType File -Path $CsvPath -Value "$Header$([System.Environment]::NewLine)" -ErrorAction Stop | Out-Null
        }
        Write-Host "Exported inventory to $((Resolve-Path -LiteralPath $CsvPath -ErrorAction Stop).Path)"
    }
    if ($Failures.Count -gt 0) {
        Write-Host "Exported failures to $((Resolve-Path -LiteralPath $FailurePath -ErrorAction Stop).Path)"
    }
}
if ($FatalError) { $PSCmdlet.ThrowTerminatingError($FatalError) }
