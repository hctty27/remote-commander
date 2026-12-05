#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BinaryPath,
    [Parameter(Mandatory)][string]$ConfigPath,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][PSCredential]$ServiceCredential
)
$ErrorActionPreference = 'Stop'
$binary = (Get-Item -LiteralPath $BinaryPath).FullName
$config = (Get-Item -LiteralPath $ConfigPath).FullName
if ($binary -match '["\r\n]' -or $config -match '["\r\n]' -or $binary -notmatch '^[A-Za-z]:\\' -or $config -notmatch '^[A-Za-z]:\\') {
    throw 'Use absolute local paths.'
}
if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $ExpectedSHA256) {
    throw 'Checksum mismatch.'
}
if ($ServiceCredential.UserName -match '(?i)(^|\\)(LocalSystem|SYSTEM|Administrator|LocalService|NetworkService)$') {
    throw 'Specify a dedicated non-administrator account.'
}
if (Get-Service -Name RemoteCommanderAgent -ErrorAction SilentlyContinue) {
    throw 'Service already exists; use a reviewed manual upgrade.'
}
# The operator must verify the existing executable/config ACLs and the service
# account's group membership and Log on as a service right before registration.
$command = '"' + $binary + '" --config "' + $config + '"'
New-Service -Name RemoteCommanderAgent -BinaryPathName $command -Credential $ServiceCredential -StartupType Automatic -DisplayName 'Remote Commander Agent'
Write-Host 'Registered, not started. Review ACLs and account privileges; Start-Service RemoteCommanderAgent when ready.'
