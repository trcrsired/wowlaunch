# set_token.ps1 - store a Battle.net launcher token without the Battle.net app.
#
# Usage:
#   .\tools\set_token.ps1                      # US (default)
#   .\tools\set_token.ps1 -Region CN           # China
#   .\tools\set_token.ps1 -GameAccount WoW2 -Locale enUS
#   .\tools\set_token.ps1 -Token 'US-...'      # avoid: shell history
#
# Get the token from the official login page (private window):
#   US: https://us.battle.net/login/en/?externalChallenge=login&app=WoW
#   CN: https://account.battlenet.com.cn/login/zh/?externalChallenge=login&app=WoW
# After login, copy "<REGION>-<hex>-<accountid>" from the ST=... URL.
#
# The token is a credential. Do not share it or commit it anywhere.

param(
    [string]$Token = "",
    [string]$Product = "WoW",
    [string]$Region = "US",
    [string]$GameAccount = "",
    [string]$Locale = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Token)) {
    $secure = Read-Host -AsSecureString "Paste the <REGION>-... token (input hidden)"
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

$Token = $Token.Trim()
if ($Token -notmatch '^(CN|US|EU|KR|TW)-[0-9a-fA-F]+-[0-9]+$') {
    Write-Warning "Token does not look like <REGION>-<hex>-<accountid>. Continue only if you are sure."
}

# Battle.net's fixed DPAPI entropy for WEB_TOKEN.
$Entropy = [byte[]](0xc8,0x76,0xf4,0xae,0x4c,0x95,0x2e,0xfe,
                    0xf2,0xfa,0x0f,0x54,0x19,0xc0,0x9c,0x43)

try { Add-Type -AssemblyName System.Security -ErrorAction Stop } catch {}
if (-not ('System.Security.Cryptography.ProtectedData' -as [type])) {
    try { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop } catch {}
}
if (-not ('System.Security.Cryptography.ProtectedData' -as [type])) {
    throw "System.Security.Cryptography.ProtectedData is not available. Use Windows PowerShell 5.1 or install the ProtectedData package."
}

$bytes = [Text.Encoding]::UTF8.GetBytes($Token)
$protected = [Security.Cryptography.ProtectedData]::Protect(
    $bytes,
    $Entropy,
    [Security.Cryptography.DataProtectionScope]::CurrentUser)

# Sanity check: decrypt what we just wrote.
$check = [Security.Cryptography.ProtectedData]::Unprotect(
    $protected,
    $Entropy,
    [Security.Cryptography.DataProtectionScope]::CurrentUser)
if ([Text.Encoding]::UTF8.GetString($check) -ne $Token) {
    throw "DPAPI round-trip failed."
}

$path = "HKCU:\Software\Blizzard Entertainment\Battle.net\Launch Options\$Product"
New-Item -Path $path -Force | Out-Null
Set-ItemProperty -Path $path -Name "WEB_TOKEN" -Value $protected -Type Binary
Set-ItemProperty -Path $path -Name "REGION" -Value $Region

if ($GameAccount) {
    Set-ItemProperty -Path $path -Name "GAME_ACCOUNT" -Value $GameAccount
}
if ($Locale) {
    Set-ItemProperty -Path $path -Name "LOCALE" -Value $Locale
    Set-ItemProperty -Path $path -Name "LOCALE_AUDIO" -Value $Locale
}

Write-Host "WEB_TOKEN set for '$Product' (region $Region)."
Write-Host "Run: wowlaunch.exe --region $Region --global-on-cn"
