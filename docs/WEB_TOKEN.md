# Getting a WEB_TOKEN without the Battle.net app

You can obtain the same launcher token the Battle.net app would store, using the
official Battle.net/NetEase **web** login. No Battle.net desktop app and no
region switch are required.

The token is a credential. Treat it like a password: do not share it, do not
paste it into chat, and do not put it in a screenshot.

## 1. Get the token from the official login page

Open a **private/incognito** browser window to the CN login page:

```text
https://account.battlenet.com.cn/login/zh/?externalChallenge=login&app=WoW
```

For Classic, use `app=WoWC` instead of `app=WoW`, and pass `-Product WoWC` to
the script.

Log in with your own CN Battle.net/NetEase account. After the login completes,
the browser will land on an error or blank page. The important part is the
address bar: the URL contains a token in the form:

```text
ST=CN-<hex>-<accountid>
```

For example, the shape is:

```text
http://localhost:0/?ST=CN-0123456789abcdef0123456789abcdef-123456789&flowTrackingId=...
```

Copy only the token, i.e. `CN-<hex>-<accountid>`.

Notes:

- The token prefix matches the region of the login host (`CN-` for
  `account.battlenet.com.cn`, `US-`/`EU-`/`KR-` for the other hosts).
- The token is account-wide; the `accountid` in it is the Battle.net account id.
- Community reports say these tokens last about a year, but Blizzard can
  invalidate them at any time. If it stops working, repeat this step.

## 2. Store it the way Battle.net stores it

Battle.net protects the token with Windows DPAPI (CurrentUser scope) using a
fixed 16-byte entropy and writes the result to the `WEB_TOKEN` registry value.
The included PowerShell script does the same:

```powershell
.\tools\set_token.ps1
```

It prompts for the token (hidden input), DPAPI-protects it with the same entropy,
and writes:

```text
HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\WoW
  WEB_TOKEN   REG_BINARY
  REGION      REG_SZ    CN
```

Optional switches:

```powershell
# choose the WoW sub-account and locale
.\tools\set_token.ps1 -GameAccount WoW2 -Locale enUS
```

The script does not send the token anywhere; it only uses it locally.

## 3. Launch

```bat
wowlaunch.exe --region CN --global-on-cn
```

`wowlaunch` reads the same registry key, sees `WEB_TOKEN`, and passes
`-launcherlogin -uid wow` to the client. The client authenticates with the
token, exactly as it would after a Battle.net launch.

`--check` should now show `token present`:

```text
wowlaunch: region CN, exe WowCN.exe, launcher-login yes, token present, product-patch yes
```

## Manual PowerShell version

If you prefer not to use the script:

```powershell
$Token   = "CN-0123456789abcdef0123456789abcdef-123456789"  # paste your token
$Product = "WoW"
$Entropy = [byte[]](0xc8,0x76,0xf4,0xae,0x4c,0x95,0x2e,0xfe,
                    0xf2,0xfa,0x0f,0x54,0x19,0xc0,0x9c,0x43)

Add-Type -AssemblyName System.Security
$bytes     = [Text.Encoding]::UTF8.GetBytes($Token)
$protected = [Security.Cryptography.ProtectedData]::Protect(
    $bytes, $Entropy,
    [Security.Cryptography.DataProtectionScope]::CurrentUser)

$path = "HKCU:\Software\Blizzard Entertainment\Battle.net\Launch Options\$Product"
New-Item -Path $path -Force | Out-Null
Set-ItemProperty -Path $path -Name WEB_TOKEN -Value $protected -Type Binary
Set-ItemProperty -Path $path -Name REGION     -Value "CN"
```

## Why this works

The registry `WEB_TOKEN` is not a website cookie. It is the Battle.net launcher
token: a `CN-<hex>-<accountid>` string encrypted with DPAPI. The game and the
Battle.net app share the same launch-options contract:

- `WEB_TOKEN` holds the token;
- `REGION` selects the region;
- `-launcherlogin` tells the client to use the token.

The web login returns the same token family, so writing it into the same
registry value is equivalent to what the desktop app does. The client then
opens its own Battle.net/world connections; the app is not needed.

## If you do not want to use a token

You can skip all of this and use the client's own login form:

```bat
wowlaunch.exe --region CN --global-on-cn --no-launcher-login
```

That starts the game without `-launcherlogin`, and the client prompts for the
account credentials itself. The token method is only for automatic login.

## Security checklist

- Use a private browser window.
- Do not share the token, its screenshot, or the redirect URL.
- Do not commit it to a repository or paste it into an issue.
- If the token leaks, log out of all sessions / change the account password and
  invalidate the token through the account site.
