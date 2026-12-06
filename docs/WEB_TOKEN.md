# Getting a WEB_TOKEN without the Battle.net app

You can obtain the same launcher token the Battle.net app would store, using the
official Battle.net/NetEase **web** login. No Battle.net desktop app and no
region switch are required.

The token is a credential. Treat it like a password: do not share it, do not
paste it into chat, and do not put it in a screenshot.

## Fast path: `wowlaunch --fetch-token`

Build or download `wowlaunch.exe`, then run it with `--fetch-token` for the
region you want. The launcher defaults to **US**; this project usually needs CN:

```bat
wowlaunch --fetch-token --region CN
```

It does the whole dance:

1. opens the official login page for the selected region in your default
   browser (the example below is CN):

   ```text
   https://account.battlenet.com.cn/login/zh/?externalChallenge=login&app=WoW
   ```

2. waits for a valid `<REGION>-<hex>-<accountid>` token on the clipboard
   (`CN-...` for CN, `US-...` for US);
3. protects it with Windows DPAPI (CurrentUser + Battle.net's entropy);
4. writes `WEB_TOKEN` and `REGION` to
   `HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\WoW`;
5. reads the value back, decrypts it, and verifies it matches;
6. clears the clipboard (the token was a credential).

Then run:

```bat
wowlaunch.exe --region CN --global-on-cn
```

Useful options:

```text
--fetch-token      fetch/store the token, then exit (required for this mode)
--product NAME     WoW (default) or WoWC for Classic
--region NAME      US (default), EU, KR, TW, CN
--game-account N   set GAME_ACCOUNT (e.g. WoW2)
--locale NAME      set LOCALE / LOCALE_AUDIO
--token TOKEN      use TOKEN directly (avoid: shell history)
--token-stdin      read the token from standard input
--no-browser       do not open the login page
--no-clipboard     do not poll the clipboard
--timeout SECONDS  clipboard timeout (default 300)
--print-token-url  print the login URL and exit
```

If you prefer not to use the clipboard, paste the token with `--token-stdin`:

```bat
wowlaunch --fetch-token --region CN --token-stdin
```

For the US default, omit `--region CN`:

```bat
wowlaunch --fetch-token
```

## What to do in the browser

1. Open a **private/incognito** window (or let `wowlaunch --fetch-token` open it).
2. Log in with your own CN Battle.net/NetEase account.
3. After login the browser lands on an error or blank page. The address bar
   contains a token in the form:

   ```text
   ST=CN-<hex>-<accountid>
   ```

   For example:

   ```text
   http://localhost:0/?ST=CN-0123456789abcdef0123456789abcdef-123456789&flowTrackingId=...
   ```

4. Copy only `CN-<hex>-<accountid>`. If you are using the integrated fetch, just press
   Ctrl+C after selecting the token; the tool detects it automatically.

Notes:

- The prefix matches the login host: `CN-` for `account.battlenet.com.cn`,
  `US-`/`EU-`/`KR-`/`TW-` for the others.
- The token is account-wide; the numeric part is the Battle.net account id.
- Community reports say these tokens last about a year, but Blizzard can
  invalidate them at any time. If it stops working, repeat the flow.

## Manual path

If you do not want to use `--fetch-token`, you can store the token yourself.

### 1. Get the token

Open the CN login page in a private window:

```text
https://account.battlenet.com.cn/login/zh/?externalChallenge=login&app=WoW
```

For Classic, use `app=WoWC`. Log in and copy `CN-<hex>-<accountid>` from the
`ST=...` redirect as described above.

### 2. Store it the way Battle.net stores it

Battle.net protects the token with Windows DPAPI (CurrentUser scope) using a
fixed 16-byte entropy and writes the result to the `WEB_TOKEN` registry value.
The included PowerShell script does the same:

```powershell
.\tools\set_token.ps1 -Region CN
```

The script defaults to US; pass `-Region CN` for China. It prompts for the token
(hidden input), DPAPI-protects it with the same entropy, and writes:

```text
HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\WoW
  WEB_TOKEN   REG_BINARY
  REGION      REG_SZ    CN
```

Optional switches:

```powershell
.\tools\set_token.ps1 -Region CN -GameAccount WoW2 -Locale enUS
# Classic:
.\tools\set_token.ps1 -Region CN -Product WoWC -GameAccount WoWC1
```

The script does not send the token anywhere; it only uses it locally.

### 3. Launch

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

If you prefer not to use either helper:

```powershell
$Token   = "CN-0123456789abcdef0123456789abcdef-123456789"  # paste your token
$Product = "WoW"
$Region  = "CN"  # or "US"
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
Set-ItemProperty -Path $path -Name REGION     -Value $Region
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
- `wowlaunch --fetch-token` clears the clipboard after reading the token.
- If the token leaks, log out of all sessions / change the account password and
  invalidate the token through the account site.
