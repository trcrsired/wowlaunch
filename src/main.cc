// wowlaunch - World of Warcraft region launcher.
//
// https://github.com/trcrsired/wowlaunch
//
// One game directory, shared Data/WTF, two client binaries:
//   Wow.exe    - the global client (US/EU/KR/TW/CN/...)
//   WowCN.exe  - the China Release client (optional; CN also works with the
//                global client via --global-on-cn)
//
// The launcher picks the binary for the requested region, appends the portal
// CVar, and starts the game directly. If Battle.net has left a WEB_TOKEN in
// HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\<product>,
// launcher login is used; otherwise the in-game login form is shown.
//
// --fetch-token obtains a WEB_TOKEN from the official Battle.net/NetEase login
// page without the desktop app, protects it with DPAPI, and stores it in the
// same launch-options registry key.
//
// --global-on-cn starts the global x64 client under the name WowCN.exe (a
// temporary hardlink), patches the initialized product type in memory, and
// substitutes the CN per-build world-auth key on the client's auth thread.
// The CN world server then accepts Enter World with the global client.
//
// Windows-only (x86_64 and ARM64).

#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
#include <fast_io_dsal/index_span.h>
#include <fast_io_dsal/string.h>
#include <fast_io_dsal/string_view.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{

using ::fast_io::string_view;
using ::fast_io::u16string;
using ::fast_io::u8string;

int hex_digit(char c) noexcept
{
	if (c >= '0' && c <= '9')
	{
		return c - '0';
	}
	if (c >= 'a' && c <= 'f')
	{
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F')
	{
		return c - 'A' + 10;
	}
	return -1;
}

bool parse_build_key(string_view text,
					 ::fast_io::index_span<::std::uint_least8_t, 16> key) noexcept
{
	if (text.size() != 32)
	{
		return false;
	}
	for (::std::size_t i{}; i != 16; ++i)
	{
		int const hi{hex_digit(text[i * 2])};
		int const lo{hex_digit(text[i * 2 + 1])};
		if (hi < 0 || lo < 0)
		{
			return false;
		}
		key[i] = static_cast<::std::uint_least8_t>((hi << 4) | lo);
	}
	return true;
}

struct options
{
	string_view region{"US"};
	string_view product{"WoW"};
	string_view uid{"wow"};
	string_view exe{"Wow.exe"};
	string_view cn_exe{"WowCN.exe"};
	string_view dir{};
	bool launcher_login{};
	bool launcher_login_set{};
	bool no_wait{};
	bool dry_run{};
	bool check{};
	bool global_on_cn{};
	bool force_patch{};
	bool spoof_x86_64{};
	bool fetch_token{};
	bool print_token_url{};
	bool token_stdin{};
	bool no_browser{};
	bool no_clipboard{};
	string_view game_account{};
	string_view locale{};
	string_view token{};
	string_view build_key{};
	::std::uint_least32_t token_timeout{300};
	int extra_index{};
};

void usage(string_view program) throws
{
	::fast_io::io::perrln(
		program, " - launch World of Warcraft with a chosen region, without Battle.net\n"
		"\n"
		"Usage: ", program, " [options] [-- game-args...]\n"
		"\n"
		"Options:\n"
		"  --region NAME       portal value: US (default), EU, KR, TW, CN\n"
		"  --product NAME      Battle.net launch-options key (default: WoW)\n"
		"  --uid NAME          -uid value (default: wow)\n"
		"  --exe NAME          global client binary (default: Wow.exe)\n"
		"  --cn-exe NAME       CN client binary (default: WowCN.exe)\n"
		"  --global-on-cn      use the global client on CN (patches product type\n"
		"                      and substitutes the CN world-auth build key)\n"
		"  --build-key HEX     override the 16-byte CN build key (32 hex chars;\n"
		"                      default: the x64 CN key)\n"
		"  --product-word HEX  override the 4CC written by --global-on-cn\n"
		"                      (default: 576F5743, \"WoWC\")\n"
		"  --spoof-x86-64      render x86_64 in the client's display arch name\n"
		"                      (diagnostic; does not change the join ticket)\n"
		"  --force-patch       run the world-auth key scanners on any region\n"
		"  --dir PATH          client directory (default: current directory)\n"
		"  --launcher-login    pass -launcherlogin\n"
		"  --no-launcher-login do not pass -launcherlogin\n"
		"  --check             print the selected client/token state and exit\n"
		"  --no-wait           do not wait for the game to exit\n"
		"  --dry-run           print what would be done and exit\n"
		"\n"
		"Token options:\n"
		"  --fetch-token       fetch/store a WEB_TOKEN from the official login\n"
		"                      page, then exit\n"
		"  --print-token-url   print the token login URL and exit\n"
		"  --token TOKEN       use TOKEN with --fetch-token (avoid: shell history)\n"
		"  --token-stdin       read the token from stdin with --fetch-token\n"
		"  --no-browser        do not open the login page\n"
		"  --no-clipboard      do not poll the clipboard\n"
		"  --timeout SECONDS   clipboard timeout for --fetch-token (default: 300)\n"
		"  --game-account N    set GAME_ACCOUNT when storing a token\n"
		"  --locale NAME       set LOCALE/LOCALE_AUDIO when storing a token\n"
		"  -h, --help          this help\n"
		"\n"
		"For CN, either place the China Release Wow.exe next to the global one as\n"
		"WowCN.exe, or use --global-on-cn with the global client (Wow.exe). The\n"
		"launcher then starts the global binary as WowCN.exe for the run, patches\n"
		"the product type, replaces the per-build world-auth key on the auth\n"
		"thread, and restores any real WowCN.exe afterwards. Non-CN regions use\n"
		"the global client binary directly.\n");
}

u16string widen(string_view s) throws
{
	return ::fast_io::basic_general_concat<false, char16_t, u16string>(::fast_io::mnp::code_cvt(s));
}

u16string registry_path(string_view product) throws
{
	return ::fast_io::basic_general_concat<false, char16_t, u16string>(
		u"Software\\Blizzard Entertainment\\Battle.net\\Launch Options\\",
		::fast_io::mnp::code_cvt(product));
}

bool registry_has_web_token(string_view product) throws
{
	u16string const path{registry_path(product)};
	::std::size_t key{};
	if (::fast_io::win32::RegOpenKeyW(0x80000001u /* HKEY_CURRENT_USER */, path.c_str(), __builtin_addressof(key)) != 0)
	{
		return false;
	}

	::std::uint_least32_t type{};
	::std::uint_least32_t size{};
	auto const result{::fast_io::win32::RegQueryValueExW(
		key, u"WEB_TOKEN", nullptr, __builtin_addressof(type), nullptr, __builtin_addressof(size))};
	::fast_io::win32::RegCloseKey(key);
	return (result == 0 || result == 234 /* ERROR_MORE_DATA */) && size != 0;
}

constexpr ::std::size_t hkey_current_user{0x80000001ull};
constexpr ::std::uint_least32_t key_read_write{0x0002001Fu}; // KEY_READ | KEY_WRITE
constexpr ::std::uint_least32_t reg_sz{1u};
constexpr ::std::uint_least32_t reg_binary{3u};
constexpr ::std::uint_least32_t cf_unicode_text{13u};
constexpr int sw_shownormal{1};

// DATA_BLOB is { DWORD cbData; BYTE *pbData; } on Windows.
struct data_blob
{
	::std::uint_least32_t cbData{};
	unsigned char *pbData{};
};

using reg_create_key_ex_type = ::std::int_least32_t (*)(
	::std::size_t, char16_t const *, ::std::uint_least32_t, char16_t *,
	::std::uint_least32_t, ::std::uint_least32_t, void *, ::std::size_t *,
	::std::uint_least32_t *) noexcept;
using reg_set_value_ex_type = ::std::int_least32_t (*)(
	::std::size_t, char16_t const *, ::std::uint_least32_t,
	::std::uint_least32_t, void const *, ::std::uint_least32_t) noexcept;
using crypt_protect_type = int (*)(
	data_blob *, char16_t const *, data_blob *, void *, void *,
	::std::uint_least32_t, data_blob *) noexcept;
using open_clipboard_type = int (*)(void *) noexcept;
using close_clipboard_type = int (*)() noexcept;
using empty_clipboard_type = int (*)() noexcept;
using get_clipboard_data_type = void *(*)(::std::uint_least32_t) noexcept;
using global_lock_type = void *(*)(void *) noexcept;
using global_unlock_type = int (*)(void *) noexcept;
using local_free_type = void *(*)(void *) noexcept;

struct win_api
{
	void *advapi{};
	void *crypt32{};
	void *user32{};
	void *kernel32{};
	reg_create_key_ex_type reg_create_key_ex{};
	reg_set_value_ex_type reg_set_value_ex{};
	crypt_protect_type crypt_protect{};
	crypt_protect_type crypt_unprotect{};
	open_clipboard_type open_clipboard{};
	close_clipboard_type close_clipboard{};
	empty_clipboard_type empty_clipboard{};
	get_clipboard_data_type get_clipboard_data{};
	global_lock_type global_lock{};
	global_unlock_type global_unlock{};
	local_free_type local_free{};
};

void *load_module(char16_t const *name) noexcept
{
	if (void *module{::fast_io::win32::GetModuleHandleW(name)}; module != nullptr)
	{
		return module;
	}
	return ::fast_io::win32::LoadLibraryW(name);
}

bool load_api(win_api &api) noexcept
{
	api.advapi = load_module(u"advapi32.dll");
	api.crypt32 = load_module(u"crypt32.dll");
	api.user32 = load_module(u"user32.dll");
	api.kernel32 = load_module(u"kernel32.dll");
	if (api.advapi == nullptr || api.crypt32 == nullptr || api.user32 == nullptr ||
		api.kernel32 == nullptr)
	{
		return false;
	}
	api.reg_create_key_ex = reinterpret_cast<reg_create_key_ex_type>(
		::fast_io::win32::GetProcAddress(api.advapi, "RegCreateKeyExW"));
	api.reg_set_value_ex = reinterpret_cast<reg_set_value_ex_type>(
		::fast_io::win32::GetProcAddress(api.advapi, "RegSetValueExW"));
	api.crypt_protect = reinterpret_cast<crypt_protect_type>(
		::fast_io::win32::GetProcAddress(api.crypt32, "CryptProtectData"));
	api.crypt_unprotect = reinterpret_cast<crypt_protect_type>(
		::fast_io::win32::GetProcAddress(api.crypt32, "CryptUnprotectData"));
	api.open_clipboard = reinterpret_cast<open_clipboard_type>(
		::fast_io::win32::GetProcAddress(api.user32, "OpenClipboard"));
	api.close_clipboard = reinterpret_cast<close_clipboard_type>(
		::fast_io::win32::GetProcAddress(api.user32, "CloseClipboard"));
	api.empty_clipboard = reinterpret_cast<empty_clipboard_type>(
		::fast_io::win32::GetProcAddress(api.user32, "EmptyClipboard"));
	api.get_clipboard_data = reinterpret_cast<get_clipboard_data_type>(
		::fast_io::win32::GetProcAddress(api.user32, "GetClipboardData"));
	api.global_lock = reinterpret_cast<global_lock_type>(
		::fast_io::win32::GetProcAddress(api.kernel32, "GlobalLock"));
	api.global_unlock = reinterpret_cast<global_unlock_type>(
		::fast_io::win32::GetProcAddress(api.kernel32, "GlobalUnlock"));
	api.local_free = reinterpret_cast<local_free_type>(
		::fast_io::win32::GetProcAddress(api.kernel32, "LocalFree"));
	return api.reg_create_key_ex != nullptr && api.reg_set_value_ex != nullptr &&
		   api.crypt_protect != nullptr && api.crypt_unprotect != nullptr &&
		   api.open_clipboard != nullptr && api.close_clipboard != nullptr &&
		   api.empty_clipboard != nullptr && api.get_clipboard_data != nullptr &&
		   api.global_lock != nullptr && api.global_unlock != nullptr &&
		   api.local_free != nullptr;
}

bool is_hex(char c) noexcept
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_digit(char c) noexcept
{
	return c >= '0' && c <= '9';
}

bool token_prefix_ok(string_view token, string_view region) noexcept
{
	if (token.size() < 4 || token[2] != '-')
	{
		return false;
	}
	char a{::fast_io::char_category::to_c_upper(token.front())};
	char b{::fast_io::char_category::to_c_upper(token[1])};
	if (region.size() == 2)
	{
		char r0{::fast_io::char_category::to_c_upper(region.front())};
		char r1{::fast_io::char_category::to_c_upper(region[1])};
		return a == r0 && b == r1;
	}
	return true;
}

bool valid_token(string_view token, string_view region) noexcept
{
	if (!token_prefix_ok(token, region))
	{
		return false;
	}
	::std::size_t i{3};
	::std::size_t hex_begin{i};
	while (i != token.size() && is_hex(token[i]))
	{
		++i;
	}
	if (i == hex_begin || i == token.size() || token[i] != '-')
	{
		return false;
	}
	++i;
	::std::size_t digits_begin{i};
	while (i != token.size() && is_digit(token[i]))
	{
		++i;
	}
	return i != digits_begin && i == token.size();
}

// Read a CF_UNICODETEXT clipboard value as an ASCII token.  Returns false if
// the clipboard is busy, empty, or does not contain a token.
bool read_clipboard(win_api const &api, char *out, ::std::size_t capacity) noexcept
{
	if (api.open_clipboard(nullptr) == 0)
	{
		return false;
	}
	bool ok{};
	if (void *handle{api.get_clipboard_data(cf_unicode_text)}; handle != nullptr)
	{
		if (char16_t *text{static_cast<char16_t *>(api.global_lock(handle))}; text != nullptr)
		{
			::std::size_t n{};
			bool ascii{true};
			for (; n + 1 < capacity && text[n] != 0; ++n)
			{
				char16_t c{text[n]};
				if (c < 0x20 || c >= 0x7F)
				{
					ascii = false;
					break;
				}
				out[n] = static_cast<char>(c);
			}
			out[n] = 0;
			ok = ascii && n != 0;
			api.global_unlock(handle);
		}
	}
	api.close_clipboard();
	return ok;
}

void clear_clipboard(win_api const &api) noexcept
{
	if (api.open_clipboard(nullptr) != 0)
	{
		api.empty_clipboard();
		api.close_clipboard();
	}
}

bool set_value(win_api const &api, ::std::size_t key, char16_t const *name,
			   ::std::uint_least32_t type, void const *data,
			   ::std::uint_least32_t size) noexcept
{
	return api.reg_set_value_ex(key, name, 0, type, data, size) == 0;
}

bool set_string(win_api const &api, ::std::size_t key, char16_t const *name,
				u16string const &value) noexcept
{
	return set_value(api, key, name, reg_sz, value.c_str(),
					 static_cast<::std::uint_least32_t>((value.size() + 1) * sizeof(char16_t)));
}

u16string login_url(string_view region, string_view product) throws
{
	u16string url;
	if (region == "CN" || region == "cn")
	{
		url = u"https://account.battlenet.com.cn/login/zh/?externalChallenge=login&app=";
	}
	else if (region == "US" || region == "us")
	{
		url = u"https://us.battle.net/login/en/?externalChallenge=login&app=";
	}
	else if (region == "EU" || region == "eu")
	{
		url = u"https://eu.battle.net/login/en/?externalChallenge=login&app=";
	}
	else if (region == "KR" || region == "kr")
	{
		url = u"https://kr.battle.net/login/ko/?externalChallenge=login&app=";
	}
	else if (region == "TW" || region == "tw")
	{
		url = u"https://tw.battle.net/login/zh/?externalChallenge=login&app=";
	}
	else
	{
		url = u"https://us.battle.net/login/en/?externalChallenge=login&app=";
	}
	url.append(widen(product));
	return url;
}


int fetch_web_token(options const &opt) throws
{
	u16string const url{login_url(opt.region, opt.product)};
	if (opt.print_token_url)
	{
		::fast_io::io::println(::fast_io::mnp::code_cvt(url));
		return 0;
	}

	win_api api{};
	if (!load_api(api))
	{
		::fast_io::io::perrln(
			"wowlaunch: could not load advapi32/crypt32/user32/kernel32");
		return 1;
	}

	if (!opt.no_browser)
	{
		::fast_io::io::println("wowlaunch: opening the official login page...");
		::fast_io::io::println("  ", ::fast_io::mnp::code_cvt(url));
		::fast_io::win32::ShellExecuteW(nullptr, u"open", url.c_str(), nullptr, nullptr,
										sw_shownormal);
		::fast_io::io::println(
			"wowlaunch: log in, then copy the token from the address bar.\n"
			"wowlaunch: it looks like <REGION>-<hex>-<accountid> "
			"(ST=... in the URL).");
	}

	::fast_io::array<char, 512> token_buf{};
	string_view token{};
	if (!opt.token.is_empty())
	{
		token = opt.token;
	}
	else if (opt.token_stdin)
	{
		::fast_io::io::println("wowlaunch: paste the token and press Enter:");
		if (::std::fgets(token_buf.data(), token_buf.size(), stdin) == nullptr)
		{
			::fast_io::io::perrln("wowlaunch: no token read");
			return 1;
		}
		::std::size_t n{::std::strlen(token_buf.data())};
		while (n != 0)
		{
			char const last{token_buf.data()[n - 1]};
			if (last != '\n' && last != '\r' && last != ' ' && last != '\t')
			{
				break;
			}
			token_buf.data()[--n] = 0;
		}
		token = string_view{token_buf.data(), n};
	}
	else if (!opt.no_clipboard)
	{
		::fast_io::io::println(
			"wowlaunch: waiting for the token on the clipboard (timeout ",
			opt.token_timeout, "s)...");
		::std::uint_least32_t waited{};
		bool got{};
		while (waited <= opt.token_timeout * 1000u)
		{
			if (read_clipboard(api, token_buf.data(), token_buf.size()))
			{
				string_view candidate{token_buf.data(),
									  ::std::strlen(token_buf.data())};
				if (valid_token(candidate, opt.region))
				{
					token = candidate;
					got = true;
					break;
				}
			}
			::fast_io::win32::Sleep(250);
			waited += 250;
		}
		if (!got)
		{
			::fast_io::io::perrln(
				"wowlaunch: timed out; use --token-stdin or --token, or copy the "
				"token and try again");
			return 1;
		}
		::fast_io::io::println("wowlaunch: token detected on the clipboard");
	}
	else
	{
		::fast_io::io::perrln(
			"wowlaunch: no token source (use --token-stdin, --token, or "
			"the clipboard)");
		return 2;
	}

	if (!valid_token(token, opt.region))
	{
		::fast_io::io::perrln(
			"wowlaunch: the token is not in <REGION>-<hex>-<accountid> form");
		return 1;
	}

	// Battle.net protects WEB_TOKEN with DPAPI (CurrentUser) and this fixed
	// 16-byte entropy.
	static constexpr ::fast_io::array<unsigned char, 16> entropy{
		0xc8, 0x76, 0xf4, 0xae, 0x4c, 0x95, 0x2e, 0xfe,
		0xf2, 0xfa, 0x0f, 0x54, 0x19, 0xc0, 0x9c, 0x43};
	data_blob plain{static_cast<::std::uint_least32_t>(token.size()),
					reinterpret_cast<unsigned char *>(const_cast<char *>(token.data()))};
	data_blob ent{static_cast<::std::uint_least32_t>(entropy.size()),
				  const_cast<unsigned char *>(entropy.data())};
	data_blob protected_blob{};
	if (api.crypt_protect(&plain, nullptr, &ent, nullptr, nullptr, 0,
						  &protected_blob) == 0)
	{
		::fast_io::io::perrln("wowlaunch: CryptProtectData failed, error ",
							  ::fast_io::win32::GetLastError());
		return 1;
	}

	u16string const reg_path{u"Software\\Blizzard Entertainment\\Battle.net\\Launch Options\\"};
	u16string full_path{reg_path};
	full_path.append(widen(opt.product));
	::std::size_t key{};
	::std::uint_least32_t disposition{};
	if (api.reg_create_key_ex(hkey_current_user, full_path.c_str(), 0, nullptr, 0,
							  key_read_write, nullptr, &key, &disposition) != 0)
	{
		::fast_io::io::perrln("wowlaunch: RegCreateKeyExW failed, error ",
							  ::fast_io::win32::GetLastError());
		api.local_free(protected_blob.pbData);
		return 1;
	}

	bool ok{set_value(api, key, u"WEB_TOKEN", reg_binary, protected_blob.pbData,
					  protected_blob.cbData)};
	u16string const region_w{widen(opt.region)};
	ok = ok && set_string(api, key, u"REGION", region_w);
	if (!opt.game_account.is_empty())
	{
		ok = ok && set_string(api, key, u"GAME_ACCOUNT", widen(opt.game_account));
	}
	if (!opt.locale.is_empty())
	{
		u16string const locale_w{widen(opt.locale)};
		ok = ok && set_string(api, key, u"LOCALE", locale_w);
		ok = ok && set_string(api, key, u"LOCALE_AUDIO", locale_w);
	}

	// Read back and decrypt to prove the value round-trips to the same token.
	bool verified{};
	{
		::std::uint_least32_t type{};
		::std::uint_least32_t size{};
		if (::fast_io::win32::RegQueryValueExW(key, u"WEB_TOKEN", nullptr, &type,
											   nullptr, &size) == 0 &&
			type == reg_binary && size != 0)
		{
			unsigned char *buffer{static_cast<unsigned char *>(::std::malloc(size))};
			if (buffer != nullptr)
			{
				if (::fast_io::win32::RegQueryValueExW(key, u"WEB_TOKEN", nullptr, &type,
													   buffer, &size) == 0)
				{
					data_blob check_in{size, buffer};
					data_blob check_ent{static_cast<::std::uint_least32_t>(entropy.size()),
										const_cast<unsigned char *>(entropy.data())};
					data_blob check_out{};
					if (api.crypt_unprotect(&check_in, nullptr, &check_ent, nullptr,
											nullptr, 0, &check_out) != 0)
					{
						verified = check_out.cbData == token.size() &&
								   ::std::memcmp(check_out.pbData, token.data(),
												 token.size()) == 0;
						api.local_free(check_out.pbData);
					}
					else
					{
						::fast_io::io::perrln(
							"wowlaunch: DPAPI verify failed, error ",
							::fast_io::win32::GetLastError(), ", size=", size);
					}
				}
				::std::free(buffer);
			}
		}
	}
	ok = ok && verified;

	::fast_io::win32::RegCloseKey(key);
	api.local_free(protected_blob.pbData);

	if (!ok)
	{
		::fast_io::io::perrln(
			"wowlaunch: could not write/verify the token registry value, error ",
			::fast_io::win32::GetLastError());
		return 1;
	}

	if (opt.token.is_empty() && !opt.token_stdin)
	{
		clear_clipboard(api);
	}

	::fast_io::io::println(
		"wowlaunch: WEB_TOKEN stored for '", opt.product, "' (region ",
		opt.region, ").");
	::fast_io::io::println("wowlaunch: next: wowlaunch --region ", opt.region,
						   (opt.region == "CN" || opt.region == "cn")
							   ? string_view{" --global-on-cn"}
							   : string_view{""});
	return 0;
}

bool is_cn(string_view region) noexcept
{
	return region == "CN" || region == "cn";
}

bool has_path_separator(string_view name) noexcept
{
	for (::std::size_t i{}; i != name.size(); ++i)
	{
		if (name[i] == '\\' || name[i] == '/' || name[i] == ':')
		{
			return true;
		}
	}
	return false;
}

string_view path_basename(string_view path) noexcept
{
	::std::size_t start{};
	for (::std::size_t i{}; i != path.size(); ++i)
	{
		if (path[i] == '\\' || path[i] == '/')
		{
			start = i + 1;
		}
	}
	return string_view{path.data() + start, path.size() - start};
}

bool same_name(string_view a, string_view b) noexcept
{
	if (a.size() != b.size())
	{
		return false;
	}
	for (::std::size_t i{}; i != a.size(); ++i)
	{
		char const x{::fast_io::char_category::to_c_lower(a[i])};
		char const y{::fast_io::char_category::to_c_lower(b[i])};
		if (x != y)
		{
			return false;
		}
	}
	return true;
}

bool file_exists(string_view dir, string_view name) throws
{
	u16string path;
	if (!dir.is_empty())
	{
		path = widen(dir);
		path.push_back(u'\\');
	}
	path.append(widen(name));
	return ::fast_io::win32::GetFileAttributesW(path.c_str()) != 0xFFFFFFFFu;
}

u16string join_path(string_view dir, string_view name) throws
{
	u16string path;
	if (!dir.is_empty())
	{
		path = widen(dir);
		path.push_back(u'\\');
	}
	path.append(widen(name));
	return path;
}

bool path_exists(u16string const &path) noexcept
{
	return ::fast_io::win32::GetFileAttributesW(path.c_str()) != 0xFFFFFFFFu;
}

using create_hardlink_type = int (*)(char16_t const *, char16_t const *, void *) noexcept;

u8string directory_path(string_view dir) throws;

// The global client has to be started under the name "WowCN.exe": Battle.net
// keys the realm/world-auth variant to the program name, not to the ClientInfo
// product type.  A hardlink keeps the real CN binary (if any) out of the way
// for the run and restores it afterwards; a marker file lets the next run
// recover if the launcher is killed while the link is in place.
class cn_alias
{
public:
	cn_alias() noexcept = default;
	cn_alias(cn_alias const &) = delete;
	cn_alias &operator=(cn_alias const &) = delete;
	cn_alias(cn_alias &&other) noexcept
		: target{::std::move(other.target)}, backup{::std::move(other.backup)},
		  marker{::std::move(other.marker)}, moved_real{other.moved_real},
		  active{other.active}, restore_failed_{other.restore_failed_}
	{
		other.moved_real = false;
		other.active = false;
	}
	cn_alias &operator=(cn_alias &&other) noexcept
	{
		if (__builtin_addressof(other) == this) [[unlikely]]
		{
			return *this;
		}
		release();
		target = ::std::move(other.target);
		backup = ::std::move(other.backup);
		marker = ::std::move(other.marker);
		moved_real = other.moved_real;
		active = other.active;
		restore_failed_ = other.restore_failed_;
		other.moved_real = false;
		other.active = false;
		return *this;
	}
	~cn_alias()
	{
		release();
	}

	void release() noexcept
	{
		if (!active)
		{
			return;
		}
		::fast_io::win32::DeleteFileW(target.c_str());
		if (moved_real)
		{
			if (!::fast_io::win32::MoveFileW(backup.c_str(), target.c_str()))
			{
				// Keep the marker so the next run can still recover.
				restore_failed_ = true;
				active = false;
				return;
			}
			moved_real = false;
		}
		::fast_io::win32::DeleteFileW(marker.c_str());
		active = false;
	}

	bool restore_failed() const noexcept
	{
		return restore_failed_;
	}

	u16string target{};
	u16string backup{};
	u16string marker{};
	bool moved_real{};
	bool active{};
	bool restore_failed_{};
};

cn_alias make_cn_alias(string_view dir, string_view global_exe, string_view cn_name) throws
{
	cn_alias alias;
	alias.target = join_path(dir, cn_name);
	alias.backup = join_path(dir, "WowCN.exe.wowlaunch-real");
	alias.marker = join_path(dir, "WowCN.exe.wowlaunch-link");

	// Recover from a previous interrupted run before touching anything.
	if (path_exists(alias.marker))
	{
		::fast_io::win32::DeleteFileW(alias.target.c_str());
		if (path_exists(alias.backup))
		{
			::fast_io::win32::MoveFileW(alias.backup.c_str(), alias.target.c_str());
		}
		::fast_io::win32::DeleteFileW(alias.marker.c_str());
	}

	if (path_exists(alias.target))
	{
		if (!::fast_io::win32::MoveFileW(alias.target.c_str(), alias.backup.c_str()))
		{
			::fast_io::io::perrln(
				"wowlaunch: cannot move the existing ", cn_name,
				" aside (GetLastError=", ::fast_io::win32::GetLastError(),
				"); use --exe WowCN.exe with the global client as WowCN.exe instead.");
			return alias;
		}
		alias.moved_real = true;
	}

	u16string const source{has_path_separator(global_exe) ? widen(global_exe) : join_path(dir, global_exe)};
	bool linked{};
	if (void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")}; kernel32 != nullptr)
	{
		auto const create_hardlink{reinterpret_cast<create_hardlink_type>(
			::fast_io::win32::GetProcAddress(kernel32, "CreateHardLinkW"))};
		if (create_hardlink != nullptr)
		{
			linked = create_hardlink(alias.target.c_str(), source.c_str(), nullptr) != 0;
		}
	}
	if (!linked)
	{
		linked = ::fast_io::win32::CopyFileW(source.c_str(), alias.target.c_str(), 0) != 0;
	}
	if (!linked)
	{
		::fast_io::io::perrln("wowlaunch: cannot create ", cn_name, " from ", global_exe,
							  " (GetLastError=", ::fast_io::win32::GetLastError(), ")");
		if (alias.moved_real)
		{
			::fast_io::win32::MoveFileW(alias.backup.c_str(), alias.target.c_str());
			alias.moved_real = false;
		}
		return alias;
	}

	{
		::fast_io::u8string const dir_path{directory_path(dir)};
		::fast_io::dir_file directory(dir_path);
		::fast_io::obuf_file marker_file(::fast_io::at(directory), u8"WowCN.exe.wowlaunch-link");
		::fast_io::io::print(marker_file, "wowlaunch\n");
	}
	alias.active = true;
	return alias;
}

u8string directory_path(string_view dir) throws
{
	if (dir.is_empty())
	{
		return u8string{u8"."};
	}
	return ::fast_io::basic_general_concat<false, char8_t, u8string>(::fast_io::mnp::code_cvt(dir));
}

// The per-build world-auth keys.  The global x64 client has the global key
// built in; the China Release client has the CN key.  The client copies its
// 16-byte key onto the stack of the world-auth thread just before computing
// the auth proof, where it stays put while the expensive SRP proof is
// computed.  Replacing that stack copy with the CN key makes the global client
// produce the CN proof itself, without touching the game code.
//
//   71263  global 749ce9a4ec5a7f399b89fc03d53581ca
//          CN     2bb9dfae49da4655087576b06f68eb91
//   71319  global 284b2643046b063cc7aba91c33e902e7
//          CN     5fcc3bc1e9d94e70fd734df56b00f9ac
//
// The default CN key is the 71319 one; pass --build-key for older builds.  The
// global keys are what the scan looks for on the stack.  The x64 build and the
// native ARM64 build carry different 16-byte global keys (the x64 one is
// 284b.., the ARM64 one was recovered from native stack captures and is
// constant across processes), so the scanner matches either and rewrites it to
// the CN key.
constexpr ::fast_io::array<::fast_io::array<::std::uint_least8_t, 16>, 2> global_build_keys{
	::fast_io::array<::std::uint_least8_t, 16>{0x28, 0x4b, 0x26, 0x43, 0x04, 0x6b, 0x06, 0x3c,
											   0xc7, 0xab, 0xa9, 0x1c, 0x33, 0xe9, 0x02, 0xe7},
	::fast_io::array<::std::uint_least8_t, 16>{0xa3, 0x00, 0x60, 0x20, 0xe1, 0x83, 0xd2, 0x08,
											   0xc9, 0x86, 0xc9, 0x04, 0xc8, 0x82, 0xcc, 0x09}};
constexpr ::fast_io::array<::std::uint_least8_t, 16> china_build_key{
	0x5f, 0xcc, 0x3b, 0xc1, 0xe9, 0xd9, 0x4e, 0x70,
	0xfd, 0x73, 0x4d, 0xf5, 0x6b, 0x00, 0xf9, 0xac};

using nt_get_next_thread_type = ::std::uint_least32_t (*)(
	void *, void *, ::std::uint_least32_t, ::std::uint_least32_t,
	::std::uint_least32_t, void **) noexcept;

struct thread_entry32
{
	::std::uint_least32_t dwSize{};
	::std::uint_least32_t cntUsage{};
	::std::uint_least32_t th32ThreadID{};
	::std::uint_least32_t th32OwnerProcessID{};
	::std::int_least32_t tpBasePri{};
	::std::int_least32_t tpDeltaPri{};
	::std::uint_least32_t dwFlags{};
};

using create_snapshot_type = void *(*)(::std::uint_least32_t, ::std::uint_least32_t) noexcept;
using thread_walk_type = int (*)(void *, void *) noexcept;
using open_thread_type = void *(*)(::std::uint_least32_t, int, ::std::uint_least32_t) noexcept;

struct stack_range
{
	::std::uint_least64_t limit{};
	::std::uint_least64_t base{};
};

struct key_patch_state
{
	void *process{};
	::std::uint_least32_t process_id{};
	nt_get_next_thread_type next_thread{};
	create_snapshot_type create_snapshot{};
	thread_walk_type thread_first{};
	thread_walk_type thread_next{};
	open_thread_type open_thread{};
	::std::uint_least32_t thread_access{};
	::fast_io::array<::std::uint_least8_t, 16> china_key{};
	volatile int stop{};
	volatile unsigned long patched{};
	volatile ::std::uint_least32_t stack_count{};
	::fast_io::array<stack_range, 4096> stacks{};
};

// Rebuild the shared list of thread-stack ranges.  Writing all entries before
// publishing the new count keeps readers from seeing a partially updated list.
void refresh_stack_list(key_patch_state &state) noexcept
{
	if (state.next_thread == nullptr && state.create_snapshot == nullptr)
	{
		return;
	}
	::fast_io::array<stack_range, 4096> local;
	::std::uint_least32_t count{};

	auto add_thread = [&](void *thread) noexcept {
		::fast_io::win32::nt::thread_basic_information info{};
		::std::uint_least32_t returned{};
		auto const query{::fast_io::win32::nt::NtQueryInformationThread(
			thread, ::fast_io::win32::nt::thread_information_class::ThreadBasicInformation,
			__builtin_addressof(info), static_cast<::std::uint_least32_t>(sizeof(info)),
			__builtin_addressof(returned))};
		if (query != 0 || info.TebBaseAddress == nullptr)
		{
			return;
		}
		::std::uint_least64_t base{};
		::std::uint_least64_t limit{};
		::std::size_t transferred{};
		if (::fast_io::win32::nt::NtReadVirtualMemory(
				state.process, static_cast<char *>(info.TebBaseAddress) + 0x08,
				__builtin_addressof(base), sizeof(base), __builtin_addressof(transferred)) != 0 ||
			::fast_io::win32::nt::NtReadVirtualMemory(
				state.process, static_cast<char *>(info.TebBaseAddress) + 0x10,
				__builtin_addressof(limit), sizeof(limit), __builtin_addressof(transferred)) != 0)
		{
			return;
		}
		if (base <= limit || base - limit > (64ull << 20) || count >= local.size())
		{
			return;
		}
		local[count].limit = limit;
		local[count].base = base;
		++count;
	};

	if (state.create_snapshot != nullptr && state.thread_first != nullptr &&
		state.thread_next != nullptr && state.open_thread != nullptr)
	{
		auto walk_snapshot = [&](bool filter) noexcept {
			void *snapshot{state.create_snapshot(0x00000004u /* TH32CS_SNAPTHREAD */, 0)};
			if (snapshot == nullptr)
			{
				return;
			}
			::fast_io::win32_file const snapshot_guard{snapshot};
			thread_entry32 entry{};
			entry.dwSize = static_cast<::std::uint_least32_t>(sizeof(entry));
			for (int ok{state.thread_first(snapshot, __builtin_addressof(entry))}; ok != 0;
				 ok = state.thread_next(snapshot, __builtin_addressof(entry)))
			{
				if (filter && entry.th32OwnerProcessID != state.process_id)
				{
					continue;
				}
				void *thread{state.open_thread(0x0040u /* THREAD_QUERY_INFORMATION */, 0,
											   entry.th32ThreadID)};
				if (thread == nullptr)
				{
					thread = state.open_thread(0x0800u /* THREAD_QUERY_LIMITED_INFORMATION */, 0,
											   entry.th32ThreadID);
				}
				if (thread != nullptr)
				{
					::fast_io::win32_file const guard{thread};
					add_thread(thread);
				}
			}
		};
		// The process-ID filter is fast on native Windows.  Wine's Toolhelp
		// owner mapping is unreliable, so fall back to trying every thread
		// (foreign threads fail the TEB read and are skipped).
		walk_snapshot(true);
		if (count < 4)
		{
			count = 0;
			walk_snapshot(false);
		}
	}
	else
	{
		::fast_io::win32_file thread{};
		for (;;)
		{
			void *next{};
			auto const status{state.next_thread(state.process, thread.native_handle(),
												 state.thread_access, 0, 0,
												 __builtin_addressof(next))};
			if (status != 0 || next == nullptr)
			{
				break;
			}
			thread.reset(next);
			add_thread(next);
		}
	}
	for (::std::uint_least32_t i{}; i != count; ++i)
	{
		state.stacks[i] = local[i];
	}
	if (count != 0)
	{
		state.stack_count = count;
	}
}

// Scan the top of one stack for the global build key and overwrite every copy
// with the CN key.  The client keeps its per-build key in stack slots while it
// computes the proof; on the ARM64 client the copies sit about 40 KiB below the
// stack top, so the window is 64 KiB and not the 16 KiB the x64 client needed.
void patch_key_in_stack(key_patch_state &state, stack_range const &range) noexcept
{
	auto const nt_read{::fast_io::win32::nt::NtReadVirtualMemory};
	auto const nt_write{::fast_io::win32::nt::NtWriteVirtualMemory};

	constexpr ::std::size_t chunk{16 * 1024};
	::fast_io::array<unsigned char, chunk + 16> buffer;
	constexpr ::std::size_t key_size{china_build_key.size()};
	::std::uint_least64_t const window{64ull << 10};
	::std::uint_least64_t address{range.base - range.limit > window ? range.base - window : range.limit};
	while (address + key_size <= range.base)
	{
		::std::size_t const remaining{static_cast<::std::size_t>(range.base - address)};
		::std::size_t const want{remaining < chunk ? remaining : chunk};
		::std::size_t got{};
		if (nt_read(state.process, reinterpret_cast<void *>(address), buffer.data(), want,
					__builtin_addressof(got)) != 0 ||
			got < key_size)
		{
			// Uncommitted/guard page: step one page and keep going.
			address += 0x1000;
			continue;
		}
		for (::std::size_t i{}; i + key_size <= got; ++i)
		{
			for (auto const &candidate : global_build_keys)
			{
				if (__builtin_memcmp(buffer.data() + i, candidate.data(), key_size) != 0)
				{
					continue;
				}
				::std::size_t written{};
				if (nt_write(state.process, reinterpret_cast<void *>(address + i),
							 state.china_key.data(), key_size,
							 __builtin_addressof(written)) == 0 &&
					written == key_size)
				{
					state.patched = state.patched + 1;
				}
				break;
			}
		}
		// Overlap the tail so a key split across two chunks is still seen.
		address += got >= key_size - 1 ? got - (key_size - 1) : got;
	}
}

	struct scan_worker_arg
{
	key_patch_state *state{};
	::std::uint_least32_t id{};
	::std::uint_least32_t workers{1};
};

::std::uint_least32_t refresh_thread(void *arg) noexcept
{
	key_patch_state &state{*static_cast<key_patch_state *>(arg)};
	while (!state.stop)
	{
		refresh_stack_list(state);
		::fast_io::win32::Sleep(50);
	}
	return 0;
}

::std::uint_least32_t scan_worker_thread(void *arg) noexcept
{
	scan_worker_arg &worker{*static_cast<scan_worker_arg *>(arg)};
	key_patch_state &state{*worker.state};
	while (!state.stop)
	{
		::std::uint_least32_t const count{state.stack_count};
		for (::std::uint_least32_t i{worker.id}; i < count; i += worker.workers)
		{
			patch_key_in_stack(state, state.stacks[i]);
		}
		::fast_io::win32::Sleep(0);
	}
	return 0;
}

using virtual_query_type = ::std::size_t (*)(void *, void const *, void *, ::std::size_t) noexcept;

struct target_region_info
{
	void *base{};
	void *allocation_base{};
	::std::uint_least32_t allocation_protect{};
	::std::uint_least32_t partition{};
	::std::size_t region_size{};
	::std::uint_least32_t state{};
	::std::uint_least32_t protect{};
	::std::uint_least32_t type{};
	::std::uint_least32_t pad{};
};

// On the ARM64 client the proof does not read any of the stack copies the
// launcher rewrites (the world answers ERROR_DENIED although 80 slots were
// patched), so every writable region is swept as well: heap, writable image
// data, and the stacks a second time.  The handle comes from CreateProcess, so
// it has PROCESS_VM_WRITE even though an external tool cannot get one.
void patch_key_in_heap(key_patch_state &state) noexcept
{
	auto const nt_read{::fast_io::win32::nt::NtReadVirtualMemory};
	auto const nt_write{::fast_io::win32::nt::NtWriteVirtualMemory};
	void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")};
	if (kernel32 == nullptr)
	{
		return;
	}
	auto const virtual_query{reinterpret_cast<virtual_query_type>(
		::fast_io::win32::GetProcAddress(kernel32, "VirtualQueryEx"))};
	if (virtual_query == nullptr)
	{
		return;
	}
	constexpr ::std::size_t chunk{64 * 1024};
	constexpr ::std::size_t key_size{china_build_key.size()};
	::fast_io::array<unsigned char, chunk + 16> buffer;
	for (::std::uint_least64_t address{}; address != 0x7FFFFFFF0000ull;)
	{
		target_region_info info{};
		if (virtual_query(state.process, reinterpret_cast<void const *>(static_cast<::std::uintptr_t>(address)),
						  __builtin_addressof(info), sizeof(info)) == 0 ||
			info.region_size == 0)
		{
			break;
		}
		auto const next{address + info.region_size};
		auto const base_protect{info.protect & 0xFFu};
		bool const writable{base_protect == 0x04u || base_protect == 0x08u ||
							base_protect == 0x40u || base_protect == 0x80u};
		if (info.state == 0x1000u /*MEM_COMMIT*/ && writable && (info.protect & 0x100u) == 0)
		{
			::std::size_t carry{};
			for (::std::uint_least64_t offset{}; offset < info.region_size;)
			{
				auto const want{static_cast<::std::size_t>(
					(info.region_size - offset < chunk) ? (info.region_size - offset) : chunk)};
				::std::size_t got{};
				if (nt_read(state.process,
							reinterpret_cast<void *>(static_cast<::std::uintptr_t>(address + offset)),
							buffer.data() + carry, want, __builtin_addressof(got)) != 0 ||
					got == 0)
				{
					carry = 0;
					offset += want;
					continue;
				}
				auto const total{carry + got};
				auto const block_base{address + offset - carry};
				for (::std::size_t i{}; i + key_size <= total; ++i)
				{
					for (auto const &candidate : global_build_keys)
					{
						if (__builtin_memcmp(buffer.data() + i, candidate.data(), key_size) != 0)
						{
							continue;
						}
						::std::size_t written{};
						if (nt_write(state.process,
									 reinterpret_cast<void *>(static_cast<::std::uintptr_t>(block_base + i)),
									 state.china_key.data(), key_size,
									 __builtin_addressof(written)) == 0 &&
							written == key_size)
						{
							state.patched = state.patched + 1;
						}
						__builtin_memcpy(buffer.data() + i, state.china_key.data(), key_size);
						break;
					}
				}
				carry = total < (key_size - 1) ? total : (key_size - 1);
				__builtin_memmove(buffer.data(), buffer.data() + total - carry, carry);
				offset += got;
			}
		}
		address = next;
	}
}

::std::uint_least32_t heap_worker_thread(void *arg) noexcept
{
	key_patch_state &state{*static_cast<key_patch_state *>(arg)};
	while (!state.stop)
	{
		patch_key_in_heap(state);
		::fast_io::win32::Sleep(1);
	}
	return 0;
}

// The global x64 client decides its "product type" (the 4CC sent in the
// realm-list ClientInfo, the realm connect packet and the realm join ticket)
// in a static initializer.  Global builds write "WoW\0" (0x00576F57); the
// China Release build writes "WoWC" (0x576F5743).  Changing just this value
// after the process starts makes the global client present itself as WoWC and
// the CN realm accepts the login.  The address below is the initialized global
// for retail build 12.1.7.71263; it is a .data write, no code page is touched.
//
// `persist` keeps enforcing the value until the client exits, so a later reset
// (reconnect, world connect) cannot silently put the global product back.
constexpr ::std::uint_least32_t global_product{0x00576F57u}; // "WoW\0"
constexpr ::std::uint_least32_t china_product{0x576F5743u};  // "WoWC"

// Overridable with --product so the byte order can be tested against a live
// realm without rebuilding (43576F57 spells "WoWC" in memory byte order).
::std::uint_least32_t product_patch_value{china_product};

struct target_section
{
	char name[9]{};
	::std::uint_least32_t va{};
	::std::uint_least32_t vsz{};
	::std::uint_least32_t chars{};
};

bool read_target(void *process, ::std::uint_least64_t address, void *buffer,
				 ::std::size_t size, ::std::size_t *got) noexcept
{
	::std::size_t n{};
	if (::fast_io::win32::nt::NtReadVirtualMemory(
			process, reinterpret_cast<void *>(static_cast<::std::uintptr_t>(address)),
			buffer, size, __builtin_addressof(n)) != 0)
	{
		return false;
	}
	if (got != nullptr)
	{
		*got = n;
	}
	return true;
}

bool peb_image_base(void *process, ::std::uint_least64_t &base) noexcept
{
	::fast_io::win32::nt::process_basic_information pbi{};
	::std::uint_least32_t returned{};
	if (::fast_io::win32::nt::NtQueryInformationProcess(
			process, ::fast_io::win32::nt::process_information_class::ProcessBasicInformation,
			__builtin_addressof(pbi), sizeof(pbi), __builtin_addressof(returned)) != 0)
	{
		return false;
	}
	::std::size_t got{};
	return read_target(process,
					   reinterpret_cast<::std::uintptr_t>(pbi.PebBaseAddress) + 0x10,
					   __builtin_addressof(base), sizeof(base), __builtin_addressof(got)) &&
		   got == sizeof(base);
}

struct module_entry_w
{
	::std::uint_least32_t dwSize{};
	::std::uint_least32_t th32ModuleID{};
	::std::uint_least32_t th32ProcessID{};
	::std::uint_least32_t GlblcntUsage{};
	::std::uint_least32_t ProccntUsage{};
	void *modBaseAddr{};
	::std::uint_least32_t modBaseSize{};
	void *hModule{};
	char16_t szModule[256]{};
	char16_t szExePath[260]{};
};

bool toolhelp_module_base(::std::uint_least32_t pid, ::std::uint_least64_t &base) noexcept
{
	using create_snapshot_type = void *(*)(::std::uint_least32_t, ::std::uint_least32_t) noexcept;
	using module_first_type = int (*)(void *, module_entry_w *) noexcept;
	void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")};
	auto const create_snapshot{reinterpret_cast<create_snapshot_type>(
		::fast_io::win32::GetProcAddress(kernel32, "CreateToolhelp32Snapshot"))};
	auto const module_first{reinterpret_cast<module_first_type>(
		::fast_io::win32::GetProcAddress(kernel32, "Module32FirstW"))};
	auto const module_next{reinterpret_cast<module_first_type>(
		::fast_io::win32::GetProcAddress(kernel32, "Module32NextW"))};
	if (create_snapshot == nullptr || module_first == nullptr || module_next == nullptr)
	{
		return false;
	}
	void *const snapshot{create_snapshot(0x00000008u | 0x00000010u, pid)};
	if (snapshot == nullptr ||
		snapshot == reinterpret_cast<void *>(static_cast<::std::uintptr_t>(-1)))
	{
		return false;
	}
	bool ok{};
	module_entry_w entry{};
	entry.dwSize = sizeof(entry);
	if (module_first(snapshot, __builtin_addressof(entry)) != 0)
	{
		do
		{
			if (entry.th32ProcessID == pid && entry.modBaseAddr != nullptr)
			{
				base = reinterpret_cast<::std::uintptr_t>(entry.modBaseAddr);
				ok = true;
				break;
			}
		} while (module_next(snapshot, __builtin_addressof(entry)) != 0);
	}
	::fast_io::win32::CloseHandle(snapshot);
	return ok;
}

bool target_image_base(void *process, ::std::uint_least32_t pid,
					   ::std::uint_least64_t &base) noexcept
{
	if (peb_image_base(process, base))
	{
		return true;
	}
	return toolhelp_module_base(pid, base);
}

bool read_target_sections(void *process, ::std::uint_least64_t base,
						  ::fast_io::array<target_section, 64> &sections,
						  ::std::uint_least32_t &count) noexcept
{
	unsigned char dos[0x40]{};
	::std::size_t got{};
	if (!read_target(process, base, dos, sizeof(dos), __builtin_addressof(got)) ||
		got < 0x40)
	{
		return false;
	}
	::std::uint_least32_t pe{};
	__builtin_memcpy(&pe, dos + 0x3c, sizeof(pe));
	unsigned char nt[0x108]{};
	if (!read_target(process, base + pe, nt, sizeof(nt), __builtin_addressof(got)) ||
		got < 0x108)
	{
		return false;
	}
	::std::uint_least16_t nsec{};
	::std::uint_least16_t optsz{};
	__builtin_memcpy(&nsec, nt + 6, sizeof(nsec));
	__builtin_memcpy(&optsz, nt + 20, sizeof(optsz));
	::std::uint_least64_t const table{base + pe + 24 + optsz};
	count = nsec > 64 ? 64 : nsec;
	for (::std::uint_least32_t i{}; i != count; ++i)
	{
		unsigned char raw[40]{};
		if (!read_target(process, table + static_cast<::std::uint_least64_t>(i) * 40,
						 raw, sizeof(raw), __builtin_addressof(got)))
		{
			count = i;
			return i != 0;
		}
		target_section &sec{sections[i]};
		__builtin_memcpy(sec.name, raw, 8);
		__builtin_memcpy(&sec.vsz, raw + 8, sizeof(sec.vsz));
		__builtin_memcpy(&sec.va, raw + 12, sizeof(sec.va));
		__builtin_memcpy(&sec.chars, raw + 36, sizeof(sec.chars));
	}
	return true;
}

// The client keeps its architecture names in an array of 8-byte strings in the
// read-only .rdata:
//
//   0x40e4c3c "x86_32"   0x40e4c44 "x86_64"   0x40e4c4c "arm32"
//   0x40e4c54 "arm64"    0x40e4c5c ""         0x40e4c60 "WAsm_32"
//
// This table is the client's *display* architecture name (window title and
// diagnostic banner), not the realm-list ClientInfo.  Rewriting the "arm64"
// slot to "x86_64" makes the client render "Windows 11 (...) x86_64", but it
// does not change clientArch/systemArch in the join ticket: the join-ticket
// variant stays "Win/A64/WoWC" and the CN world still answers WOW51900226.
// See docs/KEY_RECOVERY.md; the flag is kept as a diagnostic only.
constexpr ::std::uint_least64_t arch_slot_arm64_rva{0x40e4c54};

bool patch_arch_slot(void *process, ::std::uint_least32_t pid) throws
{
	using nt_protect_type = ::std::uint_least32_t (*)(
		void *, void **, ::std::size_t *, ::std::uint_least32_t,
		::std::uint_least32_t *) noexcept;
	::std::uint_least64_t image_base{};
	if (!target_image_base(process, pid, image_base))
	{
		::fast_io::io::perrln(
			"wowlaunch: could not find the client image base; the arch slot was "
			"not patched");
		return false;
	}
	::std::uint_least64_t const address{image_base + arch_slot_arm64_rva};
	unsigned char current[8]{};
	::std::size_t got{};
	if (!read_target(process, address, current, sizeof(current),
					 __builtin_addressof(got)) ||
		got != sizeof(current))
	{
		::fast_io::io::perrln(
			"wowlaunch: could not read the arch slot; nothing was patched");
		return false;
	}
	if (__builtin_memcmp(current, "x86_64", 6) == 0)
	{
		::fast_io::io::println(
			"wowlaunch: the client already reports x86_64; no arch patch needed");
		return true;
	}
	if (__builtin_memcmp(current, "arm64", 5) != 0)
	{
		::fast_io::io::perrln(
			"wowlaunch: unexpected arch slot value; nothing was patched");
		return false;
	}

	void *const ntdll{::fast_io::win32::GetModuleHandleW(u"ntdll.dll")};
	nt_protect_type protect{};
	if (ntdll != nullptr)
	{
		protect = reinterpret_cast<nt_protect_type>(
			::fast_io::win32::GetProcAddress(ntdll, "NtProtectVirtualMemory"));
	}
	if (protect == nullptr)
	{
		::fast_io::io::perrln(
			"wowlaunch: NtProtectVirtualMemory unavailable; the arch slot was not "
			"patched");
		return false;
	}

	void *region{reinterpret_cast<void *>(
		static_cast<::std::uintptr_t>(address))};
	::std::size_t region_size{sizeof(current)};
	::std::uint_least32_t old_protect{};
	if (protect(process, __builtin_addressof(region),
				__builtin_addressof(region_size), 0x04u /* PAGE_READWRITE */,
				__builtin_addressof(old_protect)) != 0)
	{
		::fast_io::io::perrln(
			"wowlaunch: could not make the arch slot writable; nothing was "
			"patched");
		return false;
	}

	constexpr ::fast_io::array<unsigned char, 8> x86_64_name{
		'x', '8', '6', '_', '6', '4', 0, 0};
	::std::size_t written{};
	bool const ok{
		::fast_io::win32::nt::NtWriteVirtualMemory(
			process, reinterpret_cast<void *>(static_cast<::std::uintptr_t>(
						 address)),
			const_cast<unsigned char *>(x86_64_name.data()),
			x86_64_name.size(), __builtin_addressof(written)) == 0 &&
		written == x86_64_name.size()};

	::std::uint_least32_t restored{};
	protect(process, __builtin_addressof(region),
			__builtin_addressof(region_size), old_protect,
			__builtin_addressof(restored));

	unsigned char check[8]{};
	::std::size_t check_got{};
	bool const verified{
		read_target(process, address, check, sizeof(check),
					__builtin_addressof(check_got)) &&
		check_got == sizeof(check) &&
		__builtin_memcmp(check, "x86_64", 6) == 0};
	if (ok && verified)
	{
		::fast_io::io::perrln(
			"wowlaunch: client arch slot rewritten to x86_64 (",
			::fast_io::mnp::hex0x(address), ", readback ok)");
	}
	else
	{
		::fast_io::io::perrln(
			"wowlaunch: arch slot write failed (wrote=", ok,
			" readback=", verified, ")");
	}
	return ok && verified;
}

// The product-type 4CC lives in the client's writable .data.  Its RVA is
// build/architecture specific, so instead of hardcoding the x64 RVA we read
// the target's PE sections and scan .data for "WoW\0".  On the x64 client this
// finds exactly one value, at the previously known RVA.  The same scan works
// for native ARM64, where the address differs.
void patch_cn_product(void *process, ::std::uint_least32_t pid, bool persist) throws
{
	::std::uint_least64_t image_base{};
	if (!target_image_base(process, pid, image_base))
	{
		::fast_io::io::perrln(
			"wowlaunch: could not find the client image base; the product type was not patched");
		return;
	}

	::fast_io::array<target_section, 64> sections{};
	::std::uint_least32_t section_count{};
	if (!read_target_sections(process, image_base, sections, section_count))
	{
		::fast_io::io::perrln(
			"wowlaunch: could not read the client PE sections; the product type was not patched");
		return;
	}

	bool has_data{};
	bool has_writable{};
	for (::std::uint_least32_t i{}; i != section_count; ++i)
	{
		if (__builtin_memcmp(sections[i].name, ".data", 6) == 0)
		{
			has_data = true;
		}
		if ((sections[i].chars & 0x80000000u) != 0)
		{
			has_writable = true;
		}
	}
	if (!has_writable)
	{
		::fast_io::io::perrln(
			"wowlaunch: the client has no writable sections; the product type was not patched");
		return;
	}


	constexpr ::std::size_t max_addresses{64};
	constexpr ::std::size_t chunk{64 * 1024};
	::fast_io::array<::std::uint_least64_t, max_addresses> addresses{};
	::std::size_t address_count{};
	bool saw_china{};
	bool scan_all{};
	bool announced{};

	auto scan = [&]() noexcept {
		::fast_io::array<unsigned char, chunk> buffer;
		for (::std::uint_least32_t s{}; s != section_count; ++s)
		{
			target_section const &sec{sections[s]};
			if ((sec.chars & 0x80000000u) == 0)
			{
				continue;
			}
			if (!scan_all && has_data && __builtin_memcmp(sec.name, ".data", 6) != 0)
			{
				continue;
			}
			::std::uint_least64_t const start{image_base + sec.va};
			::std::size_t scanned{};
			while (scanned < sec.vsz && address_count != max_addresses)
			{
				::std::size_t const want{
					sec.vsz - scanned < chunk ? sec.vsz - scanned : chunk};
				::std::size_t got{};
				if (!read_target(process, start + scanned, buffer.data(), want,
								 __builtin_addressof(got)) ||
					got == 0)
				{
					scanned += 0x1000;
					continue;
				}
				for (::std::size_t i{}; i + 4 <= got; ++i)
				{
					::std::uint_least32_t value{};
					__builtin_memcpy(&value, buffer.data() + i, sizeof(value));
					if (value == global_product)
					{
						::std::uint_least64_t const address{start + scanned + i};
						bool duplicate{};
						for (::std::size_t j{}; j != address_count; ++j)
						{
							if (addresses[j] == address)
							{
								duplicate = true;
								break;
							}
						}
						if (!duplicate && address_count != max_addresses)
						{
							addresses[address_count++] = address;
						}
					}
					else if (value == product_patch_value)
					{
						saw_china = true;
					}
				}
				scanned += got >= 4 ? got - 3 : got;
			}
		}
	};

	int corrections{};
	int iterations{};
	for (;;)
	{
		if (address_count == 0 && iterations >= 500)
		{
			scan_all = true;
		}
		if (address_count == 0 && (iterations % 100) == 0)
		{
			scan();
			if (!announced && address_count != 0)
			{
				::fast_io::io::perrln(
					"wowlaunch: CN product type located at ",
					::fast_io::mnp::hex0x(addresses[0]), " (", address_count,
					" candidate(s) in .data)");
				announced = true;
			}
			if (!announced && address_count == 0 && saw_china)
			{
				::fast_io::io::println(
					"wowlaunch: CN client already reports the WoWC product type; "
					"no product-type patch is needed on this build");
				announced = true;
			}
		}
		::std::uint_least32_t value{product_patch_value};
		for (::std::size_t i{}; i != address_count; ++i)
		{
			::std::uint_least32_t current{};
			::std::size_t got{};
			::std::size_t written{};
			if (!read_target(process, addresses[i], __builtin_addressof(current),
							 sizeof(current), __builtin_addressof(got)) ||
				current != product_patch_value)
			{
				if (::fast_io::win32::nt::NtWriteVirtualMemory(
						process, reinterpret_cast<void *>(
									 static_cast<::std::uintptr_t>(addresses[i])),
						__builtin_addressof(value), sizeof(value),
						__builtin_addressof(written)) == 0 &&
					written == sizeof(value))
				{
					++corrections;
				}
			}
		}
		::fast_io::win32::Sleep(10);
		if (::fast_io::win32::WaitForSingleObject(process, 0) == 0)
		{
			break;
		}
		++iterations;
		if (!persist && iterations >= 800)
		{
			break;
		}
	}

	if (address_count != 0)
	{
		::fast_io::io::println(
			"wowlaunch: CN product type patched (", address_count,
			" candidate(s), corrections ", corrections, ")");
	}
	else
	{
		::fast_io::io::println(
			"wowlaunch: CN product type not found (already WoWC or not initialized)");
	}
}

} // namespace

int main(int argc, char **argv)
try
{
	if (argc == 0)
	{
		return 1;
	}
	string_view const program{::fast_io::mnp::os_c_str(*argv)};
	options opt;

	for (int i{1}; i < argc; ++i)
	{
		string_view const arg{::fast_io::mnp::os_c_str(argv[i])};

		if (arg == "--region")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --region");
				return 2;
			}
			opt.region = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--product")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --product");
				return 2;
			}
			opt.product = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--uid")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --uid");
				return 2;
			}
			opt.uid = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--exe")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --exe");
				return 2;
			}
			opt.exe = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--cn-exe")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --cn-exe");
				return 2;
			}
			opt.cn_exe = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--global-on-cn")
		{
			opt.global_on_cn = true;
		}
		else if (arg == "--force-patch")
		{
			opt.force_patch = true;
		}
		else if (arg == "--spoof-x86-64")
		{
			opt.spoof_x86_64 = true;
		}
		else if (arg == "--product-word")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --product-word");
				return 2;
			}
			string_view const text{::fast_io::mnp::os_c_str(argv[i])};
			if (text.size() != 8)
			{
				::fast_io::io::perrln("--product needs 8 hex digits, e.g. 43576F57");
				return 2;
			}
			::std::uint_least32_t value{};
			for (::std::size_t k{}; k != 8; ++k)
			{
				int const digit{hex_digit(text[k])};
				if (digit < 0)
				{
					::fast_io::io::perrln("--product needs 8 hex digits");
					return 2;
				}
				value = (value << 4) | static_cast<::std::uint_least32_t>(digit);
			}
			product_patch_value = value;
		}
		else if (arg == "--build-key")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --build-key");
				return 2;
			}
			opt.build_key = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--fetch-token")
		{
			opt.fetch_token = true;
		}
		else if (arg == "--print-token-url")
		{
			opt.print_token_url = true;
		}
		else if (arg == "--token")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --token");
				return 2;
			}
			opt.token = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--token-stdin")
		{
			opt.token_stdin = true;
		}
		else if (arg == "--no-browser")
		{
			opt.no_browser = true;
		}
		else if (arg == "--no-clipboard")
		{
			opt.no_clipboard = true;
		}
		else if (arg == "--timeout")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --timeout");
				return 2;
			}
			opt.token_timeout = static_cast<::std::uint_least32_t>(
				::std::strtoul(argv[i], nullptr, 10));
		}
		else if (arg == "--game-account")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --game-account");
				return 2;
			}
			opt.game_account = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--locale")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --locale");
				return 2;
			}
			opt.locale = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--dir")
		{
			if (++i == argc)
			{
				::fast_io::io::perrln("missing value for --dir");
				return 2;
			}
			opt.dir = string_view{::fast_io::mnp::os_c_str(argv[i])};
		}
		else if (arg == "--launcher-login")
		{
			opt.launcher_login = true;
			opt.launcher_login_set = true;
		}
		else if (arg == "--no-launcher-login")
		{
			opt.launcher_login = false;
			opt.launcher_login_set = true;
		}
		else if (arg == "--no-wait")
		{
			opt.no_wait = true;
		}
		else if (arg == "--dry-run")
		{
			opt.dry_run = true;
		}
		else if (arg == "--check")
		{
			opt.check = true;
		}
		else if (arg == "-h" || arg == "--help")
		{
			usage(program);
			return 0;
		}
		else if (arg == "--")
		{
			opt.extra_index = i + 1;
			break;
		}
		else
		{
			::fast_io::io::perrln("unknown option: ", arg);
			usage(program);
			return 2;
		}
	}

	if (!opt.fetch_token && !opt.print_token_url &&
		(!opt.token.is_empty() || opt.token_stdin || opt.no_browser ||
		 opt.no_clipboard || !opt.game_account.is_empty() || !opt.locale.is_empty()))
	{
		::fast_io::io::perrln(
			"wowlaunch: token options require --fetch-token (or --print-token-url)");
		return 2;
	}

	if (opt.fetch_token || opt.print_token_url)
	{
		return fetch_web_token(opt);
	}

	::fast_io::array<::std::uint_least8_t, 16> selected_china_key{};
	for (::std::size_t i{}; i != selected_china_key.size(); ++i)
	{
		selected_china_key[i] = china_build_key[i];
	}
	if (!opt.build_key.is_empty() &&
		!parse_build_key(opt.build_key,
			::fast_io::index_span<::std::uint_least8_t, 16>{
				::fast_io::index_unchecked, selected_china_key.data()}))
	{
		::fast_io::io::perrln(
			"wowlaunch: --build-key must be 32 hexadecimal characters");
		return 2;
	}

	bool const token_present{registry_has_web_token(opt.product)};
	if (!opt.launcher_login_set)
	{
		opt.launcher_login = token_present;
	}

	string_view exe{opt.exe};
	bool patch_product{};
	bool need_alias{};
	if (is_cn(opt.region))
	{
		if (opt.global_on_cn)
		{
			need_alias = !same_name(path_basename(opt.exe), path_basename(opt.cn_exe));
			exe = need_alias ? opt.cn_exe : opt.exe;
			patch_product = true;
		}
		else
		{
			if (!has_path_separator(opt.cn_exe) && !file_exists(opt.dir, opt.cn_exe))
			{
				::fast_io::io::perrln(
					"wowlaunch: CN requires the China Release client (", opt.cn_exe, ").\n"
					"Use --global-on-cn to start the global client and patch its product type,\n"
					"or place the CN Wow.exe next to the global one as WowCN.exe.");
				return 1;
			}
			exe = opt.cn_exe;
		}
	}

	string_view const login_state{opt.launcher_login ? string_view{"yes"} : string_view{"no"}};
	string_view const token_state{token_present ? string_view{"present"} : string_view{"absent"}};
	string_view const patch_state{patch_product ? string_view{"yes"} : string_view{"no"}};
	::fast_io::io::println(
		"wowlaunch: region ", opt.region, ", exe ", exe,
		", launcher-login ", login_state, ", token ", token_state,
		", product-patch ", patch_state);

	if (patch_product)
	{
		::fast_io::io::perrln(
			"wowlaunch: --global-on-cn: starting the client on the CN path, "
			"patching the product type and substituting the CN world-auth build key "
			"on the auth thread. Keep the launcher running until the character "
			"screen is reached.");
	}

	if (opt.check || opt.dry_run)
	{
		return 0;
	}

	cn_alias alias{};
	if (need_alias)
	{
		alias = make_cn_alias(opt.dir, opt.exe, opt.cn_exe);
		if (!alias.active)
		{
			return 1;
		}
	}

	{
		// The game applies the last value of a CVar, so appending is enough and
		// avoids rewriting the user's configuration.
		u8string const dir_path{directory_path(opt.dir)};
		::fast_io::dir_file dir(dir_path);
		::fast_io::obuf_file config(::fast_io::at(dir), u8"WTF/Config.wtf", ::fast_io::open_mode::app);
		::fast_io::io::print(config, "SET portal \"", opt.region, "\"\r\n");
	}

	u16string const exe_w{widen(exe)};
	u16string const uid_w{widen(opt.uid)};
	::fast_io::win32_process_args_with_argv0 args{exe_w};

	if (opt.launcher_login)
	{
		args.append(::fast_io::win32_process_args_with_argv0{u"-launcherlogin"});
	}
	args.append(::fast_io::win32_process_args_with_argv0{u"-uid"});
	args.append(::fast_io::win32_process_args_with_argv0{uid_w});

	for (int i{opt.extra_index}; i != 0 && i < argc; ++i)
	{
		u16string const extra_w{widen(string_view{::fast_io::mnp::os_c_str(argv[i])})};
		args.append(::fast_io::win32_process_args_with_argv0{extra_w});
	}

	u16string cwd_w;
	char16_t const *cwd_ptr{};
	if (!opt.dir.is_empty())
	{
		cwd_w = widen(opt.dir);
		cwd_ptr = cwd_w.c_str();
	}

	::fast_io::win32::startupinfow si{};
	si.cb = sizeof(si);
	si.dwFlags = 0x00000100; // STARTF_USESTDHANDLES
	si.hStdInput = ::fast_io::win32_stdin().handle;
	si.hStdOutput = ::fast_io::win32_stdout().handle;
	si.hStdError = ::fast_io::win32_stderr().handle;
	::fast_io::win32::process_information pi{};

	if (!::fast_io::win32::CreateProcessW(nullptr, args.args.data(), nullptr, nullptr, 1, 0x00000400 /* CREATE_UNICODE_ENVIRONMENT */, nullptr, cwd_ptr, &si, &pi))
	{
		::fast_io::io::perrln("CreateProcessW failed, GetLastError=", ::fast_io::win32::GetLastError());
		return 1;
	}

	key_patch_state key_state{};
	key_state.china_key = selected_china_key;
	constexpr ::std::uint_least32_t key_workers{6};
	::fast_io::array<::fast_io::win32_file, key_workers> key_threads{
		::fast_io::win32_file{}, ::fast_io::win32_file{}, ::fast_io::win32_file{},
		::fast_io::win32_file{}, ::fast_io::win32_file{}, ::fast_io::win32_file{}};
	::fast_io::array<scan_worker_arg, key_workers> key_args{};
	::fast_io::win32_file key_refresh{};
	::fast_io::win32_file key_heap{};
	if (patch_product || opt.force_patch)
	{
		key_state.process = pi.hProcess;
		key_state.process_id = pi.dwProcessId;
		key_state.thread_access = 0x0040u; // THREAD_QUERY_INFORMATION
		if (void *const ntdll{::fast_io::win32::GetModuleHandleW(u"ntdll.dll")}; ntdll != nullptr)
		{
			key_state.next_thread = reinterpret_cast<nt_get_next_thread_type>(
				::fast_io::win32::GetProcAddress(ntdll, "NtGetNextThread"));
		}
		if (void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")}; kernel32 != nullptr)
		{
			key_state.create_snapshot = reinterpret_cast<create_snapshot_type>(
				::fast_io::win32::GetProcAddress(kernel32, "CreateToolhelp32Snapshot"));
			key_state.thread_first = reinterpret_cast<thread_walk_type>(
				::fast_io::win32::GetProcAddress(kernel32, "Thread32First"));
			key_state.thread_next = reinterpret_cast<thread_walk_type>(
				::fast_io::win32::GetProcAddress(kernel32, "Thread32Next"));
			key_state.open_thread = reinterpret_cast<open_thread_type>(
				::fast_io::win32::GetProcAddress(kernel32, "OpenThread"));
		}
		if (key_state.next_thread != nullptr || key_state.create_snapshot != nullptr)
		{
			key_refresh = ::fast_io::win32_file{::fast_io::win32::CreateThread(
				nullptr, 0, refresh_thread, __builtin_addressof(key_state), 0, nullptr)};
			for (::std::uint_least32_t i{}; i != key_workers; ++i)
			{
				key_args[i].state = __builtin_addressof(key_state);
				key_args[i].id = i;
				key_args[i].workers = key_workers;
				key_threads[i] = ::fast_io::win32_file{::fast_io::win32::CreateThread(
					nullptr, 0, scan_worker_thread, __builtin_addressof(key_args[i]), 0, nullptr)};
			}
			key_heap = ::fast_io::win32_file{::fast_io::win32::CreateThread(
				nullptr, 0, heap_worker_thread, __builtin_addressof(key_state), 0, nullptr)};
		}
	}

	if (opt.spoof_x86_64)
	{
		patch_arch_slot(pi.hProcess, pi.dwProcessId);
	}

	if (patch_product)
	{
		// The key scanner has to stay alive until the client exits, so the
		// alias can only be removed after this returns.
		patch_cn_product(pi.hProcess, pi.dwProcessId, true);
	}

	key_state.stop = 1;
	if (key_refresh)
	{
		::fast_io::win32::WaitForSingleObject(key_refresh.native_handle(), 0xFFFFFFFFu);
	}
	for (::std::uint_least32_t i{}; i != key_workers; ++i)
	{
		if (key_threads[i])
		{
			::fast_io::win32::WaitForSingleObject(key_threads[i].native_handle(), 0xFFFFFFFFu);
		}
	}
	if (key_heap)
	{
		::fast_io::win32::WaitForSingleObject(key_heap.native_handle(), 0xFFFFFFFFu);
	}
	if ((patch_product || opt.force_patch) && key_state.patched != 0)
	{
		::fast_io::io::println("wowlaunch: CN build key substituted on ",
							   key_state.patched, " slot(s) (stacks and writable memory)");
	}

	{
		::fast_io::win32_file process{pi.hProcess};
		::fast_io::win32_file thread{pi.hThread};
		if (!opt.no_wait || patch_product)
		{
			::fast_io::win32::WaitForSingleObject(process.native_handle(), 0xFFFFFFFFu);
		}
	}
	alias.release();
	if (alias.restore_failed())
	{
		::fast_io::io::perrln(
			"wowlaunch: could not restore the original WowCN.exe from ",
			"WowCN.exe.wowlaunch-real (GetLastError=",
			::fast_io::win32::GetLastError(), ")");
	}
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
