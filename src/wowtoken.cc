// wowtoken - obtain and store a Battle.net WEB_TOKEN without the desktop app.
//
// Opens the official Battle.net/NetEase login page in the default browser,
// waits for the user to copy the CN-<hex>-<accountid> token from the ST=...
// redirect, protects it with Windows DPAPI (current user + Battle.net's fixed
// entropy), and writes it to the same registry value Battle.net uses.
//
// https://github.com/trcrsired/wowlaunch

#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/string.h>
#include <fast_io_dsal/string_view.h>
#include <fast_io_hosted/platforms/win32/api/apis.h>
#include <fast_io_hosted/platforms/nt/nt_api.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{

using ::fast_io::string_view;
using ::fast_io::u16string;
using ::fast_io::u8string;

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

u16string widen(string_view s) throws
{
	return ::fast_io::basic_general_concat<false, char16_t, u16string>(
		::fast_io::mnp::code_cvt(s));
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
	char a{token[0]}, b{token[1]};
	if (a >= 'a' && a <= 'z') a = static_cast<char>(a - 'a' + 'A');
	if (b >= 'a' && b <= 'z') b = static_cast<char>(b - 'a' + 'A');
	if (region.size() == 2)
	{
		char r0{region[0]}, r1{region[1]};
		if (r0 >= 'a' && r0 <= 'z') r0 = static_cast<char>(r0 - 'a' + 'A');
		if (r1 >= 'a' && r1 <= 'z') r1 = static_cast<char>(r1 - 'a' + 'A');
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

void usage() throws
{
	::fast_io::io::println(
		"wowtoken - store a Battle.net WEB_TOKEN without the desktop app\n"
		"\n"
		"Usage: wowtoken [options]\n"
		"\n"
		"Options:\n"
		"  --product NAME     launch-options key / login app code (default: WoW,\n"
		"                     use WoWC for Classic)\n"
		"  --region NAME      US, EU, KR, TW, CN (default: US)\n"
		"  --game-account N   set GAME_ACCOUNT (e.g. WoW2)\n"
		"  --locale NAME      set LOCALE and LOCALE_AUDIO\n"
		"  --token TOKEN      use TOKEN instead of the clipboard (unsafe: shell\n"
		"                     history)\n"
		"  --stdin            read the token from standard input\n"
		"  --no-browser       do not open the login page\n"
		"  --no-clipboard     do not poll the clipboard\n"
		"  --timeout SECONDS  clipboard timeout (default: 300)\n"
		"  --print-url        print the login URL and exit\n"
		"  --launch           start wowlaunch.exe --region NAME (CN adds --global-on-cn)\n"
		"  -h, --help         this help\n"
		"\n"
		"The token is a credential. Do not share it. The tool clears the\n"
		"clipboard after reading a token.");
}

struct options
{
	string_view product{"WoW"};
	string_view region{"US"};
	string_view game_account{};
	string_view locale{};
	string_view token{};
	bool stdin_token{};
	bool no_browser{};
	bool no_clipboard{};
	bool print_url{};
	bool launch{};
	::std::uint_least32_t timeout_seconds{300};
};

bool start_wowlaunch(string_view region) throws
{
	u16string args{u"wowlaunch.exe --region "};
	args.append(widen(region));
	if (region == "CN" || region == "cn")
	{
		args.append(u" --global-on-cn");
	}
	::fast_io::win32::startupinfow si{};
	si.cb = sizeof(si);
	::fast_io::win32::process_information pi{};
	if (!::fast_io::win32::CreateProcessW(nullptr, args.data(), nullptr, nullptr, 1,
										  0, nullptr, nullptr, &si, &pi))
	{
		return false;
	}
	::fast_io::win32::CloseHandle(pi.hThread);
	::fast_io::win32::CloseHandle(pi.hProcess);
	return true;
}

} // namespace

int main(int argc, char **argv)
try
{
	options opt;

	for (int i{1}; i < argc; ++i)
	{
		string_view const arg{::fast_io::mnp::os_c_str(argv[i])};
		auto need_value = [&](char const *what) -> string_view {
			if (++i == argc)
			{
				::fast_io::io::perrln("wowtoken: missing value for ", string_view{::fast_io::mnp::os_c_str(what)});
				::std::exit(2);
			}
			return string_view{::fast_io::mnp::os_c_str(argv[i])};
		};
		if (arg == "--product")
		{
			opt.product = need_value("--product");
		}
		else if (arg == "--region")
		{
			opt.region = need_value("--region");
		}
		else if (arg == "--game-account")
		{
			opt.game_account = need_value("--game-account");
		}
		else if (arg == "--locale")
		{
			opt.locale = need_value("--locale");
		}
		else if (arg == "--token")
		{
			opt.token = need_value("--token");
		}
		else if (arg == "--stdin")
		{
			opt.stdin_token = true;
		}
		else if (arg == "--no-browser")
		{
			opt.no_browser = true;
		}
		else if (arg == "--no-clipboard")
		{
			opt.no_clipboard = true;
		}
		else if (arg == "--print-url")
		{
			opt.print_url = true;
		}
		else if (arg == "--launch")
		{
			opt.launch = true;
		}
		else if (arg == "--timeout")
		{
			opt.timeout_seconds = static_cast<::std::uint_least32_t>(
				::std::strtoul(need_value("--timeout").data(), nullptr, 10));
		}
		else if (arg == "-h" || arg == "--help")
		{
			usage();
			return 0;
		}
		else
		{
			::fast_io::io::perrln("wowtoken: unknown option: ", arg);
			usage();
			return 2;
		}
	}

	u16string const url{login_url(opt.region, opt.product)};
	if (opt.print_url)
	{
		::fast_io::io::println(::fast_io::mnp::code_cvt(url));
		return 0;
	}

	win_api api{};
	if (!load_api(api))
	{
		::fast_io::io::perrln("wowtoken: could not load advapi32/crypt32/user32/kernel32");
		return 1;
	}

	if (!opt.no_browser)
	{
		::fast_io::io::println("wowtoken: opening the official login page...");
		::fast_io::io::println("  ", ::fast_io::mnp::code_cvt(url));
		::fast_io::win32::ShellExecuteW(nullptr, u"open", url.c_str(), nullptr, nullptr,
										sw_shownormal);
		::fast_io::io::println(
			"wowtoken: log in, then copy the token from the address bar.\n"
			"wowtoken: it looks like CN-<hex>-<accountid> (ST=... in the URL).");
	}

	char token_buf[512]{};
	string_view token{};
	if (!opt.token.is_empty())
	{
		token = opt.token;
	}
	else if (opt.stdin_token)
	{
		::fast_io::io::println("wowtoken: paste the token and press Enter:");
		if (::std::fgets(token_buf, sizeof(token_buf), stdin) == nullptr)
		{
			::fast_io::io::perrln("wowtoken: no token read");
			return 1;
		}
		::std::size_t n{::std::strlen(token_buf)};
		while (n != 0 && (token_buf[n - 1] == '\n' || token_buf[n - 1] == '\r' ||
						  token_buf[n - 1] == ' ' || token_buf[n - 1] == '\t'))
		{
			token_buf[--n] = 0;
		}
		token = string_view{token_buf, n};
	}
	else if (!opt.no_clipboard)
	{
		::fast_io::io::println(
			"wowtoken: waiting for the token on the clipboard (timeout ",
			opt.timeout_seconds, "s)...");
		::std::uint_least32_t waited{};
		bool got{};
		while (waited <= opt.timeout_seconds * 1000u)
		{
			if (read_clipboard(api, token_buf, sizeof(token_buf)))
			{
				string_view candidate{token_buf};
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
				"wowtoken: timed out; rerun with --stdin or --token, or copy the "
				"token and try again");
			return 1;
		}
		::fast_io::io::println("wowtoken: token detected on the clipboard");
	}
	else
	{
		::fast_io::io::perrln("wowtoken: no token source (use --stdin, --token, or clipboard)");
		return 2;
	}

	if (!valid_token(token, opt.region))
	{
		::fast_io::io::perrln(
			"wowtoken: the token is not in <REGION>-<hex>-<accountid> form");
		return 1;
	}

	// Battle.net protects WEB_TOKEN with DPAPI (CurrentUser) and this fixed
	// 16-byte entropy.
	static unsigned char const entropy[16]{
		0xc8, 0x76, 0xf4, 0xae, 0x4c, 0x95, 0x2e, 0xfe,
		0xf2, 0xfa, 0x0f, 0x54, 0x19, 0xc0, 0x9c, 0x43};
	data_blob plain{static_cast<::std::uint_least32_t>(token.size()),
					reinterpret_cast<unsigned char *>(const_cast<char *>(token.data()))};
	data_blob ent{sizeof(entropy), const_cast<unsigned char *>(entropy)};
	data_blob protected_blob{};
	if (api.crypt_protect(&plain, nullptr, &ent, nullptr, nullptr, 0,
						  &protected_blob) == 0)
	{
		::fast_io::io::perrln("wowtoken: CryptProtectData failed, error ",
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
		::fast_io::io::perrln("wowtoken: RegCreateKeyExW failed, error ",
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
					data_blob check_ent{sizeof(entropy), const_cast<unsigned char *>(entropy)};
					data_blob check_out{};
					int const unprotect_status{api.crypt_unprotect(
						&check_in, nullptr, &check_ent, nullptr, nullptr, 0, &check_out)};
					if (unprotect_status != 0)
					{
						verified = check_out.cbData == token.size() &&
								   ::std::memcmp(check_out.pbData, token.data(),
												 token.size()) == 0;
						api.local_free(check_out.pbData);
					}
					else
					{
						::fast_io::io::perrln(
							"wowtoken: DPAPI verify failed, error ",
							::fast_io::win32::GetLastError(), ", size=", size,
							", token=", token.size());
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
		::fast_io::io::perrln("wowtoken: could not write/verify the registry, error ",
							  ::fast_io::win32::GetLastError());
		return 1;
	}

	if (!opt.token.is_empty() || opt.stdin_token)
	{
		// Nothing to clear: the token did not come from the clipboard.
	}
	else
	{
		clear_clipboard(api);
	}

	bool const is_cn{opt.region == "CN" || opt.region == "cn"};
	if (is_cn)
	{
		::fast_io::io::println(
			"wowtoken: WEB_TOKEN stored for '", opt.product, "' (region ",
			opt.region, "). Run: wowlaunch.exe --region ", opt.region,
			" --global-on-cn");
	}
	else
	{
		::fast_io::io::println(
			"wowtoken: WEB_TOKEN stored for '", opt.product, "' (region ",
			opt.region, "). Run: wowlaunch.exe --region ", opt.region);
	}

	if (opt.launch)
	{
		if (!start_wowlaunch(opt.region))
		{
			::fast_io::io::perrln("wowtoken: could not start wowlaunch.exe, error ",
								  ::fast_io::win32::GetLastError());
			return 1;
		}
	}
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
