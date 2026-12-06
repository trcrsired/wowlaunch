// anchorfind - locate world-auth anchors in a running client.
//
//   anchorfind <pid> seed [outfile]
//       find every copy of AuthCheckSeed and dump 128 bytes around each one.
//       A copy that is not the read-only copy in the image is the proof
//       message buffer  lc[32] || sc[32] || seed[32].
//
//   anchorfind <pid> value <hex32> [outfile]
//       find every copy of a 32-byte value (e.g. localChallenge taken from the
//       seed context) and dump 0x400 bytes around each one.  The packet buffer
//       has localChallenge at +0x28 and the 24-byte digest at +0x48; the
//       connection object has it at +0x231 with serverChallenge at +0x251 and
//       KeyData at -0x229 (x64 layout, docs/KEY_RECOVERY.md).
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
#include <fast_io_dsal/string_view.h>
#include <fast_io_dsal/index_span.h>

namespace
{

using open_process_type = void *(*)(::std::uint_least32_t, int, ::std::uint_least32_t) noexcept;
using virtual_query_type = ::std::size_t (*)(void *, void const *, void *, ::std::size_t) noexcept;

struct memory_basic_information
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

constexpr ::std::size_t chunk_bytes{4u << 20};
constexpr ::std::size_t needle_bytes{32};
constexpr ::std::size_t context_bytes{0x400};
constexpr ::std::size_t before_bytes{0x300};

::fast_io::array<::std::uint_least8_t, chunk_bytes + context_bytes> buffer{};

bool readable(::std::uint_least32_t protect) noexcept
{
	auto const base{protect & 0xFFu};
	return base != 0x01u && protect != 0 && (protect & 0x100u) == 0;
}

bool writable(::std::uint_least32_t protect) noexcept
{
	auto const base{protect & 0xFFu};
	return base == 0x04u || base == 0x08u || base == 0x40u || base == 0x80u;
}

void write_hex(::fast_io::u8obuf_file &out, ::std::uint_least8_t const *p, ::std::size_t n) throws
{
	constexpr char8_t digits[] = u8"0123456789abcdef";
	for (::std::size_t i{}; i != n; ++i)
	{
		::fast_io::array<char8_t, 3> b{};
		b[0] = digits[p[i] >> 4];
		b[1] = digits[p[i] & 15];
		b[2] = u8' ';
		::fast_io::io::print(out, ::fast_io::containers::basic_string_view<char8_t>{b.data(), 3});
	}
}

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 3)
	{
		::fast_io::io::perrln("usage: anchorfind <pid> seed|value [hex32] [outfile]");
		return 2;
	}
	auto const pid{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]))};
	bool const seed_mode{argv[2][0] == 's' && argv[2][1] == 'e' && argv[2][2] == 'e' && argv[2][3] == 'd' && argv[2][4] == 0};

	::fast_io::array<::std::uint_least8_t, 32> needle{};
	if (seed_mode)
	{
		constexpr char const *seed_hex{"de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0"};
		for (::std::size_t i{}; i != 32; ++i)
		{
			auto const hex_digit{[](char c) -> unsigned {
				return c <= '9' ? static_cast<unsigned>(c - '0')
								: static_cast<unsigned>((c | 0x20) - 'a' + 10);
			}};
			needle[i] = static_cast<::std::uint_least8_t>(
				(hex_digit(seed_hex[2 * i]) << 4) | hex_digit(seed_hex[2 * i + 1]));
		}
	}
	else
	{
		if (argc < 4)
		{
			::fast_io::io::perrln("usage: anchorfind <pid> value <hex32> [outfile]");
			return 2;
		}
		char const *hex{argv[3]};
		for (::std::size_t i{}; i != 32; ++i)
		{
			auto const hex_digit{[](char c) -> unsigned {
				return c <= '9' ? static_cast<unsigned>(c - '0')
								: static_cast<unsigned>((c | 0x20) - 'a' + 10);
			}};
			needle[i] = static_cast<::std::uint_least8_t>(
				(hex_digit(hex[2 * i]) << 4) | hex_digit(hex[2 * i + 1]));
		}
	}
	char const *out_path{argc > (seed_mode ? 3 : 4) ? argv[(seed_mode ? 3 : 4)] : "anchor.txt"};

	void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")};
	if (kernel32 == nullptr)
	{
		::fast_io::io::perrln("no kernel32");
		return 1;
	}
	auto const open_process{reinterpret_cast<open_process_type>(
		::fast_io::win32::GetProcAddress(kernel32, "OpenProcess"))};
	auto const virtual_query{reinterpret_cast<virtual_query_type>(
		::fast_io::win32::GetProcAddress(kernel32, "VirtualQueryEx"))};
	void *const process{open_process(0x0010u | 0x1000u, false, pid)};
	if (process == nullptr)
	{
		::fast_io::io::perrln("OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const guard{process};
	::fast_io::u8obuf_file out{::fast_io::mnp::os_c_str(out_path), ::fast_io::open_mode::out};

	::std::size_t found{};
	::std::size_t scanned{};
	for (::std::uint_least64_t address{}; address != 0x7FFFFFFF0000ull;)
	{
		memory_basic_information info{};
		if (virtual_query(process, reinterpret_cast<void const *>(static_cast<::std::uintptr_t>(address)),
						  __builtin_addressof(info), sizeof(info)) == 0 ||
			info.region_size == 0)
		{
			break;
		}
		auto const next{address + info.region_size};
		bool const usable{info.state == 0x1000u && readable(info.protect) &&
						  (info.type != 0x1000000u || writable(info.protect))};
		if (usable)
		{
			::std::size_t carry{};
			for (::std::uint_least64_t offset{}; offset < info.region_size;)
			{
				auto const want{static_cast<::std::size_t>(
					(info.region_size - offset < chunk_bytes) ? (info.region_size - offset) : chunk_bytes)};
				::std::size_t got{};
				if (::fast_io::win32::nt::NtReadVirtualMemory(
						process,
						reinterpret_cast<void *>(static_cast<::std::uintptr_t>(address + offset)),
						buffer.data() + carry, want, __builtin_addressof(got)) != 0 ||
					got == 0)
				{
					carry = 0;
					offset += want;
					continue;
				}
				auto const total{carry + got};
				scanned += got;
				::std::uint_least64_t const block_base{address + offset - carry};
				for (::std::size_t i{}; i + needle_bytes <= total; ++i)
				{
					if (__builtin_memcmp(buffer.data() + i, needle.data(), needle_bytes) != 0)
					{
						continue;
					}
					++found;
					::std::uint_least64_t const at{block_base + i};
					::fast_io::io::println(out, u8"# hit=", found, u8" at=",
										   ::fast_io::mnp::hex0x(at), u8" region_type=", info.type,
										   u8" protect=", ::fast_io::mnp::hex0x(info.protect));
					if (seed_mode)
					{
						// 128 bytes before and after the match, so the
						// lc || sc || seed layout is visible.
						if (i >= 128)
						{
							::fast_io::io::print(out, u8"  before ");
							write_hex(out, buffer.data() + i - 128, 128);
							::fast_io::io::println(out);
						}
						if (i + needle_bytes + 128 <= total)
						{
							::fast_io::io::print(out, u8"  after  ");
							write_hex(out, buffer.data() + i + needle_bytes, 128);
							::fast_io::io::println(out);
						}
					}
					else
					{
						auto const start{(i >= before_bytes) ? (i - before_bytes) : 0zu};
						auto const end{(i + context_bytes <= total) ? (i + context_bytes) : total};
						::std::uint_least64_t const dump_base{block_base + start};
						::fast_io::io::println(out, u8"  dump_base=", ::fast_io::mnp::hex0x(dump_base),
											   u8" len=", end - start);
						for (auto p{start}; p != end; p += 16)
						{
							auto const n{(end - p < 16) ? (end - p) : 16zu};
							write_hex(out, buffer.data() + p, n);
							::fast_io::io::println(out);
						}
					}
				}
				carry = total < (needle_bytes - 1) ? total : (needle_bytes - 1);
				__builtin_memmove(buffer.data(), buffer.data() + total - carry, carry);
				offset += got;
			}
		}
		address = next;
	}
	::fast_io::io::println(out, u8"# scanned=", scanned, u8" found=", found);
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
