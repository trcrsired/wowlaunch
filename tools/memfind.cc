// memfind - find the per-build auth key in a running client by its documented
// shape instead of by its value.
//
// The client keeps many copies of the 80-byte SHA-512 input
//     KeyData[64] || buildKey[16]
// while it builds the world-auth proof (docs/KEY_RECOVERY.md, "Where the key
// appears": 263 of 271 KeyData copies were adjacent to the key on the 71319 CN
// client).  Both halves are random bytes, so the window looks like 80 bytes of
// uniform garbage, and the last 16 of them are the key.
//
// This tool walks every committed, readable private (or writable image) region
// of the target, looks for 80-byte windows that pass a randomness test, and
// counts the 16-byte tail values.  A real build key is reported dozens of
// times; a random tail of a shifted window is reported once.
//
// Usage: memfind <pid> [min_count]
//
// Output: "<count> <private_count> <first_address> <32 hex chars>"
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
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
constexpr ::std::size_t window{80};
constexpr ::std::size_t tail{16};
constexpr ::std::size_t table_slots{1u << 21};

struct entry
{
	::fast_io::array<::std::uint_least8_t, 16> value{};
	::std::uint_least64_t address{};
	::std::uint_least32_t count{};
	::std::uint_least32_t private_count{};
	bool used{};
};

::fast_io::array<entry, table_slots> table{};
::fast_io::array<::std::uint_least8_t, chunk_bytes + window> buffer{};

::std::uint_least64_t hash16(::std::uint_least8_t const *p) noexcept
{
	::std::uint_least64_t h{1469598103934665603ull};
	for (::std::size_t i{}; i != 16; ++i)
	{
		h ^= p[i];
		h *= 1099511628211ull;
	}
	return h;
}

bool key_like(::std::uint_least8_t const *p, unsigned min_distinct, unsigned max_zeros) noexcept
{
	bool seen[256]{};
	unsigned distinct{};
	unsigned zeros{};
	for (::std::size_t i{}; i != 16; ++i)
	{
		if (!seen[p[i]])
		{
			seen[p[i]] = true;
			++distinct;
		}
		if (p[i] == 0)
		{
			++zeros;
		}
	}
	return distinct >= min_distinct && zeros <= max_zeros;
}

void consider(::std::uint_least8_t const *p, ::std::uint_least64_t address, bool is_private) noexcept
{
	auto const h{hash16(p)};
	::std::size_t slot{static_cast<::std::size_t>(h & (table_slots - 1))};
	for (;;)
	{
		auto &e{table[slot]};
		if (!e.used)
		{
			e.used = true;
			__builtin_memcpy(e.value.data(), p, 16);
			e.address = address;
			e.count = 1;
			e.private_count = is_private ? 1u : 0u;
			return;
		}
		if (__builtin_memcmp(e.value.data(), p, 16) == 0)
		{
			++e.count;
			if (is_private)
			{
				++e.private_count;
			}
			return;
		}
		slot = (slot + 1) & (table_slots - 1);
	}
}

bool readable(::std::uint_least32_t protect) noexcept
{
	auto const base{protect & 0xFFu};
	if (base == 0x01u /*PAGE_NOACCESS*/ || protect == 0)
	{
		return false;
	}
	return (protect & 0x100u /*PAGE_GUARD*/) == 0;
}

bool writable(::std::uint_least32_t protect) noexcept
{
	auto const base{protect & 0xFFu};
	return base == 0x04u || base == 0x08u || base == 0x40u || base == 0x80u;
}

// Scan one contiguous block; returns the number of 80-byte windows tested.
::std::size_t scan_block(::std::uint_least8_t const *p, ::std::size_t n,
						 ::std::uint_least64_t base, bool is_private,
						 ::std::size_t &hits) noexcept
{
	if (n < window)
	{
		return 0;
	}
	::std::size_t counts[256]{};
	unsigned distinct{};
	unsigned zeros{};
	for (::std::size_t i{}; i != window; ++i)
	{
		auto const b{p[i]};
		if (counts[b]++ == 0)
		{
			++distinct;
		}
		if (b == 0)
		{
			++zeros;
		}
	}
	::std::size_t tested{};
	for (::std::size_t i{};; ++i)
	{
		++tested;
		if (distinct >= 55 && zeros <= 2)
		{
			auto const *t{p + i + (window - tail)};
			if (key_like(t, 10, 4))
			{
				consider(t, base + static_cast<::std::uint_least64_t>(i + (window - tail)), is_private);
				++hits;
			}
		}
		if (i + window == n)
		{
			break;
		}
		auto const out{p[i]};
		if (--counts[out] == 0)
		{
			--distinct;
		}
		if (out == 0)
		{
			--zeros;
		}
		auto const in{p[i + window]};
		if (counts[in]++ == 0)
		{
			++distinct;
		}
		if (in == 0)
		{
			++zeros;
		}
	}
	return tested;
}

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 2)
	{
		::fast_io::io::perrln("usage: memfind <pid> [min_count] [outfile]");
		return 2;
	}
	auto const pid{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]))};
	unsigned const min_count{argc > 2 ? ::fast_io::to<unsigned>(::fast_io::mnp::os_c_str(argv[2])) : 2u};
	char const *const out_path{argc > 3 ? argv[3] : "memfind.txt"};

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
	if (open_process == nullptr || virtual_query == nullptr)
	{
		::fast_io::io::perrln("missing exports");
		return 1;
	}

	void *const process{open_process(0x0010u /*PROCESS_VM_READ*/ | 0x1000u /*QUERY_LIMITED*/, false, pid)};
	if (process == nullptr)
	{
		::fast_io::io::perrln("OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const guard{process};

	::std::size_t regions{};
	::std::size_t scanned{};
	::std::size_t tested_total{};
	::std::size_t hits{};

	for (::std::uint_least64_t address{}; address != 0x7FFFFFFF0000ull;)
	{
		memory_basic_information info{};
		if (virtual_query(process, reinterpret_cast<void const *>(static_cast<::std::uintptr_t>(address)),
						  __builtin_addressof(info), sizeof(info)) == 0)
		{
			break;
		}
		if (info.region_size == 0)
		{
			break;
		}
		auto const next{address + info.region_size};
		bool const usable{info.state == 0x1000u /*MEM_COMMIT*/ && readable(info.protect) &&
						  (info.type != 0x1000000u /*MEM_IMAGE*/ || writable(info.protect)) && info.type != 0x40000u /*MEM_MAPPED*/};
		if (usable)
		{
			bool const is_private{info.type == 0x20000u /*MEM_PRIVATE*/};
			++regions;
			::std::size_t carry{};
			for (::std::uint_least64_t offset{}; offset < info.region_size;)
			{
				auto const want{static_cast<::std::size_t>(
					(info.region_size - offset < chunk_bytes) ? (info.region_size - offset) : chunk_bytes)};
				::std::size_t got{};
				auto const status{::fast_io::win32::nt::NtReadVirtualMemory(
					process,
					reinterpret_cast<void *>(static_cast<::std::uintptr_t>(address + offset)),
					buffer.data() + carry, want, __builtin_addressof(got))};
				if (status != 0 || got == 0)
				{
					carry = 0;
					offset += want;
					continue;
				}
				auto const total{carry + got};
				tested_total += scan_block(buffer.data(), total, address + offset - carry,
										   is_private, hits);
				scanned += got;
				carry = total < (window - 1) ? total : (window - 1);
				__builtin_memmove(buffer.data(), buffer.data() + total - carry, carry);
				offset += got;
			}
		}
		address = next;
	}

	// Collect and sort by count.
	constexpr ::std::size_t max_report{4096};
	::fast_io::array<::std::size_t, max_report> order{};
	::std::size_t reported{};
	for (::std::size_t i{}; i != table_slots; ++i)
	{
		if (!table[i].used || table[i].count < min_count)
		{
			continue;
		}
		if (reported == max_report)
		{
			break;
		}
		order[reported++] = i;
	}
	for (::std::size_t i{1}; i < reported; ++i)
	{
		auto const key{table[order[i]].count};
		::std::size_t j{i};
		while (j != 0 && table[order[j - 1]].count < key)
		{
			order[j] = order[j - 1];
			--j;
		}
		order[j] = order[i];
	}

	::fast_io::u8obuf_file out{::fast_io::mnp::os_c_str(out_path), ::fast_io::open_mode::out};
	::fast_io::io::println(out, u8"# pid=", pid, u8" regions=", regions, u8" scanned=", scanned,
						   u8" windows=", tested_total, u8" hits=", hits,
						   u8" candidates=", reported);
	for (::std::size_t i{}; i != (reported < 60 ? reported : 60); ++i)
	{
		auto const &e{table[order[i]]};
		::fast_io::array<char8_t, 33> text{};
		::fast_io::index_span<char8_t, 33> hex{::fast_io::containers::index_unchecked, text.data()};
		constexpr char8_t digits[] = u8"0123456789abcdef";
		for (::std::size_t b{}; b != 16; ++b)
		{
			hex[2 * b] = digits[e.value[b] >> 4];
			hex[2 * b + 1] = digits[e.value[b] & 15];
		}
		hex[32] = u8'\0';
		::fast_io::io::println(out, e.count, u8" ", e.private_count, u8" ",
							   ::fast_io::mnp::hex0x(e.address), u8" ",
							   ::fast_io::containers::basic_string_view<char8_t>{hex.data(), 32});
	}
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
