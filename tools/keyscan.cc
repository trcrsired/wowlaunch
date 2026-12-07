// keyscan - list every copy of a 16-byte needle inside a live process, fast.
//
//   keyscan <pid> <hex32> [--writable] [--loops N] [--interval ms] [--ctx bytes]
//
// Every hit is printed with a timestamp, the virtual address, the allocation
// base and the offset inside it, the region type/protect, and an optional hex
// context window.  With --loops the process is rescanned and only addresses
// that were not seen before are printed, which makes it easy to watch a value
// appear at connection time.
//
// Formatting goes through fast_io: stdio printf is too slow to keep up with a
// full-process scan loop.
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>

namespace
{

using open_process_type = void *(*)(::std::uint_least32_t, int, ::std::uint_least32_t) noexcept;
using virtual_query_type = ::std::size_t (*)(void *, void const *, void *, ::std::size_t) noexcept;

struct local_time
{
	::std::uint_least16_t year{};
	::std::uint_least16_t month{};
	::std::uint_least16_t weekday{};
	::std::uint_least16_t day{};
	::std::uint_least16_t hour{};
	::std::uint_least16_t minute{};
	::std::uint_least16_t second{};
	::std::uint_least16_t milliseconds{};
};

using get_local_time_type = void (*)(local_time *) noexcept;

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
constexpr ::std::size_t max_needle{64};
constexpr ::std::size_t max_seen{65536};

::fast_io::array<::std::uint_least8_t, chunk_bytes + 16> buffer{};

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

bool same(char const *a, char const *b) noexcept
{
	while (*a != 0 && *a == *b)
	{
		++a;
		++b;
	}
	return *a == *b;
}

void print_byte(::std::uint_least8_t value) throws
{
	constexpr char digits[] = "0123456789abcdef";
	char text[4]{' ', digits[value >> 4], digits[value & 15], 0};
	::fast_io::io::print(::fast_io::mnp::os_c_str(text, 3));
}

struct scan_state
{
	void *process{};
	::std::uint_least32_t pid{};
	::fast_io::array<::std::uint_least64_t, max_seen> seen{};
	::std::size_t seen_count{};
	::fast_io::array<::std::uint_least8_t, max_needle> needle{};
	::std::size_t needle_bytes{16};
	::std::size_t context{};
	bool writable_only{};

	bool remember(::std::uint_least64_t at) noexcept
	{
		for (::std::size_t i{}; i != seen_count; ++i)
		{
			if (seen[i] == at)
			{
				return false;
			}
		}
		if (seen_count != max_seen)
		{
			seen[seen_count++] = at;
		}
		return true;
	}

	void stamp() throws
	{
		local_time now{};
		if (auto const get_local_time{reinterpret_cast<get_local_time_type>(::fast_io::win32::GetProcAddress(
				::fast_io::win32::GetModuleHandleW(u"kernel32.dll"), "GetLocalTime"))})
		{
			get_local_time(__builtin_addressof(now));
		}
		::fast_io::io::print('[', static_cast<unsigned>(now.hour), ':', static_cast<unsigned>(now.minute), ':',
							 static_cast<unsigned>(now.second), '.', static_cast<unsigned>(now.milliseconds), "] ");
	}

	void dump_context(::std::uint_least8_t const *base, ::std::size_t total, ::std::size_t match,
					  ::std::uint_least64_t block_base) throws
	{
		if (context == 0)
		{
			return;
		}
		auto const back{match < context ? match : context};
		auto const tail{total - match - needle_bytes};
		auto const forward{tail < context ? tail : context};
		::fast_io::io::print("    ctx ", ::fast_io::mnp::hex0x(block_base + match - back), ':');
		for (::std::size_t i{match - back}; i != match + needle_bytes + forward; ++i)
		{
			print_byte(base[i]);
		}
		::fast_io::io::print("\n    txt ");
		auto const stop{match + needle_bytes + forward};
		for (::std::size_t at{match - back}; at != stop;)
		{
			::std::size_t const left{stop - at};
			::std::size_t const take{left < 200 ? left : 200};
			char text[201]{};
			for (::std::size_t i{}; i != take; ++i)
			{
				auto const c{base[at + i]};
				text[i] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '.';
			}
			::fast_io::io::print(::fast_io::mnp::os_c_str(text, take));
			at += take;
		}
		::fast_io::io::print("\n");
	}
};

void one_pass(scan_state &state) throws
{
	auto const virtual_query{reinterpret_cast<virtual_query_type>(
		::fast_io::win32::GetProcAddress(::fast_io::win32::GetModuleHandleW(u"kernel32.dll"), "VirtualQueryEx"))};
	if (virtual_query == nullptr)
	{
		return;
	}
	for (::std::uint_least64_t address{}; address != 0x7FFFFFFF0000ull;)
	{
		memory_basic_information info{};
		if (virtual_query(state.process, reinterpret_cast<void const *>(static_cast<::std::uintptr_t>(address)),
						  __builtin_addressof(info), sizeof(info)) == 0 ||
			info.region_size == 0)
		{
			break;
		}
		auto const next{address + info.region_size};
		bool const usable{info.state == 0x1000u && readable(info.protect) &&
						  (!state.writable_only || writable(info.protect))};
		if (usable)
		{
			::std::size_t carry{};
			for (::std::uint_least64_t offset{}; offset < info.region_size;)
			{
				auto const want{static_cast<::std::size_t>(
					(info.region_size - offset < chunk_bytes) ? (info.region_size - offset) : chunk_bytes)};
				::std::size_t got{};
				if (::fast_io::win32::nt::NtReadVirtualMemory(
						state.process,
						reinterpret_cast<void *>(static_cast<::std::uintptr_t>(address + offset)),
						buffer.data() + carry, want, __builtin_addressof(got)) != 0 ||
					got == 0)
				{
					carry = 0;
					offset += want;
					continue;
				}
				auto const total{carry + got};
				::std::uint_least64_t const block_base{address + offset - carry};
				for (::std::size_t i{}; i + state.needle_bytes <= total; ++i)
				{
					if (__builtin_memcmp(buffer.data() + i, state.needle.data(), state.needle_bytes) != 0)
					{
						continue;
					}
					::std::uint_least64_t const at{block_base + i};
					if (state.remember(at))
					{
						state.stamp();
						::fast_io::io::print("HIT ", ::fast_io::mnp::hex0x(at),
											 " alloc=", ::fast_io::mnp::hex0x(
															reinterpret_cast<::std::uintptr_t>(info.allocation_base)),
											 " off=", ::fast_io::mnp::hex0x(
														  at - reinterpret_cast<::std::uintptr_t>(info.allocation_base)),
											 " size=", ::fast_io::mnp::hex0x(info.region_size),
											 " type=", ::fast_io::mnp::hex0x(info.type),
											 " protect=", ::fast_io::mnp::hex0x(info.protect));
						state.dump_context(buffer.data(), total, i, block_base);
					}
				}
				carry = total < (state.needle_bytes - 1) ? total : (state.needle_bytes - 1);
				__builtin_memmove(buffer.data(), buffer.data() + total - carry, carry);
				offset += got;
			}
		}
		address = next;
	}
}

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 3)
	{
		::fast_io::io::perrln("usage: keyscan <pid> <hex32> [--writable] [--loops N] [--interval ms] [--ctx bytes]");
		return 2;
	}
	scan_state state{};
	state.pid = ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]));
	char const *hex{argv[2]};
	if (auto const len{__builtin_strlen(hex)}; len == 0 || (len & 1) != 0 || len > 2 * max_needle)
	{
		::fast_io::io::perrln("need an even number of hex digits (up to 64 bytes)");
		return 2;
	}
	auto const hex_digit{[](char c) -> unsigned {
		return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>((c | 0x20) - 'a' + 10);
	}};
	state.needle_bytes = __builtin_strlen(hex) / 2;
	for (::std::size_t i{}; i != state.needle_bytes; ++i)
	{
		state.needle[i] = static_cast<::std::uint_least8_t>((hex_digit(hex[2 * i]) << 4) | hex_digit(hex[2 * i + 1]));
	}

	::std::uint_least32_t loops{1};
	::std::uint_least32_t interval{500};
	for (int i{3}; i < argc; ++i)
	{
		if (same(argv[i], "--writable"))
		{
			state.writable_only = true;
		}
		else if (same(argv[i], "--loops") && i + 1 < argc)
		{
			loops = ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[++i]));
		}
		else if (same(argv[i], "--interval") && i + 1 < argc)
		{
			interval = ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[++i]));
		}
		else if (same(argv[i], "--ctx") && i + 1 < argc)
		{
			state.context = ::fast_io::to<::std::size_t>(::fast_io::mnp::os_c_str(argv[++i]));
		}
	}

	auto const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")};
	if (kernel32 == nullptr)
	{
		::fast_io::io::perrln("no kernel32");
		return 1;
	}
	auto const open_process{reinterpret_cast<open_process_type>(
		::fast_io::win32::GetProcAddress(kernel32, "OpenProcess"))};
	state.process = open_process(0x0010u | 0x1000u, false, state.pid);
	if (state.process == nullptr)
	{
		::fast_io::io::perrln("OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const guard{state.process};

	state.stamp();
	::fast_io::io::println("start pid=", state.pid, " needle=", ::fast_io::mnp::os_c_str(hex),
						   " writable_only=", state.writable_only, " loops=", loops);

	for (::std::uint_least32_t loop{}; loop != loops; ++loop)
	{
		if (loop != 0)
		{
			::fast_io::win32::Sleep(interval);
		}
		one_pass(state);
	}
	::fast_io::io::println("done seen=", state.seen_count);
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
