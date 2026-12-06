// keypatch - replace the per-build global key with the CN key in a live client.
//
// Usage: keypatch <pid> <cn_key_hex32> [seconds] [hz]
//
// The launcher only scans the top of each thread stack.  On the ARM64 client the
// proof does not read any of those copies (the world answer is ERROR_DENIED even
// though 80 stack slots were rewritten), so this walks every committed writable
// region instead: private heap, writable image data, and stacks alike.
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
#include <fast_io_dsal/string_view.h>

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

constexpr ::std::size_t chunk_bytes{1u << 20};
constexpr ::std::size_t key_size{16};

::fast_io::array<::std::uint_least8_t, chunk_bytes + key_size> buffer{};

constexpr ::fast_io::array<::fast_io::array<::std::uint_least8_t, 16>, 2> global_keys{
	::fast_io::array<::std::uint_least8_t, 16>{0x28, 0x4b, 0x26, 0x43, 0x04, 0x6b, 0x06, 0x3c,
											   0xc7, 0xab, 0xa9, 0x1c, 0x33, 0xe9, 0x02, 0xe7},
	::fast_io::array<::std::uint_least8_t, 16>{0xa3, 0x00, 0x60, 0x20, 0xe1, 0x83, 0xd2, 0x08,
											   0xc9, 0x86, 0xc9, 0x04, 0xc8, 0x82, 0xcc, 0x09}};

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

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 3)
	{
		::fast_io::io::perrln("usage: keypatch <pid> <cn_key_hex32> [seconds] [hz]");
		return 2;
	}
	auto const pid{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]))};
	auto const text{::fast_io::mnp::os_c_str(argv[2])};
	::std::uint_least32_t const seconds{argc > 3 ? ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[3])) : 60u};
	::std::uint_least32_t const hz{argc > 4 ? ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[4])) : 20u};
	::std::uint_least32_t const period_ms{hz == 0 ? 1u : (1000u / hz == 0 ? 1u : 1000u / hz)};

	::fast_io::array<::std::uint_least8_t, 16> cn_key{};
	{
		auto hex_digit = [](char c) -> unsigned {
			return c <= '9' ? static_cast<unsigned>(c - '0')
							: static_cast<unsigned>((c | 0x20) - 'a' + 10);
		};
		for (::std::size_t i{}; i != 16; ++i)
		{
			cn_key[i] = static_cast<::std::uint_least8_t>(
				(hex_digit(text.ptr[2 * i]) << 4) | hex_digit(text.ptr[2 * i + 1]));
		}
	}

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
	void *const process{open_process(0x0010u /*VM_READ*/ | 0x0020u /*VM_WRITE*/ | 0x1000u /*QUERY_LIMITED*/, false, pid)};
	if (process == nullptr)
	{
		::fast_io::io::perrln("OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const guard{process};
	auto const nt_write{::fast_io::win32::nt::NtWriteVirtualMemory};

	::std::size_t total_patched{};
	::fast_io::obuf_file log{"C:\\Users\\unlvs\\AppData\\Local\\Temp\\opencode\\keypatch.log", ::fast_io::open_mode::out};
	auto const total_cycles{static_cast<::std::size_t>(seconds) * hz};
	for (::std::size_t cycle{}; cycle != total_cycles; ++cycle)
	{
		::std::size_t patched{};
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
			if (info.state == 0x1000u /*MEM_COMMIT*/ && readable(info.protect) && writable(info.protect))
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
					auto const base{address + offset - carry};
					for (::std::size_t i{}; i + key_size <= total; ++i)
					{
						for (auto const &candidate : global_keys)
						{
							if (__builtin_memcmp(buffer.data() + i, candidate.data(), key_size) != 0)
							{
								continue;
							}
							::std::size_t written{};
							if (nt_write(process, reinterpret_cast<void *>(
													 static_cast<::std::uintptr_t>(base + i)),
										 cn_key.data(), key_size,
										 __builtin_addressof(written)) == 0 &&
								written == key_size)
							{
								++patched;
								++total_patched;
							}
							__builtin_memcpy(buffer.data() + i, cn_key.data(), key_size);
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
		if (patched != 0)
		{
			::fast_io::io::println(log, "keypatch: cycle=", cycle, " patched=", patched, " total=", total_patched);
		}
		::fast_io::win32::Sleep(period_ms);
	}
	::fast_io::io::println(log, "keypatch: done total=", total_patched);
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
