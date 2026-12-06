// Windows-native stack probe for the world-auth build key.
//
// Usage: keyprobe <pid> <seconds> <outfile> [hz]
//
// The per-build `buildKey` is copied onto the stack of the thread that computes
// the world-auth proof and stays there while the proof runs.  The launcher finds
// it by matching the 16-byte *global* key for the build it knows about; this
// probe does not need a value in advance: it watches the top of every thread
// stack and reports 16-byte windows that are newly written, then stay unchanged
// for a few cycles, and look like key material.
//
// That is how a new build (or a new arch whose key bytes are unknown) yields its
// own global key: run the probe, log in once, then rank the reported windows by
// offset (the key sits near the top of the stack) and test the best candidate
// with `wowlaunch --build-key`/a rebuilt default.
//
// Notes on speed:
//   - one NtReadVirtualMemory per thread per cycle brings the whole window in;
//   - idle stacks still age correctly, so nothing is skipped incorrectly;
//   - output goes through a buffered fast_io file, never stdio, and is never
//     flushed by hand;
//   - `hz` is clamped by the Windows timer resolution, which is raised to 1 ms
//     while the probe runs.
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
#include <fast_io_dsal/index_span.h>

namespace
{

using open_process_type = void *(*)(::std::uint_least32_t, int, ::std::uint_least32_t) noexcept;
using get_tick_type = ::std::uint_least64_t (*)() noexcept;
using create_snapshot_type = void *(*)(::std::uint_least32_t, ::std::uint_least32_t) noexcept;
using thread_walk_type = int (*)(void *, void *) noexcept;
using open_thread_type = void *(*)(::std::uint_least32_t, int, ::std::uint_least32_t) noexcept;
using time_period_type = ::std::uint_least32_t (*)(::std::uint_least32_t) noexcept;

struct win32_api
{
	open_process_type open_process{};
	get_tick_type get_tick{};
	create_snapshot_type create_snapshot{};
	thread_walk_type thread_first{};
	thread_walk_type thread_next{};
	open_thread_type open_thread{};
};

constexpr ::std::size_t window{8u << 10};
constexpr ::std::size_t stride{8};
constexpr ::std::size_t key_extent{16};
constexpr ::std::size_t min_offset{0x200};
constexpr ::std::size_t max_threads{128};
// Last window starts at window - key_extent, so no slot ever reads or writes
// past the end of `current`/`previous`.
constexpr ::std::size_t slots{(window - key_extent) / stride + 1};
constexpr unsigned stable_cycles{4};
constexpr ::std::size_t reported_keep{512};

struct thread_state
{
	::std::uint_least32_t tid{};
	::std::uint_least64_t base{};
	bool active{};
	::fast_io::array<unsigned char, window> current{};
	::fast_io::array<unsigned char, window> previous{};
	::fast_io::array<unsigned char, slots> age{};
	::fast_io::array<bool, slots> reported{};
};

struct thread_entry
{
	::std::uint_least32_t size{};
	::std::uint_least32_t usage{};
	::std::uint_least32_t tid{};
	::std::uint_least32_t owner{};
	::std::int_least32_t base_priority{};
	::std::int_least32_t delta_priority{};
	::std::uint_least32_t flags{};
};

::fast_io::array<thread_state, max_threads> threads{};

// Key material: many distinct bytes, few zeros, and not shaped like a pointer.
bool looks_like_key(unsigned char const *p) noexcept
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
	if (distinct < 11 || zeros > 4)
	{
		return false;
	}
	if (p[6] == 0 && p[7] == 0 && p[14] == 0 && p[15] == 0)
	{
		return false;
	}
	if (p[8] == 0xff && p[9] == 0xff && p[10] == 0xff && p[11] == 0xff)
	{
		return false;
	}
	return true;
}

::fast_io::index_span<char8_t, 33> hex32(::fast_io::index_span<char8_t, 33> out, unsigned char const *p) noexcept
{
	constexpr char8_t digits[] = u8"0123456789abcdef";
	for (::std::size_t i{}; i != 16; ++i)
	{
		out[2 * i] = digits[p[i] >> 4];
		out[2 * i + 1] = digits[p[i] & 15];
	}
	out[32] = u8'\0';
	return out;
}

bool resolve_win32(win32_api &api) noexcept
{
	void *const kernel32{::fast_io::win32::GetModuleHandleW(u"kernel32.dll")};
	if (kernel32 == nullptr)
	{
		return false;
	}
	api.open_process = reinterpret_cast<open_process_type>(
		::fast_io::win32::GetProcAddress(kernel32, "OpenProcess"));
	api.get_tick = reinterpret_cast<get_tick_type>(
		::fast_io::win32::GetProcAddress(kernel32, "GetTickCount64"));
	api.create_snapshot = reinterpret_cast<create_snapshot_type>(
		::fast_io::win32::GetProcAddress(kernel32, "CreateToolhelp32Snapshot"));
	api.thread_first = reinterpret_cast<thread_walk_type>(
		::fast_io::win32::GetProcAddress(kernel32, "Thread32First"));
	api.thread_next = reinterpret_cast<thread_walk_type>(
		::fast_io::win32::GetProcAddress(kernel32, "Thread32Next"));
	api.open_thread = reinterpret_cast<open_thread_type>(
		::fast_io::win32::GetProcAddress(kernel32, "OpenThread"));
	return api.open_process != nullptr && api.get_tick != nullptr &&
		   api.create_snapshot != nullptr && api.thread_first != nullptr &&
		   api.thread_next != nullptr && api.open_thread != nullptr;
}

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 4)
	{
		::fast_io::io::perrln("usage: keyprobe <pid> <seconds> <outfile> [hz]");
		return 2;
	}
	auto const pid{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]))};
	auto const seconds{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[2]))};
	::fast_io::u8obuf_file out{::fast_io::mnp::os_c_str(argv[3]), ::fast_io::open_mode::out};
	auto const hz{argc > 4 ? ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[4])) : 200u};
	bool const quiet{argc > 5};
	auto const period_ms{hz == 0 ? 1u : (1000u / hz == 0 ? 1u : 1000u / hz)};

	win32_api api{};
	if (!resolve_win32(api))
	{
		::fast_io::io::perrln("keyprobe: could not resolve the win32 exports");
		return 1;
	}

	void *const process{api.open_process(
		0x0010u /* PROCESS_VM_READ */ | 0x0400u /* PROCESS_QUERY_INFORMATION */, false, pid)};
	if (process == nullptr)
	{
		::fast_io::io::perrln("keyprobe: OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const process_guard{process};

	// Default timer resolution is 15.6 ms, which would cap the probe at ~64 Hz.
	time_period_type time_begin_period{};
	time_period_type time_end_period{};
	if (void *const winmm{::fast_io::win32::LoadLibraryW(u"winmm.dll")}; winmm != nullptr)
	{
		time_begin_period = reinterpret_cast<time_period_type>(
			::fast_io::win32::GetProcAddress(winmm, "timeBeginPeriod"));
		time_end_period = reinterpret_cast<time_period_type>(
			::fast_io::win32::GetProcAddress(winmm, "timeEndPeriod"));
	}
	if (time_begin_period != nullptr)
	{
		time_begin_period(1);
	}
	struct timer_guard
	{
		time_period_type restore{};
		~timer_guard()
		{
			if (restore != nullptr)
			{
				restore(1);
			}
		}
	} const timer{time_end_period};

	::fast_io::array<::fast_io::array<unsigned char, 16>, reported_keep> reported_values{};
	::std::size_t reported_count{};
	::std::size_t candidates{};
	::std::size_t enumerated{};
	::std::size_t read_ok{};
	::std::size_t read_fail{};

	auto already_reported = [&](unsigned char const *p) noexcept {
		for (::std::size_t i{}; i != reported_count; ++i)
		{
			if (__builtin_memcmp(reported_values[i].data(), p, 16) == 0)
			{
				return true;
			}
		}
		return false;
	};
	auto remember = [&](unsigned char const *p) noexcept {
		auto const index{reported_count < reported_keep ? reported_count : reported_count % reported_keep};
		__builtin_memcpy(reported_values[index].data(), p, 16);
		if (reported_count < reported_keep)
		{
			++reported_count;
		}
	};

	auto const total_cycles{static_cast<::std::size_t>(seconds) * hz};
	::std::size_t cycles{};
	::std::uint_least64_t last_refresh{};
	for (::std::size_t cycle{}; cycle != total_cycles; ++cycle)
	{
		++cycles;
		::std::uint_least64_t const now{api.get_tick()};
		if (cycle == 0 || now - last_refresh >= 500)
		{
			// Threads come and go (the proof thread may be created after the
			// challenge), so the list is rebuilt regularly.
			last_refresh = now;
			for (auto &state : threads)
			{
				state.active = false;
			}
			void *const snapshot{api.create_snapshot(0x00000004u /* TH32CS_SNAPTHREAD */, 0)};
			if (snapshot != nullptr)
			{
				::fast_io::win32_file const snapshot_guard{snapshot};
				thread_entry entry{};
				entry.size = sizeof(entry);
				if (api.thread_first(snapshot, __builtin_addressof(entry)))
				{
					::std::size_t used{};
					do
					{
						if (entry.owner != pid || used == max_threads)
						{
							continue;
						}
						++enumerated;
						void *const thread{api.open_thread(0x0040u /* THREAD_QUERY_INFORMATION */, false, entry.tid)};
						if (thread == nullptr)
						{
							continue;
						}
						::fast_io::win32_file const thread_guard{thread};
						::fast_io::win32::nt::thread_basic_information info{};
						::std::uint_least32_t returned{};
						if (::fast_io::win32::nt::NtQueryInformationThread(
								thread, ::fast_io::win32::nt::thread_information_class::ThreadBasicInformation,
								__builtin_addressof(info),
								static_cast<::std::uint_least32_t>(sizeof(info)),
								__builtin_addressof(returned)) != 0 ||
							info.TebBaseAddress == nullptr)
						{
							continue;
						}
						::std::uint_least64_t base{};
						::std::uint_least64_t limit{};
						::std::size_t got{};
						if (::fast_io::win32::nt::NtReadVirtualMemory(
								process, static_cast<char *>(info.TebBaseAddress) + 0x08,
								__builtin_addressof(base), sizeof(base),
								__builtin_addressof(got)) != 0 ||
							::fast_io::win32::nt::NtReadVirtualMemory(
								process, static_cast<char *>(info.TebBaseAddress) + 0x10,
								__builtin_addressof(limit), sizeof(limit),
								__builtin_addressof(got)) != 0 ||
							base <= limit)
						{
							continue;
						}
						auto &state{threads[used]};
						if (state.tid != entry.tid || state.base != base)
						{
							state.tid = entry.tid;
							state.base = base;
							state.age = {};
							state.reported = {};
							__builtin_memset(state.previous.data(), 0, window);
						}
						state.active = true;
						++used;
					} while (api.thread_next(snapshot, __builtin_addressof(entry)));
				}
			}
		}

		for (auto &state : threads)
		{
			if (!state.active)
			{
				continue;
			}
			::std::size_t got{};
			auto const status{::fast_io::win32::nt::NtReadVirtualMemory(
				process, reinterpret_cast<void *>(static_cast<::std::uintptr_t>(state.base - window)),
				state.current.data(), window, __builtin_addressof(got))};
			if (status != 0 || got != window)
			{
				++read_fail;
				if (read_fail <= 3)
				{
					::fast_io::io::println(out, u8"# read_fail status=", status, u8" got=", got,
										   u8" base=", ::fast_io::mnp::hex0x(state.base),
										   u8" tid=", state.tid);
				}
				continue;
			}
			++read_ok;
			for (::std::size_t slot{min_offset / stride}; slot != slots; ++slot)
			{
				auto const *cur{state.current.data() + slot * stride};
				auto *prev{state.previous.data() + slot * stride};
				if (__builtin_memcmp(cur, prev, key_extent) != 0)
				{
					__builtin_memcpy(prev, cur, key_extent);
					state.age[slot] = 0;
					state.reported[slot] = false;
				}
				else if (!state.reported[slot])
				{
					if (state.age[slot] < stable_cycles)
					{
						++state.age[slot];
					}
					else if (looks_like_key(cur))
					{
						state.reported[slot] = true;
						if (!already_reported(cur))
						{
							remember(cur);
							if (!quiet)
							{
								::fast_io::array<char8_t, 33> text{};
								::fast_io::index_span<char8_t, 33> hex{::fast_io::containers::index_unchecked, text.data()};
								hex = hex32(hex, cur);
								::fast_io::io::println(
									out, u8"t=", now, u8" tid=", state.tid,
									u8" off=", ::fast_io::mnp::hex0x(static_cast<::std::uint_least32_t>(slot * stride)),
									u8" base=", ::fast_io::mnp::hex0x(state.base),
									u8" val=", ::fast_io::containers::basic_string_view<char8_t>{hex.data(), 32});
							}
							++candidates;
						}
					}
				}
			}
			__builtin_memcpy(state.previous.data(), state.current.data(), min_offset);
		}
		::fast_io::win32::Sleep(period_ms);
	}
	::fast_io::io::println(out, u8"# done cycles=", cycles, u8" candidates=", candidates,
						   u8" read_ok=", read_ok, u8" read_fail=", read_fail,
						   u8" enumerated=", enumerated);
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
