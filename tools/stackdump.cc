// stackdump - data-only stack corpus collector.
//
// Usage: stackdump <pid> <seconds> <outfile> [hz] [window_bytes]
//
// For every thread it reads the top `window_bytes` of the stack (default
// 96 KiB, clamped to the real stack range) `hz` times per second.  To keep the
// bandwidth sane it first reads 8 KiB at the top of each stack; only threads
// whose top moved get the full window read.
//
// Only the 4 KiB pages that actually changed are appended to the output, so the
// file stays a few MB even for a minute of sampling:
//
//   u32 tid, u32 size, u64 address, then `size` bytes
//
// A slot that receives a new value once (the build key is copied into a frame
// local during the world-auth proof) and then never changes again shows up as a
// single transition in this corpus; see rank_stack.py.
#include <fast_io.h>
#include <fast_io_device.h>
#include <fast_io_dsal/array.h>
#include <fast_io_dsal/string_view.h>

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

constexpr ::std::size_t max_threads{192};
constexpr ::std::size_t probe_bytes{8u << 10};
constexpr ::std::size_t page_bytes{4u << 10};
constexpr ::std::size_t max_window{512u << 10};

struct thread_state
{
	::std::uint_least32_t tid{};
	::std::uint_least64_t top{};
	::std::uint_least64_t limit{};
	bool active{};
	bool seen{};
	::fast_io::array<::std::uint_least8_t, probe_bytes> probe{};
	::fast_io::array<::std::uint_least8_t, probe_bytes> probe_prev{};
	::fast_io::array<::std::uint_least8_t, max_window> current{};
	::fast_io::array<::std::uint_least8_t, max_window> previous{};
	::std::size_t window{};
	::std::size_t have{};
};

::fast_io::array<thread_state, max_threads> threads{};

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

void emit(::fast_io::u8obuf_file &out, ::std::uint_least32_t tid, ::std::uint_least64_t address,
		  ::std::uint_least8_t const *data, ::std::size_t size) throws
{
	::fast_io::array<char8_t, 16> head{};
	__builtin_memcpy(head.data(), __builtin_addressof(tid), sizeof(tid));
	__builtin_memcpy(head.data() + 4, __builtin_addressof(size), sizeof(size));
	__builtin_memcpy(head.data() + 8, __builtin_addressof(address), sizeof(address));
	::fast_io::io::print(out, ::fast_io::containers::basic_string_view<char8_t>{head.data(), head.size()});
	::fast_io::io::print(out, ::fast_io::containers::basic_string_view<char8_t>{
								reinterpret_cast<char8_t const *>(data), size});
}

} // namespace

int main(int argc, char **argv) try
{
	if (argc < 4)
	{
		::fast_io::io::perrln("usage: stackdump <pid> <seconds> <outfile> [hz] [window_bytes]");
		return 2;
	}
	auto const pid{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[1]))};
	auto const seconds{::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[2]))};
	::std::uint_least32_t const hz{argc > 4 ? ::fast_io::to<::std::uint_least32_t>(::fast_io::mnp::os_c_str(argv[4])) : 100u};
	::std::size_t const want_window{argc > 5 ? ::fast_io::to<::std::size_t>(::fast_io::mnp::os_c_str(argv[5])) : (96u << 10)};
	::std::uint_least32_t const period_ms{hz == 0 ? 1u : (1000u / hz == 0 ? 1u : 1000u / hz)};

	win32_api api{};
	if (!resolve_win32(api))
	{
		::fast_io::io::perrln("missing win32 exports");
		return 1;
	}

	void *const process{api.open_process(0x0010u /*VM_READ*/ | 0x1000u /*QUERY_LIMITED*/, false, pid)};
	if (process == nullptr)
	{
		::fast_io::io::perrln("OpenProcess failed");
		return 1;
	}
	::fast_io::win32_file const guard{process};
	::fast_io::u8obuf_file out{::fast_io::mnp::os_c_str(argv[3]), ::fast_io::open_mode::out};

	time_period_type time_begin_period{};
	time_period_type time_end_period{};
	void *const winmm{::fast_io::win32::LoadLibraryW(u"winmm.dll")};
	if (winmm != nullptr)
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
	struct restore_timer
	{
		time_period_type fn{};
		~restore_timer()
		{
			if (fn != nullptr)
			{
				fn(1);
			}
		}
	} const timer{time_end_period};

	::std::size_t emitted{};
	::std::size_t reads{};
	::std::size_t read_fail{};
	::std::size_t cycles{};
	auto const total_cycles{static_cast<::std::size_t>(seconds) * hz};
	for (::std::size_t cycle{}; cycle != total_cycles; ++cycle)
	{
		++cycles;
		// Refresh the thread list every 500 ms: the proof thread may appear late.
		static ::std::uint_least64_t last_refresh{};
		::std::uint_least64_t const now{api.get_tick()};
		if (cycle == 0 || now - last_refresh >= 500)
		{
			last_refresh = now;
			for (auto &s : threads)
			{
				s.active = false;
			}
			void *const snapshot{api.create_snapshot(0x00000004u, 0)};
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
						void *const thread{api.open_thread(0x0040u /*THREAD_QUERY_INFORMATION*/, false, entry.tid)};
						if (thread == nullptr)
						{
							continue;
						}
						::fast_io::win32_file const thread_guard{thread};
						::fast_io::win32::nt::thread_basic_information info{};
						::std::uint_least32_t returned{};
						if (::fast_io::win32::nt::NtQueryInformationThread(
								thread, ::fast_io::win32::nt::thread_information_class::ThreadBasicInformation,
								__builtin_addressof(info), static_cast<::std::uint_least32_t>(sizeof(info)),
								__builtin_addressof(returned)) != 0 ||
							info.TebBaseAddress == nullptr)
						{
							continue;
						}
						auto &s{threads[used]};
						if (s.tid != entry.tid)
						{
							s = thread_state{};
							s.tid = entry.tid;
						}
						s.active = true;
						++used;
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
							s.active = false;
							continue;
						}
						s.top = base;
						s.limit = limit;
						auto const avail{static_cast<::std::size_t>(base - limit)};
						s.window = want_window < avail ? want_window : avail;
						if (s.window < page_bytes)
						{
							s.active = false;
							continue;
						}
					} while (api.thread_next(snapshot, __builtin_addressof(entry)));
				}
			}
		}

		for (auto &s : threads)
		{
			if (!s.active)
			{
				continue;
			}
			// Cheap activity probe on the top of the stack.
			::std::size_t got{};
			auto const probe_start{s.top - (probe_bytes < s.window ? probe_bytes : s.window)};
			auto const probe_len{static_cast<::std::size_t>(s.top - probe_start)};
			if (::fast_io::win32::nt::NtReadVirtualMemory(
					process, reinterpret_cast<void *>(static_cast<::std::uintptr_t>(probe_start)),
					s.probe.data(), probe_len, __builtin_addressof(got)) != 0 ||
				got != probe_len)
			{
				++read_fail;
				continue;
			}
			++reads;
			bool const changed{!s.seen || __builtin_memcmp(s.probe.data(), s.probe_prev.data(), probe_len) != 0};
			if (!changed)
			{
				continue;
			}
			__builtin_memcpy(s.probe_prev.data(), s.probe.data(), probe_len);
			s.seen = true;

			auto const start{s.top - s.window};
			if (::fast_io::win32::nt::NtReadVirtualMemory(
					process, reinterpret_cast<void *>(static_cast<std::uintptr_t>(start)),
					s.current.data(), s.window, __builtin_addressof(got)) != 0 ||
				got != s.window)
			{
				++read_fail;
				continue;
			}
			if (s.have != s.window)
			{
				// First full read of this thread, or the window changed.
				emit(out, s.tid, start, s.current.data(), s.window);
				emitted += s.window;
				__builtin_memcpy(s.previous.data(), s.current.data(), s.window);
				s.have = s.window;
				continue;
			}
			for (::std::size_t off{}; off != s.window; off += page_bytes)
			{
				auto const len{s.window - off < page_bytes ? s.window - off : page_bytes};
				if (__builtin_memcmp(s.current.data() + off, s.previous.data() + off, len) != 0)
				{
					emit(out, s.tid, start + off, s.current.data() + off, len);
					emitted += len;
					__builtin_memcpy(s.previous.data() + off, s.current.data() + off, len);
				}
			}
		}
		::fast_io::win32::Sleep(period_ms);
	}
	::fast_io::io::println(::fast_io::u8err(), u8"stackdump: cycles=", cycles, u8" probe_reads=", reads,
						   u8" failed=", read_fail, u8" bytes_written=", emitted);
	return 0;
}
catch throws(::std::error e)
{
	::fast_io::io::perrln(e);
	return 1;
}
