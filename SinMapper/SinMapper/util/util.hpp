#pragma once
#include <Windows.h>
#include <cstdint>
#include <string_view>
#include <iterator>
#include <fstream>
#include <string>
#include <vector>
#include <tlhelp32.h>
#include <array>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <map>
#include <mutex>

#include "nt.hpp"

typedef struct PiDDBCacheEntry
{
	LIST_ENTRY		list;
	UNICODE_STRING	driver_name;
	ULONG			time_stamp;
	NTSTATUS		load_status;
	char			_0x0028[16]; // data from the shim engine, or uninitialized memory for custom drivers
}PIDCacheobj;


namespace util
{
	inline std::string get_service_path(SC_HANDLE sc_handle, const std::string& service_name)
	{
		SC_HANDLE hService(OpenServiceA(sc_handle, service_name.c_str(), SERVICE_QUERY_CONFIG));
		if (!hService)
			return "";

		std::vector<BYTE> buffer;
		DWORD dwBytesNeeded = sizeof(QUERY_SERVICE_CONFIGA);
		LPQUERY_SERVICE_CONFIGA pConfig;

		do
		{
			buffer.resize(dwBytesNeeded);
			pConfig = (LPQUERY_SERVICE_CONFIGA)&buffer[0];

			if (QueryServiceConfigA(hService, pConfig, buffer.size(), &dwBytesNeeded))
				return pConfig->lpBinaryPathName;
		} while (GetLastError() == ERROR_INSUFFICIENT_BUFFER);

		return "";
	}

	inline std::string get_driver_name(std::string const& path)
	{
		return path.substr(path.find_last_of("/\\") + 1);
	}

	inline int random_number_gen(int min, int max) //range : [min, max]
	{
		srand(time(NULL));
		return min + rand() % (max - min);
	}

	// ---------------------------------------------------------------------
	// Kernel module & export resolution.
	//
	// The previous resolver read ImageBase straight out of
	// SystemModuleInformation. Windows 11 24H2 (26100+) returns that field
	// zeroed, so every "kernel address" came back as a bare RVA, the physmem
	// syscall was aimed at user space and every kernel read/write silently
	// failed - which surfaced as "kernel pool alloc failed" on a machine with
	// nothing wrong with it. Resolution now has three independent paths,
	// strongest first:
	//
	//   1. PSAPI driver list + GetDeviceDriverFileNameW: name -> base. This is
	//      the documented user-mode view of PsLoadedModuleList and behaves the
	//      same from Vista through Windows 11 26xxx.
	//   2. SystemModuleInformation names cross-referenced with the PSAPI
	//      address array at the same index (both walk the list in load order).
	//   3. ntoskrnl.exe is always the first module in that list.
	//
	// A native ImageBase is only trusted when it already looks like a kernel
	// address, so a scrubbed field degrades to the next path instead of
	// poisoning every caller with an RVA.
	// ---------------------------------------------------------------------
	namespace detail
	{
		inline bool is_kernel_address(std::uintptr_t address)
		{
			return address >= 0xFFFF800000000000ULL;
		}

		using enum_device_drivers_fn = BOOL(WINAPI*)(LPVOID*, DWORD, LPDWORD);
		using get_device_driver_file_name_w_fn = DWORD(WINAPI*)(LPVOID, LPWSTR, DWORD);

		inline enum_device_drivers_fn enum_device_drivers()
		{
			static enum_device_drivers_fn fn = []
			{
				HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
				auto proc = kernel32
					? reinterpret_cast<enum_device_drivers_fn>(GetProcAddress(kernel32, "K32EnumDeviceDrivers"))
					: nullptr;
				if (!proc)
				{
					HMODULE psapi = LoadLibraryW(L"psapi.dll");
					proc = psapi
						? reinterpret_cast<enum_device_drivers_fn>(GetProcAddress(psapi, "EnumDeviceDrivers"))
						: nullptr;
				}
				return proc;
			}();
			return fn;
		}

		inline std::vector<std::uintptr_t> enumerate_device_driver_bases()
		{
			std::vector<std::uintptr_t> bases;
			const auto query = enum_device_drivers();
			if (!query)
				return bases;

			DWORD needed = 0;
			if (!query(nullptr, 0, &needed) || needed == 0)
				return bases;

			std::vector<LPVOID> addresses(needed / sizeof(LPVOID) + 1);
			if (!query(addresses.data(), static_cast<DWORD>(addresses.size() * sizeof(LPVOID)), &needed))
				return bases;

			const size_t count = needed / sizeof(LPVOID);
			bases.reserve(count);
			for (size_t i = 0; i < count && i < addresses.size(); ++i)
				bases.push_back(reinterpret_cast<std::uintptr_t>(addresses[i]));
			return bases;
		}

		// Bare file name ("ntoskrnl.exe") for a driver base, or empty.
		inline std::wstring device_driver_file_name(std::uintptr_t base)
		{
			static const auto wide_fn = []
			{
				HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
				auto proc = kernel32
					? reinterpret_cast<get_device_driver_file_name_w_fn>(
						GetProcAddress(kernel32, "K32GetDeviceDriverFileNameW"))
					: nullptr;
				if (!proc)
				{
					HMODULE psapi = LoadLibraryW(L"psapi.dll");
					proc = psapi
						? reinterpret_cast<get_device_driver_file_name_w_fn>(
							GetProcAddress(psapi, "GetDeviceDriverFileNameW"))
						: nullptr;
				}
				return proc;
			}();

			if (!wide_fn || !is_kernel_address(base))
				return {};

			wchar_t buffer[MAX_PATH]{};
			const DWORD length = wide_fn(reinterpret_cast<LPVOID>(base), buffer, MAX_PATH);
			if (length == 0)
				return {};

			std::wstring path(buffer, (std::min)(static_cast<size_t>(length), size_t(MAX_PATH - 1)));
			const size_t slash = path.find_last_of(L"\\/");
			return slash == std::wstring::npos ? path : path.substr(slash + 1);
		}

		struct loaded_module
		{
			std::string name;
			std::uintptr_t base = 0;
		};

		inline const std::vector<loaded_module>& loaded_kernel_modules()
		{
			static const std::vector<loaded_module> modules = []
			{
				std::vector<loaded_module> out;
				void* buffer = nullptr;
				DWORD buffer_size = 0;
				NTSTATUS status = NtQuerySystemInformation(
					static_cast<SYSTEM_INFORMATION_CLASS>(SystemModuleInformation),
					buffer,
					buffer_size,
					&buffer_size);

				while (status == STATUS_INFO_LENGTH_MISMATCH && buffer_size)
				{
					VirtualFree(buffer, 0, MEM_RELEASE);
					buffer = VirtualAlloc(nullptr, buffer_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
					status = NtQuerySystemInformation(
						static_cast<SYSTEM_INFORMATION_CLASS>(SystemModuleInformation),
						buffer,
						buffer_size,
						&buffer_size);
				}

				if (!NT_SUCCESS(status) || !buffer)
				{
					VirtualFree(buffer, 0, MEM_RELEASE);
					return out;
				}

				const auto* list = static_cast<const RTL_PROCESS_MODULES*>(buffer);
				const auto bases = enumerate_device_driver_bases();
				out.reserve(list->NumberOfModules);

				for (ULONG i = 0; i < list->NumberOfModules; ++i)
				{
					const auto& entry = list->Modules[i];
					loaded_module module;
					module.name = reinterpret_cast<const char*>(entry.FullPathName) + entry.OffsetToFileName;

					auto base = reinterpret_cast<std::uintptr_t>(entry.ImageBase);
					if (!is_kernel_address(base) && i < bases.size())
						base = bases[i];
					module.base = base;
					out.push_back(std::move(module));
				}

				VirtualFree(buffer, 0, MEM_RELEASE);
				return out;
			}();
			return modules;
		}

		// Set by the mapper once its physmem provider has proven which base is
		// really ntoskrnl, so every later lookup agrees with the verification
		// instead of re-guessing.
		inline std::uintptr_t& kernel_base_override()
		{
			static std::uintptr_t value = 0;
			return value;
		}

		inline std::uintptr_t resolve_module_base(const char* module_name)
		{
			if (!module_name || !*module_name)
				return 0;

			const bool wants_ntoskrnl = _stricmp(module_name, "ntoskrnl.exe") == 0;
			if (wants_ntoskrnl && kernel_base_override())
				return kernel_base_override();

			// Name -> base table, built once from PSAPI. Every export and every
			// module lookup funnels through here, so probing the whole driver
			// list with GetDeviceDriverFileNameW on each call would turn a
			// single startup into thousands of syscalls. One pass, cached.
			struct name_table
			{
				std::map<std::wstring, std::uintptr_t> by_name;
				std::uintptr_t first = 0;
			};

			static const name_table table = []
			{
				name_table out;
				const auto bases = enumerate_device_driver_bases();
				for (const auto base : bases)
				{
					if (!is_kernel_address(base))
						continue;
					if (!out.first)
						out.first = base;
					const std::wstring name = device_driver_file_name(base);
					if (!name.empty())
					{
						std::wstring lower = name;
						for (wchar_t& c : lower)
							if (c >= L'A' && c <= L'Z')
								c = static_cast<wchar_t>(c - L'A' + L'a');
						out.by_name.emplace(std::move(lower), base);
					}
				}
				return out;
			}();

			// 1. PSAPI name mapping: authoritative on every build.
			{
				std::wstring wide_name(module_name, module_name + std::strlen(module_name));
				for (wchar_t& c : wide_name)
					if (c >= L'A' && c <= L'Z')
						c = static_cast<wchar_t>(c - L'A' + L'a');
				const auto found = table.by_name.find(wide_name);
				if (found != table.by_name.end())
					return found->second;
			}

			// 2. Name order from SystemModuleInformation, address from PSAPI.
			for (const auto& module : loaded_kernel_modules())
			{
				if (_stricmp(module.name.c_str(), module_name) == 0)
				{
					if (is_kernel_address(module.base))
						return module.base;
					break;
				}
			}

			// 3. ntoskrnl is the first module in the loaded-module list.
			if (wants_ntoskrnl && is_kernel_address(table.first))
				return table.first;
			return 0;
		}

		inline std::wstring system_image_path(const char* module_name)
		{
			wchar_t system_dir[MAX_PATH]{};
			GetSystemDirectoryW(system_dir, MAX_PATH);

			const std::string name = module_name ? module_name : "";
			std::wstring path = system_dir;
			const bool is_driver = name.size() > 4 &&
				_stricmp(name.c_str() + name.size() - 4, ".sys") == 0;
			path += is_driver ? L"\\drivers\\" : L"\\";
			path.append(name.begin(), name.end());
			return path;
		}

		// Reads the export table straight out of the on-disk image. Parsing the
		// file (instead of LoadLibraryEx'ing a kernel image into the process)
		// keeps the lookup deterministic, needs no loader, and works for every
		// module whether or not it is loadable as a DLL.
		inline std::uint32_t file_export_rva(const std::wstring& path, const char* export_name)
		{
			if (path.empty() || !export_name || !*export_name)
				return 0;

			std::ifstream file(path, std::ios::binary | std::ios::ate);
			if (!file)
				return 0;

			const auto file_size = file.tellg();
			if (file_size <= 0 || file_size > 64 * 1024 * 1024)
				return 0;

			std::vector<std::uint8_t> image(static_cast<size_t>(file_size));
			file.seekg(0, std::ios::beg);
			if (!file.read(reinterpret_cast<char*>(image.data()), static_cast<std::streamsize>(file_size)))
				return 0;

			if (image.size() < sizeof(IMAGE_DOS_HEADER))
				return 0;
			const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data());
			if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
				static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image.size())
				return 0;

			const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
			if (nt->Signature != IMAGE_NT_SIGNATURE ||
				nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
				return 0;

			const auto& export_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
			if (!export_dir.VirtualAddress || !export_dir.Size)
				return 0;

			auto rva_to_raw = [&](std::uint32_t rva) -> std::uint32_t
			{
				const auto* sections = IMAGE_FIRST_SECTION(nt);
				for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
				{
					const auto& section = sections[i];
					const std::uint32_t span = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
					if (rva >= section.VirtualAddress && rva < section.VirtualAddress + span)
						return section.PointerToRawData + (rva - section.VirtualAddress);
				}
				return 0;
			};

			const std::uint32_t directory_raw = rva_to_raw(export_dir.VirtualAddress);
			if (!directory_raw ||
				static_cast<size_t>(directory_raw) + sizeof(IMAGE_EXPORT_DIRECTORY) > image.size())
				return 0;

			const auto* directory = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(image.data() + directory_raw);
			const std::uint32_t names_raw = rva_to_raw(directory->AddressOfNames);
			const std::uint32_t ordinals_raw = rva_to_raw(directory->AddressOfNameOrdinals);
			const std::uint32_t functions_raw = rva_to_raw(directory->AddressOfFunctions);
			if (!names_raw || !ordinals_raw || !functions_raw)
				return 0;

			const size_t names_end = static_cast<size_t>(names_raw) + directory->NumberOfNames * sizeof(std::uint32_t);
			const size_t ordinals_end = static_cast<size_t>(ordinals_raw) + directory->NumberOfNames * sizeof(std::uint16_t);
			const size_t functions_end = static_cast<size_t>(functions_raw) + directory->NumberOfFunctions * sizeof(std::uint32_t);
			if (names_end > image.size() || ordinals_end > image.size() || functions_end > image.size())
				return 0;

			const auto* names = reinterpret_cast<const std::uint32_t*>(image.data() + names_raw);
			const auto* ordinals = reinterpret_cast<const std::uint16_t*>(image.data() + ordinals_raw);
			const auto* functions = reinterpret_cast<const std::uint32_t*>(image.data() + functions_raw);

			for (DWORD i = 0; i < directory->NumberOfNames; ++i)
			{
				const std::uint32_t name_raw = rva_to_raw(names[i]);
				if (!name_raw || name_raw >= image.size())
					continue;
				const char* candidate = reinterpret_cast<const char*>(image.data() + name_raw);
				if (std::strncmp(candidate, export_name, image.size() - name_raw) != 0)
					continue;
				const std::uint16_t ordinal = ordinals[i];
				if (ordinal < directory->NumberOfFunctions)
					return functions[ordinal];
				return 0;
			}
			return 0;
		}

		inline std::uint32_t cached_export_rva(const char* module_name, const char* export_name)
		{
			static std::mutex mutex;
			static std::map<std::string, std::uint32_t> cache;

			const std::string key =
				std::string(module_name ? module_name : "") + "!" +
				std::string(export_name ? export_name : "");

			{
				std::lock_guard<std::mutex> lock(mutex);
				const auto it = cache.find(key);
				if (it != cache.end())
					return it->second;
			}

			const std::uint32_t rva = file_export_rva(system_image_path(module_name), export_name);
			{
				std::lock_guard<std::mutex> lock(mutex);
				cache.emplace(key, rva);
			}
			return rva;
		}

		inline void* resolve_export(const char* module_name, const char* export_name, bool rva)
		{
			const std::uint32_t offset = cached_export_rva(module_name, export_name);
			if (!offset)
				return nullptr;
			if (rva)
				return reinterpret_cast<void*>(static_cast<std::uintptr_t>(offset));

			const std::uintptr_t base = resolve_module_base(module_name);
			if (!base || !is_kernel_address(base + offset))
				return nullptr;
			return reinterpret_cast<void*>(base + offset);
		}
	}

	// Resolves an export to a kernel address (or a plain RVA when rva is set).
	// Returns nullptr rather than a plausibly-shaped wrong pointer when the
	// module base cannot be established.
	static void* get_kernel_export(const char* module_name, const char* export_name, bool rva = false)
	{
		return detail::resolve_export(module_name, export_name, rva);
	}

	inline std::vector<std::string>get_active_drivers_array()
	{
		SC_HANDLE manager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);

		if (manager == INVALID_HANDLE_VALUE)
		{
			return {};
		}

		DWORD bytes_needed;
		DWORD service_count;

		BOOL status = EnumServicesStatusExA(
			manager,
			SC_ENUM_PROCESS_INFO,
			SERVICE_DRIVER,
			SERVICE_ACTIVE,
			0,
			0,
			&bytes_needed,
			&service_count,
			0,
			0
		);

		PBYTE bytes_array = (PBYTE)malloc(bytes_needed);

		status = EnumServicesStatusExA(
			manager,
			SC_ENUM_PROCESS_INFO,
			SERVICE_DRIVER,
			SERVICE_ACTIVE,
			bytes_array,
			bytes_needed,
			&bytes_needed,
			&service_count,
			0,
			0
		);

		ENUM_SERVICE_STATUS_PROCESSA* service_array = (ENUM_SERVICE_STATUS_PROCESSA*)bytes_array;

		std::vector<std::string>return_array{};

		for (int i = 0; i < service_count; i++)
		{
			std::string driver_path = get_service_path(manager, service_array[i].lpServiceName);
			std::string driver_name = get_driver_name(driver_path);

			if (!driver_path.empty() && !driver_name.empty())
			{
				return_array.push_back(driver_name);
			}
		}

		free(bytes_array);

		return return_array;
	}

	//--- ranges of physical memory
	inline std::map<std::uintptr_t, std::size_t> pmem_ranges;

	//--- validates the address
	__forceinline auto is_valid(std::uintptr_t addr) -> bool
	{
		for (auto range : pmem_ranges)
			if (addr >= range.first && addr < range.first + range.second)
				return true;
		return false;
	}

	inline const auto init_ranges = ([&]() -> bool
	{
			HKEY h_key = nullptr;
			DWORD type = 0, size = 0;
			if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory", 0, KEY_READ, &h_key) != ERROR_SUCCESS)
				return false;
			if (RegQueryValueExA(h_key, ".Translated", NULL, &type, NULL, &size) != ERROR_SUCCESS || size < 24)
			{
				RegCloseKey(h_key);
				return false;
			}
			std::vector<BYTE> data(size);
			if (RegQueryValueExA(h_key, ".Translated", NULL, &type, data.data(), &size) != ERROR_SUCCESS || size < 24)
			{
				RegCloseKey(h_key);
				return false;
			}
			DWORD count = *reinterpret_cast<DWORD*>(data.data() + 16);
			auto pmi = data.data() + 20;
			for (DWORD dwIndex = 0; dwIndex < count && (20 + static_cast<size_t>(dwIndex) * 20 + 20) <= size; dwIndex++)
			{
				const uint8_t desc_type = pmi[0];
				const uint16_t desc_flags = *reinterpret_cast<const uint16_t*>(pmi + 2);
				const uint64_t start = *reinterpret_cast<const uint64_t*>(pmi + 4);
				const uint32_t raw_len = *reinterpret_cast<const uint32_t*>(pmi + 12);
				uint64_t len = 0;
				if (desc_type == 3 /*CmResourceTypeMemory*/)
					len = raw_len;
				else if (desc_type == 7 /*CmResourceTypeMemoryLarge*/)
				{
					if (desc_flags & 0x0200) len = static_cast<uint64_t>(raw_len) << 8;
					else if (desc_flags & 0x0400) len = static_cast<uint64_t>(raw_len) << 16;
					else if (desc_flags & 0x0800) len = static_cast<uint64_t>(raw_len) << 32;
				}
				if (len > 0)
					pmem_ranges.emplace(start, static_cast<std::size_t>(len));
				pmi += 20;
			}
			RegCloseKey(h_key);
			return !pmem_ranges.empty();
	})();

	__forceinline auto get_module_base(const char* module_name) -> std::uintptr_t
	{
		return detail::resolve_module_base(module_name);
	}

	__forceinline auto get_file_header(void* base_addr) -> PIMAGE_FILE_HEADER
	{
		if (!base_addr || *(short*)base_addr != IMAGE_DOS_SIGNATURE)
			return {};

		PIMAGE_DOS_HEADER dos_headers =
			reinterpret_cast<PIMAGE_DOS_HEADER>(base_addr);

		PIMAGE_NT_HEADERS nt_headers =
			reinterpret_cast<PIMAGE_NT_HEADERS>(
				reinterpret_cast<DWORD_PTR>(base_addr) + dos_headers->e_lfanew);

		return &nt_headers->FileHeader;
	}

	__forceinline auto get_pid(const char* proc_name) -> std::uint32_t
	{
		PROCESSENTRY32 proc_info;
		proc_info.dwSize = sizeof(proc_info);

		HANDLE proc_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL);
		if (proc_snapshot == INVALID_HANDLE_VALUE)
			return NULL;

		Process32First(proc_snapshot, &proc_info);
		if (!strcmp(proc_info.szExeFile, proc_name))
		{
			CloseHandle(proc_snapshot);
			return proc_info.th32ProcessID;
		}

		while (Process32Next(proc_snapshot, &proc_info))
		{
			if (!strcmp(proc_info.szExeFile, proc_name))
			{
				CloseHandle(proc_snapshot);
				return proc_info.th32ProcessID;
			}
		}

		CloseHandle(proc_snapshot);
		return NULL;
	}

	__forceinline auto get_kmodule_base(const char* module_name) -> std::uintptr_t
	{
		return detail::resolve_module_base(module_name);
	}

	__forceinline auto get_kmodule_export(const char* module_name, const char* export_name, bool rva = false) -> void*
	{
		return detail::resolve_export(module_name, export_name, rva);
	}

	__forceinline auto get_kmodule_export(void* module_base, const char* export_name) -> void*
	{
		PIMAGE_DOS_HEADER p_idh;
		PIMAGE_NT_HEADERS p_inh;
		PIMAGE_EXPORT_DIRECTORY p_ied;

		PDWORD addr, name;
		PWORD ordinal;

		p_idh = (PIMAGE_DOS_HEADER)module_base;
		if (p_idh->e_magic != IMAGE_DOS_SIGNATURE)
			return NULL;

		p_inh = (PIMAGE_NT_HEADERS)((LPBYTE)module_base + p_idh->e_lfanew);
		if (p_inh->Signature != IMAGE_NT_SIGNATURE)
			return NULL;

		if (p_inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress == 0)
			return NULL;

		p_ied = (PIMAGE_EXPORT_DIRECTORY)((LPBYTE)module_base +
			p_inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

		addr = (PDWORD)((LPBYTE)module_base + p_ied->AddressOfFunctions);
		name = (PDWORD)((LPBYTE)module_base + p_ied->AddressOfNames);
		ordinal = (PWORD)((LPBYTE)module_base + p_ied->AddressOfNameOrdinals);

		for (DWORD i = 0; i < p_ied->NumberOfNames; i++)
		{
			if (name[i] && ordinal[i] < p_ied->NumberOfFunctions &&
				!strcmp(export_name, (char*)module_base + name[i]))
			{
				auto result = (void*)((std::uintptr_t)module_base + addr[ordinal[i]]);
				return result;
			}
		}
		return NULL;
	}

	namespace memory
	{
		template<std::size_t pattern_length>
		__forceinline auto sig_scan(const char(&signature)[pattern_length], const char(&mask)[pattern_length]) -> std::pair<std::uintptr_t, std::uint32_t>
		{
			static const auto ntoskrnl_module =
				LoadLibraryExW(
					detail::system_image_path("ntoskrnl.exe").c_str(),
					NULL,
					DONT_RESOLVE_DLL_REFERENCES
				);

			static const auto p_idh = reinterpret_cast<PIMAGE_DOS_HEADER>(ntoskrnl_module);
			if (p_idh->e_magic != IMAGE_DOS_SIGNATURE)
				return { {}, {} };

			static const auto p_inh = reinterpret_cast<PIMAGE_NT_HEADERS>((LPBYTE)ntoskrnl_module + p_idh->e_lfanew);
			if (p_inh->Signature != IMAGE_NT_SIGNATURE)
				return { {}, {} };

			const auto pattern_view =
				std::string_view
			{
				reinterpret_cast<char*>(ntoskrnl_module),
				p_inh->OptionalHeader.SizeOfImage
			};

			std::array<std::pair<char, char>, pattern_length - 1> pattern{};
			for (std::size_t index = 0; index < pattern_length - 1; index++)
				pattern[index] = { signature[index], mask[index] };

			auto resultant_address = std::search
			(
				pattern_view.cbegin(),
				pattern_view.cend(),
				pattern.cbegin(),
				pattern.cend(),
				[](char left, std::pair<char, char> right) -> bool {
					return (right.second == '?' || left == right.first);
				});

			const auto found_address =
				resultant_address == pattern_view.cend() ? 0 :
				reinterpret_cast<std::uintptr_t>(resultant_address.operator->());

			const auto rva = found_address - reinterpret_cast<std::uintptr_t>(ntoskrnl_module);
			return { found_address, rva };
		}

		inline void* get_piddb_lock()
		{
			const char piddb_lock_sig[] = "\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x4C\x8B\x8C\x24";
			const char piddb_lock_mask[] = "xxx????x????xxxx";

			static const auto absolute_addr_instruction =
				util::memory::sig_scan(
					piddb_lock_sig,
					piddb_lock_mask
				);

			if (!absolute_addr_instruction.first || !absolute_addr_instruction.second)
				return {};

			// The RIP-relative target is an RVA into the image; adding it to the
			// verified kernel base gives the live address on every build. This
			// used to subtract GetModuleHandle("ntoskrnl.exe"), which is NULL in
			// a user-mode process, so the whole lookup returned nothing.
			const auto lea_disp = *reinterpret_cast<const LONG*>(absolute_addr_instruction.first + 3);
			const std::uintptr_t real_rva = static_cast<std::uintptr_t>(
				static_cast<std::int64_t>(absolute_addr_instruction.second) + 7 + lea_disp);
			const auto kernel_base = util::get_module_base("ntoskrnl.exe");

			if (!kernel_base || !real_rva)
				return {};

			return reinterpret_cast<void*>(kernel_base + real_rva);
		}

		inline void* get_mi_pte_address_fn()
		{
			const auto kernel_base = util::get_module_base("ntoskrnl.exe");
			if (!kernel_base || kernel_base < 0xFFFF800000000000ULL)
				return 0;

			const char mm_pte_sig[] = "\x48\xC1\xE9\x09\x48\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x48\x23\xC8\x48\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x48\x03\xC1\xC3";
			const char mm_pte_mask[] = "xxxxxx????????xxxxx????????xxxx";

			auto sig_scan = util::memory::sig_scan(
				mm_pte_sig,
				mm_pte_mask
			);

			if (!sig_scan.first || !sig_scan.second)
				return 0;

			return reinterpret_cast<void*>(kernel_base +
				sig_scan.second);
		}

		inline void* get_mi_pde_address_fn()
		{
			const auto kernel_base = util::get_module_base("ntoskrnl.exe");
			if (!kernel_base || kernel_base < 0xFFFF800000000000ULL)
				return 0;

			const char mm_pde_sig[] = "\x48\xC1\xE9\x12\x81\xE1\x00\x00\x00\x00\x48\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x48\x03\xC1\xC3";
			const char mm_pde_mask[] = "xxxxxx????xx????????xxxx";

			auto sig_scan = util::memory::sig_scan(
				mm_pde_sig,
				mm_pde_mask
			);

			if (!sig_scan.first || !sig_scan.second)
				return 0;

			return reinterpret_cast<void*>(kernel_base +
				sig_scan.second);
		}

		inline void* get_piddb_table()
		{
			const char piddb_table_sig[] = "\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x48\x8D\x1D\x00\x00\x00\x00\x48\x85\xC0\x0F";
			const char piddb_table_mask[] = "xxx????x????xxx????xxxx";


			static const auto absolute_addr_instruction =
				util::memory::sig_scan(
					piddb_table_sig,
					piddb_table_mask
				);

			if (!absolute_addr_instruction.first || !absolute_addr_instruction.second)
				return {};

			const auto lea_disp = *reinterpret_cast<const LONG*>(absolute_addr_instruction.first + 3);
			const std::uintptr_t real_rva = static_cast<std::uintptr_t>(
				static_cast<std::int64_t>(absolute_addr_instruction.second) + 7 + lea_disp);
			const auto kernel_base = util::get_module_base("ntoskrnl.exe");

			if (!kernel_base || !real_rva)
				return {};

			return reinterpret_cast<void*>(kernel_base + real_rva);
		}
	}

	inline std::tuple<std::uintptr_t, std::size_t> get_section(std::uintptr_t local_module_base, std::string section_name)
	{
		const auto module_dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(local_module_base);

		if (module_dos_header->e_magic != IMAGE_DOS_SIGNATURE)
		{
			return{};
		}

		const auto module_nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS>(local_module_base + module_dos_header->e_lfanew);

		if (module_nt_headers->Signature != IMAGE_NT_SIGNATURE)
		{
			return{};
		}

		const auto section_count = module_nt_headers->FileHeader.NumberOfSections;
		const auto section_headers = IMAGE_FIRST_SECTION(module_nt_headers);

		for (WORD i = 0; i < section_count; ++i)
		{
			if (strcmp(reinterpret_cast<char*>(section_headers[i].Name), section_name.c_str()) == 0)
			{
				return { section_headers[i].VirtualAddress, section_headers[i].Misc.VirtualSize };
			}
		}

		return {};
	}

	inline potential_drivers get_driver_info(std::string driver_name, char* section_name, std::uint32_t driver_size)
	{
		LoadLibraryA("user32.dll");
		LoadLibraryA("win32u.dll");

		std::string driver_path = "C:\\Windows\\System32\\drivers\\" + driver_name;

		if (std::filesystem::exists(driver_path) == false)
		{
			return {};
		}

		std::ifstream input(driver_path, std::ios::binary);
		std::vector<std::uint8_t>file_buffer(std::istreambuf_iterator<char>(input), {});

		auto dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(file_buffer.data());
		if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) return {};

		auto nt_header = reinterpret_cast<PIMAGE_NT_HEADERS>(file_buffer.data() + dos_header->e_lfanew);
		if (nt_header->Signature != IMAGE_NT_SIGNATURE) return {};

		const auto& [section_offset, section_size] = get_section(reinterpret_cast<std::uintptr_t>(file_buffer.data()), section_name);

		if (driver_size > section_size)
		{
			return {};
		}

		potential_drivers potential_driver{};

		potential_driver.file_path = driver_path;
		potential_driver.file_name = driver_name;

		potential_driver.number_of_sections = nt_header->FileHeader.NumberOfSections;

		potential_driver.section_offset = section_offset;
		potential_driver.section_size = section_size;

		return potential_driver;
	}
}
