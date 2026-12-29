<div align="center">

<img src="assets/logo.png" alt="Torium" width="84" />

# Torium

**Windows x64 Reverse-Engineering API Tracer, Dynamic Import Reconstructor & Kernel Telemetry Tool**

![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0284c7)
![C++20](https://img.shields.io/badge/C%2B%2B-20%20%7C%20WDK-1e293b)
![License](https://img.shields.io/badge/license-MIT-22c55e)

</div>

---

Torium inspects authorized x64 user-mode binaries and Windows kernel activity from a single standalone binary (`Torium.exe`) and companion console tool (`torium-cli.exe`). It bridges the gap left by unmaintained Win32 monitors by combining **caller section / unbacked-RWX attribution**, **hardware breakpoint (`DR0–DR3`) tracing**, **dynamic import reconstruction**, **live memory entropy & PE detection**, **kernel ETW**, and **C++20 / IDA / x64dbg script export**.

## Key Engineering Capabilities

- **Caller Section & Unbacked-RWX Attribution:** Resolves `[RSP]` and non-system stack frames to exact PE sections (`target.exe!.text`, `.vmp0`) or dynamically allocated executable memory (`[UNBACKED:RWX @ 0x...]`).
- **IAT-less & Native NT Boundary Tracing (`--nt-only`):** Hooks `ntdll.dll` directly (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateFile`, `NtOpenKey`, `NtQueryInformationProcess`, `LdrLoadDll`, `LdrGetProcedureAddress`, and 120+ schemas total) to observe binaries with stripped/hidden IATs.
- **Hardware Breakpoint Engine (`--hw-bp`):** Uses CPU debug registers (`DR0–DR3`, `Dr7`) with OEP re-arming (surviving `LdrInitializeThunk`'s `NtContinue`) and per-thread `Dr3` return tracking — leaving zero `0xCC` bytes in `ntdll.dll` or target code pages.
- **Dynamic Import Reconstruction & RE Script Export:** Maps runtime `GetProcAddress`, `LdrGetProcedureAddress`, and `DirectNT` call sites into an exportable **IDAPython** (`.py`) or **x64dbg** (`.txt`) annotation script.
- **Executable Memory Watcher & Region Dumper:** Automatically calculates **Shannon entropy** and probes for `MZ/PE` headers when `VirtualAlloc`/`VirtualProtect`/`NtAllocateVirtualMemory` transitions memory to executable, with live **Dump Region** support (`torium-cli dump`).
- **Recursive Struct & Buffer Preview:** Decodes `OBJECT_ATTRIBUTES`, `UNICODE_STRING`, `CLIENT_ID`, `IO_STATUS_BLOCK`, `STARTUPINFOW`, `SECURITY_ATTRIBUTES`, `DATA_BLOB`, and `SOCKADDR` into structured fields alongside 64-byte hex+ASCII I/O previews.
- **Kernel-Level Observability:** Driver-free real-time `NT Kernel Logger` ETW capture with `TdhGetProperty` decoding, plus an optional read-only WDK diagnostic driver ([driver/ToriumDrv.c](driver/ToriumDrv.c)) built against WDK `10.0.26100.0`.
- **C++20 Reproducer & Session Diff:** Converts captured API sequences into compilable C++20 code and diffs two `.torium` runs including unclosed `HANDLE` leaks.

## Architecture

```text
  User Target (x64) ──▶ DebugTracer (INT3 / DR0-3 HW-BP) ──▶ StructDecoder + HandleTracker + MemoryMap
                                                                      │
  Windows Kernel    ──▶ KernelEtwSession (TDH) / ToriumDrv.sys ───────┼──▶ DynamicImports & CodeTransitions
                                                                      │
                                      CLI (torium-cli) & WebView2 ◄───┴──▶ C++20 Reproducer / IDA / x64dbg / Diff
```

## Build From Source

Requirements: Windows 10/11 x64, Visual Studio 2022 (`MSVC` + `CMake >= 3.24`), Microsoft Edge WebView2 NuGet SDK (`WebView2LoaderStatic.lib` — zero external `WebView2Loader.dll` required), and optionally WDK `10.0.26100.0` for `ToriumDrv.sys`.

```powershell
.\build.ps1
```

Skip the WDK driver build if WDK is not installed:

```powershell
.\build.ps1 -SkipDriver
```

## CLI Reference

```powershell
# Host environment, HVCI, Test-Signing, WebView2, and driver readiness
torium-cli.exe doctor

# List running processes
torium-cli.exe ps

# Trace an IAT-less / NT-direct binary and export IDAPython call-site comments
torium-cli.exe trace --launch .\build\Release\torium_re_test_target.exe --nt-only --out re.torium --export-re ida.py

# Trace up to 4 APIs with zero 0xCC patches via CPU DR0-DR3 registers
torium-cli.exe trace --launch .\build\Release\torium_re_test_target.exe --hw-bp --api NtAllocateVirtualMemory,NtProtectVirtualMemory,NtCreateFile,NtClose

# Generate compilable C++20 reproducer and diff two runs
torium-cli.exe trace --launch .\build\Release\torium_test_target.exe --out runA.torium --export-cpp repro.cpp
torium-cli.exe diff runA.torium runB.torium

# Capture live Kernel ETW (requires Administrator) or read ToriumDrv.sys events
torium-cli.exe kernel --seconds 3

# Dump a live memory region
torium-cli.exe dump --pid 1234 --base 0x20000000 --size 0x1000 --out region.bin
```

## Extending Schemas (`Win32Metadata`)

Torium ships 120+ built-in schemas in [schemas/win32_core.json](schemas/win32_core.json) and includes [scripts/import_win32metadata.ps1](scripts/import_win32metadata.ps1) to generate additional JSON packs from `Microsoft.Windows.SDK.Win32Metadata` exports:

```powershell
.\scripts\import_win32metadata.ps1 -InputMetadataJson .\Win32Metadata.json -OutputSchemaJson .\custom_pack.json
torium-cli.exe trace --launch target.exe --schema .\custom_pack.json
```

## Limitations & Notes

- **Hardware Breakpoints (`--hw-bp`):** x64 exposes 4 debug registers (`DR0–DR3`). Torium uses `DR0–DR3` for entry hooks and temporarily swaps `DR3` per thread for return capture. Use `INT3` mode for broad multi-hundred-API sweeps.
- **WDK Driver (`ToriumDrv.sys`):** Read-only process/thread/image notify telemetry compiled with `/W4 /WX /GS /guard:cf /INTEGRITYCHECK`. It contains no security bypasses and requires Windows Test-Signing or valid driver signing to load.
- **Kernel ETW:** `NT Kernel Logger` capture requires an elevated (Administrator) session.

## License

[MIT](LICENSE)
