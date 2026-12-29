#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include "common/ErrorDecoder.h"
#include "common/SystemDoctor.h"
#include "common/Types.h"
#include "export/CppReproducer.h"
#include "export/ReScriptExporter.h"
#include "export/TraceDiff.h"
#include "schema/SchemaRegistry.h"
#include "tracer/HandleTracker.h"
#include "tracer/MemoryMap.h"
#include "tracer/StructDecoder.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <vector>

using namespace torium;

TEST_CASE("SchemaRegistry loads 100+ APIs and resolves altModules and flags") {
    SchemaRegistry reg;
    bool loaded = reg.LoadEmbeddedResource();
    if (!loaded) {
        loaded = reg.LoadFromFile("schemas/win32_core.json");
    }
    REQUIRE(loaded);
    CHECK(reg.Apis().size() >= 100);

    const ApiSchema* cf = reg.FindApi("kernel32.dll", "CreateFileW");
    REQUIRE(cf != nullptr);
    CHECK(cf->category == "File");

    const ApiSchema* cfBase = reg.FindApi("KERNELBASE.DLL", "CreateFileW");
    REQUIRE(cfBase != nullptr);
    CHECK(cfBase->name == "CreateFileW");

    const ApiSchema* ntAlloc = reg.FindApi("ntdll.dll", "NtAllocateVirtualMemory");
    REQUIRE(ntAlloc != nullptr);
    CHECK(ntAlloc->category == "Memory");

    const ApiSchema* ldrGet = reg.FindApi("ntdll.dll", "LdrGetProcedureAddress");
    REQUIRE(ldrGet != nullptr);
    CHECK(ldrGet->category == "Loader");

    std::string flags = reg.FormatEnumOrFlags("DesiredAccess", true, 0x80000000ULL | 0x40000000ULL);
    CHECK(flags.find("GENERIC_READ") != std::string::npos);
    CHECK(flags.find("GENERIC_WRITE") != std::string::npos);
}

TEST_CASE("HandleTracker tracks open/close lifecycle and reports leaks") {
    HandleTracker ht;
    ht.OnOpen(0x120ULL, "File", "C:\\tmp\\a.txt", 1, "CreateFileW");
    ht.OnOpen(0x124ULL, "File", "C:\\tmp\\b.txt", 2, "CreateFileW");
    CHECK(ht.Resolve(0x120ULL).find("a.txt") != std::string::npos);

    ht.OnClose(0x120ULL, 3);
    auto leaks = ht.GetUnclosedHandles();
    REQUIRE(leaks.size() == 1);
    CHECK(leaks[0].handleValue == 0x124ULL);
    CHECK(leaks[0].resourceName == "C:\\tmp\\b.txt");
}

TEST_CASE("ErrorDecoder formats Win32 and NTSTATUS codes") {
    CHECK(FormatWin32Error(0) == "ERROR_SUCCESS");
    CHECK(FormatNtStatus(0x00000000).find("STATUS_SUCCESS") != std::string::npos);
    CHECK(FormatNtStatus(0xC0000022).find("STATUS_ACCESS_DENIED") != std::string::npos);
    CHECK(WideToUtf8(Utf8ToWide("Torium-x64")) == "Torium-x64");
}

TEST_CASE("CppReproducer and ReScriptExporter generate valid outputs") {
    TraceSession s;
    s.targetPath = "demo.exe";

    TraceEvent openEv;
    openEv.seq = 1;
    openEv.source = "user";
    openEv.module = "kernel32.dll";
    openEv.api = "CreateFileW";
    openEv.returnValue = 0x200;
    openEv.args = {
        {"lpFileName", "LPCWSTR", "in", 0x1000, "L\"C:\\\\tmp\\\\x.bin\"", "C:\\tmp\\x.bin", ""},
        {"dwDesiredAccess", "DWORD", "in", 0x40000000, "GENERIC_WRITE", "", ""},
        {"dwShareMode", "DWORD", "in", 1, "FILE_SHARE_READ", "", ""},
        {"lpSecurityAttributes", "PTR", "in", 0, "0x0", "", ""},
        {"dwCreationDisposition", "DWORD", "in", 2, "CREATE_ALWAYS", "", ""},
        {"dwFlagsAndAttributes", "HEX32", "in", 0x80, "0x80", "", ""},
        {"hTemplateFile", "HANDLE", "in", 0, "0x0", "", ""}
    };

    TraceEvent closeEv;
    closeEv.seq = 2;
    closeEv.source = "user";
    closeEv.module = "kernel32.dll";
    closeEv.api = "CloseHandle";
    closeEv.returnValue = 1;
    closeEv.args = {{"hObject", "HANDLE", "in", 0x200, "0x200", "", "File:C:\\tmp\\x.bin"}};

    s.events = {openEv, closeEv};
    s.dynamicImports.push_back(DynamicImportEntry{
        "demo.exe", ".vmp0", 0x140001234ULL, "ntdll.dll", "NtCreateFile", 0x7FF0001000ULL, "DirectNT", 3
    });

    std::string cpp = CppReproducer::Generate(s);
    CHECK(cpp.find("HANDLE hFile_1 = CreateFileW(") != std::string::npos);
    CHECK(cpp.find("CloseHandle(hFile_1);") != std::string::npos);

    std::string ida = ReScriptExporter::Generate(s, ReScriptFormat::IdaPython);
    CHECK(ida.find("idc.set_cmt") != std::string::npos);
    CHECK(ida.find("NtCreateFile") != std::string::npos);

    std::string x64 = ReScriptExporter::Generate(s, ReScriptFormat::X64Dbg);
    CHECK(x64.find("commentset 0x140001234") != std::string::npos);
}

TEST_CASE("TraceDiff detects API mismatches and handle leaks") {
    TraceSession a, b;
    TraceEvent e1; e1.api = "CreateFileW"; e1.returnFormatted = "0x100";
    TraceEvent e2; e2.api = "CloseHandle"; e2.returnFormatted = "TRUE";
    TraceEvent e3; e3.api = "DeleteFileW"; e3.returnFormatted = "TRUE";

    a.events = {e1, e2};
    b.events = {e1, e3};
    b.leakedHandles.push_back(HandleLeakInfo{0x100, "File", "x.txt", 1, "CreateFileW"});

    auto diff = TraceDiff::Compare(a, b);
    CHECK(diff.leaksInB == 1);
    REQUIRE(diff.divergences.size() == 1);
    CHECK(diff.divergences[0].kind == "API_MISMATCH");
}

TEST_CASE("MemoryMap computes entropy, PE signatures, sections, and process list") {
    std::vector<uint8_t> zeros(512, 0);
    CHECK(MemoryMap::ComputeEntropy(zeros.data(), zeros.size()) == doctest::Approx(0.0));

    std::vector<uint8_t> highEnt(256);
    for (size_t i = 0; i < 256; ++i) highEnt[i] = static_cast<uint8_t>(i);
    CHECK(MemoryMap::ComputeEntropy(highEnt.data(), highEnt.size()) == doctest::Approx(8.0));

    HMODULE selfMod = GetModuleHandleW(nullptr);
    CHECK(MemoryMap::HasPeSignature(reinterpret_cast<const uint8_t*>(selfMod), 4096));

    wchar_t modPath[MAX_PATH]{};
    GetModuleFileNameW(selfMod, modPath, MAX_PATH);
    MemoryMap mm;
    mm.RegisterModule(GetCurrentProcess(), reinterpret_cast<uint64_t>(selfMod), WideToUtf8(modPath));
    auto loc = mm.ResolveAddress(GetCurrentProcess(), reinterpret_cast<uint64_t>(&RunSystemDoctor));
    CHECK(loc.section == ".text");

    auto procs = MemoryMap::EnumerateUserProcesses();
    CHECK(procs.size() > 3);
}

TEST_CASE("StructDecoder decodes CLIENT_ID and SOCKADDR from process memory") {
    struct LocalCid { uint64_t p; uint64_t t; } cid{1234, 5678};
    DecodedArg daCid;
    REQUIRE(StructDecoder::DecodeStructArg(GetCurrentProcess(), "CLIENT_ID", reinterpret_cast<uint64_t>(&cid), daCid));
    CHECK(daCid.formatted.find("1234") != std::string::npos);
    CHECK(daCid.fields.size() == 2);

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(8443);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    DecodedArg daSock;
    REQUIRE(StructDecoder::DecodeStructArg(GetCurrentProcess(), "SOCKADDR", reinterpret_cast<uint64_t>(&sa), daSock));
    CHECK(daSock.formatted == "127.0.0.1:8443");
    CHECK(daSock.fields.size() == 3);
}

TEST_CASE("SystemDoctor collects host environment metadata") {
    auto rep = RunSystemDoctor();
    CHECK(rep.architecture == "x64");
    CHECK_FALSE(rep.osVersion.empty());
}
