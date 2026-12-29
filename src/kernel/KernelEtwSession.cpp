#define INITGUID
#include "kernel/KernelEtwSession.h"
#include "common/ErrorDecoder.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <thread>

namespace torium {

namespace {

struct EtwContext {
    const KernelEtwOptions* opts = nullptr;
    std::vector<TraceEvent>* events = nullptr;
    const std::function<void(const TraceEvent&)>* onEvent = nullptr;
    std::mutex mu;
    uint64_t nextSeq = 1;
    uint64_t startTime100ns = 0;
};

std::string MapGuidToCategory(const GUID& g, std::string& outApiHint) {
    static const GUID kProcessGuid = { 0x3d6fa8d0, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
    static const GUID kThreadGuid  = { 0x3d6fa8d1, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
    static const GUID kImageGuid   = { 0x2cb15d1d, 0x5fc1, 0x11d2, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 } };
    static const GUID kFileIoGuid  = { 0x90cbdc39, 0x4a3e, 0x11d1, { 0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3 } };
    static const GUID kTcpIpGuid   = { 0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 } };

    if (IsEqualGUID(g, kProcessGuid)) { outApiHint = "KernelProcess"; return "Process"; }
    if (IsEqualGUID(g, kThreadGuid))  { outApiHint = "KernelThread";  return "Process"; }
    if (IsEqualGUID(g, kImageGuid))   { outApiHint = "KernelImageLoad"; return "Module"; }
    if (IsEqualGUID(g, kFileIoGuid))  { outApiHint = "KernelFileIo";  return "File"; }
    if (IsEqualGUID(g, kTcpIpGuid))   { outApiHint = "KernelTcpIp";   return "Network"; }
    outApiHint = "KernelEvent";
    return "Kernel";
}

void ExtractTdhProperties(PEVENT_RECORD rec, PTRACE_EVENT_INFO info, const BYTE* infoBase, std::vector<DecodedArg>& outArgs) {
    if (!info || info->TopLevelPropertyCount == 0) return;

    DWORD maxProps = std::min<DWORD>(info->TopLevelPropertyCount, 8);
    for (DWORD i = 0; i < maxProps; ++i) {
        const auto& prop = info->EventPropertyInfoArray[i];
        if ((prop.Flags & PropertyStruct) || prop.NameOffset == 0) continue;

        const wchar_t* propNameW = reinterpret_cast<const wchar_t*>(infoBase + prop.NameOffset);
        std::string propName = WideToUtf8(propNameW);

        PROPERTY_DATA_DESCRIPTOR desc{};
        desc.PropertyName = reinterpret_cast<ULONGLONG>(propNameW);
        desc.ArrayIndex = ULONG_MAX;

        DWORD propSize = 0;
        if (TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &propSize) != ERROR_SUCCESS ||
            propSize == 0 || propSize > 2048) {
            continue;
        }
        std::vector<BYTE> valBuf(propSize, 0);
        if (TdhGetProperty(rec, 0, nullptr, 1, &desc, propSize, valBuf.data()) != ERROR_SUCCESS) {
            continue;
        }

        std::string formatted;
        USHORT inType = prop.nonStructType.InType;
        USHORT outType = prop.nonStructType.OutType;
        if (inType == TDH_INTYPE_UNICODESTRING) {
            formatted = WideToUtf8(reinterpret_cast<const wchar_t*>(valBuf.data()));
        } else if (inType == TDH_INTYPE_ANSISTRING) {
            formatted = reinterpret_cast<const char*>(valBuf.data());
        } else if (inType == TDH_INTYPE_UINT32 && propSize >= 4) {
            uint32_t v = *reinterpret_cast<const uint32_t*>(valBuf.data());
            if (outType == TDH_OUTTYPE_IPV4) {
                char ip[INET_ADDRSTRLEN]{};
                in_addr ia{}; ia.S_un.S_addr = v;
                inet_ntop(AF_INET, &ia, ip, sizeof(ip));
                formatted = ip;
            } else {
                formatted = std::to_string(v);
            }
        } else if ((inType == TDH_INTYPE_UINT64 || inType == TDH_INTYPE_POINTER) && propSize >= 8) {
            uint64_t v = *reinterpret_cast<const uint64_t*>(valBuf.data());
            formatted = FormatHex64(v);
        } else if (inType == TDH_INTYPE_UINT16 && propSize >= 2) {
            uint16_t v = *reinterpret_cast<const uint16_t*>(valBuf.data());
            formatted = std::to_string(outType == TDH_OUTTYPE_PORT ? ntohs(v) : v);
        }

        if (!formatted.empty()) {
            DecodedArg da;
            da.name = std::move(propName);
            da.type = "ETW";
            da.direction = "in";
            da.formatted = std::move(formatted);
            outArgs.push_back(std::move(da));
        }
    }
}

void WINAPI OnEtwRecord(PEVENT_RECORD rec) {
    auto* ctx = reinterpret_cast<EtwContext*>(rec->UserContext);
    if (!ctx || !ctx->opts || !ctx->events) return;

    uint32_t pid = rec->EventHeader.ProcessId;
    if (ctx->opts->filterPid != 0 && pid != ctx->opts->filterPid) return;

    std::string apiHint;
    std::string category = MapGuidToCategory(rec->EventHeader.ProviderId, apiHint);

    std::string taskName;
    std::string opcodeName;
    std::vector<DecodedArg> args;

    DWORD infoSize = 0;
    if (TdhGetEventInformation(rec, 0, nullptr, nullptr, &infoSize) == ERROR_INSUFFICIENT_BUFFER &&
        infoSize > 0 && infoSize < 65536) {
        std::vector<BYTE> buf(infoSize);
        auto* info = reinterpret_cast<PTRACE_EVENT_INFO>(buf.data());
        if (TdhGetEventInformation(rec, 0, nullptr, info, &infoSize) == ERROR_SUCCESS) {
            if (info->TaskNameOffset > 0 && info->TaskNameOffset < infoSize) {
                taskName = WideToUtf8(reinterpret_cast<const wchar_t*>(buf.data() + info->TaskNameOffset));
            }
            if (info->OpcodeNameOffset > 0 && info->OpcodeNameOffset < infoSize) {
                opcodeName = WideToUtf8(reinterpret_cast<const wchar_t*>(buf.data() + info->OpcodeNameOffset));
            }
            ExtractTdhProperties(rec, info, buf.data(), args);
        }
    }

    if (args.empty()) {
        DecodedArg meta;
        meta.name = "opcode";
        meta.type = "UINT8";
        meta.direction = "in";
        meta.rawValue = rec->EventHeader.EventDescriptor.Opcode;
        meta.formatted = std::to_string(rec->EventHeader.EventDescriptor.Opcode);
        args.push_back(std::move(meta));
    }

    TraceEvent ev;
    ev.pid = pid;
    ev.tid = rec->EventHeader.ThreadId;
    ev.source = "etw";
    ev.category = category;
    ev.module = "ntoskrnl.exe";
    ev.api = !taskName.empty() ? (taskName + (opcodeName.empty() ? "" : (":" + opcodeName)))
                               : (apiHint + "(op=" + std::to_string(rec->EventHeader.EventDescriptor.Opcode) + ")");
    ev.args = std::move(args);

    uint64_t ts = static_cast<uint64_t>(rec->EventHeader.TimeStamp.QuadPart);
    if (ctx->startTime100ns == 0) ctx->startTime100ns = ts;
    ev.timestampUs = (ts >= ctx->startTime100ns) ? ((ts - ctx->startTime100ns) / 10) : 0;

    std::lock_guard<std::mutex> lock(ctx->mu);
    if (ctx->events->size() >= ctx->opts->maxEvents) return;
    ev.seq = ctx->nextSeq++;
    if (ctx->onEvent && *ctx->onEvent) (*ctx->onEvent)(ev);
    ctx->events->push_back(std::move(ev));
}

} // namespace

bool KernelEtwSession::Capture(const KernelEtwOptions& opts,
                               std::vector<TraceEvent>& outEvents,
                               std::string& outError,
                               const std::function<void(const TraceEvent&)>& onEvent) {
    outEvents.clear();

    const size_t propsSize = sizeof(EVENT_TRACE_PROPERTIES) + sizeof(KERNEL_LOGGER_NAMEW) + 256;
    std::vector<BYTE> propsBuf(propsSize, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(propsBuf.data());
    props->Wnode.BufferSize = static_cast<ULONG>(propsSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->Wnode.Guid = SystemTraceControlGuid;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    ULONG flags = 0;
    if (opts.includeProcess)   flags |= EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_THREAD;
    if (opts.includeImageLoad) flags |= EVENT_TRACE_FLAG_IMAGE_LOAD;
    if (opts.includeFileIo)    flags |= EVENT_TRACE_FLAG_FILE_IO_INIT;
    if (opts.includeNetwork)   flags |= EVENT_TRACE_FLAG_NETWORK_TCPIP;
    props->EnableFlags = flags;

    TRACEHANDLE hSession = 0;
    ULONG st = StartTraceW(&hSession, KERNEL_LOGGER_NAMEW, props);
    if (st == ERROR_ALREADY_EXISTS) {
        std::vector<BYTE> stopBuf(propsSize, 0);
        auto* stopProps = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(stopBuf.data());
        stopProps->Wnode.BufferSize = static_cast<ULONG>(propsSize);
        stopProps->Wnode.Guid = SystemTraceControlGuid;
        stopProps->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(0, KERNEL_LOGGER_NAMEW, stopProps, EVENT_TRACE_CONTROL_STOP);

        std::fill(propsBuf.begin(), propsBuf.end(), BYTE{0});
        props->Wnode.BufferSize = static_cast<ULONG>(propsSize);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->Wnode.Guid = SystemTraceControlGuid;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        props->EnableFlags = flags;
        st = StartTraceW(&hSession, KERNEL_LOGGER_NAMEW, props);
    }

    if (st != ERROR_SUCCESS) {
        outError = "StartTraceW(NT Kernel Logger) failed: " + FormatWin32Error(st) +
                   " (Run Torium as Administrator for Kernel ETW capture).";
        return false;
    }

    EtwContext ctx;
    ctx.opts = &opts;
    ctx.events = &outEvents;
    ctx.onEvent = &onEvent;

    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LoggerName = const_cast<LPWSTR>(KERNEL_LOGGER_NAMEW);
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = OnEtwRecord;
    logFile.Context = &ctx;

    TRACEHANDLE hTrace = OpenTraceW(&logFile);
    if (hTrace == INVALID_PROCESSTRACE_HANDLE) {
        ULONG openErr = GetLastError();
        ControlTraceW(hSession, nullptr, props, EVENT_TRACE_CONTROL_STOP);
        outError = "OpenTraceW failed: " + FormatWin32Error(openErr);
        return false;
    }

    std::thread procThread([&]() {
        ProcessTrace(&hTrace, 1, nullptr, nullptr);
    });

    Sleep(opts.durationMs > 0 ? opts.durationMs : 2000);

    ControlTraceW(hSession, nullptr, props, EVENT_TRACE_CONTROL_STOP);
    CloseTrace(hTrace);
    if (procThread.joinable()) procThread.join();

    return true;
}

} // namespace torium
