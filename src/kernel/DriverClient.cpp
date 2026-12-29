#include "kernel/DriverClient.h"
#include "common/ErrorDecoder.h"
#include <windows.h>
#include <cstdio>

namespace torium {

namespace {

HANDLE OpenToriumDevice(DWORD& outErr) {
    HANDLE h = CreateFileW(
        TORIUM_USER_PATH_W,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    outErr = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    return h;
}

std::string KindToApi(ULONG kind) {
    switch (kind) {
        case ToriumEvtProcessCreate: return "PsProcessCreate";
        case ToriumEvtProcessExit:   return "PsProcessExit";
        case ToriumEvtThreadCreate:  return "PsThreadCreate";
        case ToriumEvtThreadExit:    return "PsThreadExit";
        case ToriumEvtImageLoad:     return "PsLoadImage";
        default:                     return "KernelNotify";
    }
}

std::string KindToCategory(ULONG kind) {
    switch (kind) {
        case ToriumEvtImageLoad: return "Module";
        default:                 return "Process";
    }
}

} // namespace

bool DriverClient::IsDeviceAccessible() {
    DWORD err = 0;
    HANDLE h = OpenToriumDevice(err);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

bool DriverClient::QueryStats(TORIUM_DRIVER_STATS& outStats, std::string& outError) {
    DWORD err = 0;
    HANDLE h = OpenToriumDevice(err);
    if (h == INVALID_HANDLE_VALUE) {
        outError = "ToriumDrv device not accessible: " + FormatWin32Error(err);
        return false;
    }

    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(
        h,
        IOCTL_TORIUM_QUERY_STATS,
        nullptr,
        0,
        &outStats,
        sizeof(outStats),
        &bytesReturned,
        nullptr);
    DWORD ioErr = GetLastError();
    CloseHandle(h);

    if (!ok || bytesReturned < sizeof(TORIUM_DRIVER_STATS)) {
        outError = "IOCTL_TORIUM_QUERY_STATS failed: " + FormatWin32Error(ioErr);
        return false;
    }
    return true;
}

bool DriverClient::ReadEvents(std::vector<TraceEvent>& outEvents, std::string& outError) {
    outEvents.clear();
    DWORD err = 0;
    HANDLE h = OpenToriumDevice(err);
    if (h == INVALID_HANDLE_VALUE) {
        outError = "ToriumDrv device not accessible: " + FormatWin32Error(err);
        return false;
    }

    std::vector<TORIUM_KERNEL_EVENT> buf(64);
    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(
        h,
        IOCTL_TORIUM_READ_EVENTS,
        nullptr,
        0,
        buf.data(),
        static_cast<DWORD>(buf.size() * sizeof(TORIUM_KERNEL_EVENT)),
        &bytesReturned,
        nullptr);
    DWORD ioErr = GetLastError();
    CloseHandle(h);

    if (!ok) {
        outError = "IOCTL_TORIUM_READ_EVENTS failed: " + FormatWin32Error(ioErr);
        return false;
    }

    size_t count = bytesReturned / sizeof(TORIUM_KERNEL_EVENT);
    for (size_t i = 0; i < count; ++i) {
        const auto& ke = buf[i];
        TraceEvent ev;
        ev.seq = ke.Sequence;
        ev.timestampUs = ke.Timestamp100ns / 10;
        ev.pid = ke.ProcessId;
        ev.tid = ke.ParentOrThreadId;
        ev.source = "driver";
        ev.category = KindToCategory(ke.Kind);
        ev.module = "ToriumDrv.sys";
        ev.api = KindToApi(ke.Kind);

        DecodedArg detail;
        detail.name = (ke.Kind == ToriumEvtImageLoad) ? "image" : "detail";
        detail.type = "LPCSTR";
        detail.direction = "in";
        detail.stringValue = ke.Detail;
        detail.formatted = ke.Detail[0] ? ke.Detail : "(none)";
        ev.args.push_back(std::move(detail));

        if (ke.ImageBase != 0) {
            DecodedArg baseArg;
            baseArg.name = "imageBase";
            baseArg.type = "PTR";
            baseArg.direction = "in";
            baseArg.rawValue = ke.ImageBase;
            baseArg.formatted = FormatHex64(ke.ImageBase);
            ev.args.push_back(std::move(baseArg));
        }
        outEvents.push_back(std::move(ev));
    }
    return true;
}

} // namespace torium
