#ifndef TORIUM_IOCTL_H
#define TORIUM_IOCTL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define TORIUM_DEVICE_NAME_W      L"\\Device\\ToriumDrv"
#define TORIUM_SYMLINK_NAME_W     L"\\DosDevices\\ToriumDrv"
#define TORIUM_USER_PATH_W        L"\\\\.\\ToriumDrv"

#define IOCTL_TORIUM_QUERY_STATS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_TORIUM_READ_EVENTS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef enum _TORIUM_EVENT_KIND {
    ToriumEvtProcessCreate = 1,
    ToriumEvtProcessExit   = 2,
    ToriumEvtThreadCreate  = 3,
    ToriumEvtThreadExit    = 4,
    ToriumEvtImageLoad     = 5
} TORIUM_EVENT_KIND;

typedef struct _TORIUM_KERNEL_EVENT {
    ULONGLONG Sequence;
    ULONGLONG Timestamp100ns;
    ULONG     Kind;
    ULONG     ProcessId;
    ULONG     ParentOrThreadId;
    ULONGLONG ImageBase;
    ULONGLONG ImageSize;
    CHAR      Detail[128];
} TORIUM_KERNEL_EVENT, *PTORIUM_KERNEL_EVENT;

typedef struct _TORIUM_DRIVER_STATS {
    ULONG     Version;
    ULONG     Capacity;
    ULONG     BufferedCount;
    ULONGLONG TotalCaptured;
    ULONGLONG DroppedCount;
    ULONG     OsBuildNumber;
} TORIUM_DRIVER_STATS, *PTORIUM_DRIVER_STATS;

#endif
