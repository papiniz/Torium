#ifndef POOL_NX_OPTIN
#define POOL_NX_OPTIN 1
#endif

#include <ntddk.h>
#include <wdmsec.h>
#include "ToriumIoctl.h"

// {9B43D7E2-4F81-4A1E-B7F9-3C1A6D229014}
static const GUID GUID_TORIUM_DEV_CLASS = {
    0x9b43d7e2, 0x4f81, 0x4a1e, { 0xb7, 0xf9, 0x3c, 0x1a, 0x6d, 0x22, 0x90, 0x14 }
};

#define TORIUM_RING_CAPACITY 512
#define TORIUM_MAX_BATCH     64

static UNICODE_STRING g_DeviceName  = RTL_CONSTANT_STRING(TORIUM_DEVICE_NAME_W);
static UNICODE_STRING g_SymLinkName = RTL_CONSTANT_STRING(TORIUM_SYMLINK_NAME_W);

static PDEVICE_OBJECT g_DeviceObject = NULL;
static BOOLEAN        g_SymLinkCreated = FALSE;
static BOOLEAN        g_ProcessCbRegistered = FALSE;
static BOOLEAN        g_ThreadCbRegistered  = FALSE;
static BOOLEAN        g_ImageCbRegistered   = FALSE;

static KSPIN_LOCK          g_RingLock;
static TORIUM_KERNEL_EVENT g_Ring[TORIUM_RING_CAPACITY];
static ULONG               g_RingHead = 0;
static ULONG               g_RingCount = 0;
static ULONGLONG           g_NextSeq = 1;
static ULONGLONG           g_TotalCaptured = 0;
static ULONGLONG           g_DroppedCount = 0;

static VOID CopyUnicodeTailToAscii(_In_opt_ PCUNICODE_STRING Src, _Out_writes_(DstCap) CHAR* Dst, _In_ ULONG DstCap)
{
    ULONG i = 0;
    ULONG start = 0;
    ULONG wcharCount = 0;

    if (!Dst || DstCap == 0) return;
    Dst[0] = '\0';
    if (!Src || !Src->Buffer || Src->Length == 0) return;

    wcharCount = Src->Length / sizeof(WCHAR);
    if (wcharCount >= DstCap) {
        start = wcharCount - (DstCap - 1);
    }

    for (; start < wcharCount && i + 1 < DstCap; ++start, ++i) {
        WCHAR wc = Src->Buffer[start];
        Dst[i] = (wc >= 0x20 && wc <= 0x7E) ? (CHAR)wc : '?';
    }
    Dst[i] = '\0';
}

static VOID PushKernelEvent(
    _In_ ULONG Kind,
    _In_ ULONG Pid,
    _In_ ULONG AuxId,
    _In_ ULONGLONG ImageBase,
    _In_ ULONGLONG ImageSize,
    _In_opt_ PCUNICODE_STRING DetailStr)
{
    KIRQL oldIrql;
    LARGE_INTEGER now;
    TORIUM_KERNEL_EVENT evt;

    RtlZeroMemory(&evt, sizeof(evt));
    KeQuerySystemTimePrecise(&now);

    evt.Timestamp100ns   = (ULONGLONG)now.QuadPart;
    evt.Kind             = Kind;
    evt.ProcessId        = Pid;
    evt.ParentOrThreadId = AuxId;
    evt.ImageBase        = ImageBase;
    evt.ImageSize        = ImageSize;
    CopyUnicodeTailToAscii(DetailStr, evt.Detail, sizeof(evt.Detail));

    KeAcquireSpinLock(&g_RingLock, &oldIrql);
    evt.Sequence = g_NextSeq++;
    g_TotalCaptured++;

    if (g_RingCount == TORIUM_RING_CAPACITY) {
        g_Ring[g_RingHead] = evt;
        g_RingHead = (g_RingHead + 1) % TORIUM_RING_CAPACITY;
        g_DroppedCount++;
    } else {
        ULONG tail = (g_RingHead + g_RingCount) % TORIUM_RING_CAPACITY;
        g_Ring[tail] = evt;
        g_RingCount++;
    }
    KeReleaseSpinLock(&g_RingLock, oldIrql);
}

static VOID OnProcessNotify(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);
    ULONG pid = (ULONG)(ULONG_PTR)ProcessId;
    if (CreateInfo) {
        ULONG ppid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;
        PushKernelEvent(ToriumEvtProcessCreate, pid, ppid, 0, 0, CreateInfo->ImageFileName);
    } else {
        PushKernelEvent(ToriumEvtProcessExit, pid, 0, 0, 0, NULL);
    }
}

static VOID OnThreadNotify(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create)
{
    PushKernelEvent(
        Create ? ToriumEvtThreadCreate : ToriumEvtThreadExit,
        (ULONG)(ULONG_PTR)ProcessId,
        (ULONG)(ULONG_PTR)ThreadId,
        0,
        0,
        NULL);
}

static VOID OnImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo)
{
    ULONGLONG base = ImageInfo ? (ULONGLONG)(ULONG_PTR)ImageInfo->ImageBase : 0;
    ULONGLONG sz   = ImageInfo ? (ULONGLONG)ImageInfo->ImageSize : 0;
    PushKernelEvent(
        ToriumEvtImageLoad,
        (ULONG)(ULONG_PTR)ProcessId,
        0,
        base,
        sz,
        FullImageName);
}

static NTSTATUS DispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytesOut = 0;

    if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_TORIUM_QUERY_STATS) {
        if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(TORIUM_DRIVER_STATS) &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            PTORIUM_DRIVER_STATS stats = (PTORIUM_DRIVER_STATS)Irp->AssociatedIrp.SystemBuffer;
            RTL_OSVERSIONINFOW ver;
            KIRQL oldIrql;

            RtlZeroMemory(&ver, sizeof(ver));
            ver.dwOSVersionInfoSize = sizeof(ver);
            RtlGetVersion(&ver);

            KeAcquireSpinLock(&g_RingLock, &oldIrql);
            stats->Version       = 1;
            stats->Capacity      = TORIUM_RING_CAPACITY;
            stats->BufferedCount = g_RingCount;
            stats->TotalCaptured = g_TotalCaptured;
            stats->DroppedCount  = g_DroppedCount;
            stats->OsBuildNumber = ver.dwBuildNumber;
            KeReleaseSpinLock(&g_RingLock, oldIrql);

            bytesOut = sizeof(TORIUM_DRIVER_STATS);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_TORIUM_READ_EVENTS) {
        ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
        ULONG maxItems = outLen / sizeof(TORIUM_KERNEL_EVENT);
        if (maxItems == 0 || Irp->AssociatedIrp.SystemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PTORIUM_KERNEL_EVENT outBuf = (PTORIUM_KERNEL_EVENT)Irp->AssociatedIrp.SystemBuffer;
            KIRQL oldIrql;
            ULONG copied = 0;

            if (maxItems > TORIUM_MAX_BATCH) {
                maxItems = TORIUM_MAX_BATCH;
            }

            KeAcquireSpinLock(&g_RingLock, &oldIrql);
            while (copied < maxItems && g_RingCount > 0) {
                outBuf[copied++] = g_Ring[g_RingHead];
                g_RingHead = (g_RingHead + 1) % TORIUM_RING_CAPACITY;
                g_RingCount--;
            }
            KeReleaseSpinLock(&g_RingLock, oldIrql);

            bytesOut = copied * sizeof(TORIUM_KERNEL_EVENT);
            status = STATUS_SUCCESS;
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesOut;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    if (g_ImageCbRegistered) {
        PsRemoveLoadImageNotifyRoutine(OnImageNotify);
        g_ImageCbRegistered = FALSE;
    }
    if (g_ThreadCbRegistered) {
        PsRemoveCreateThreadNotifyRoutine(OnThreadNotify);
        g_ThreadCbRegistered = FALSE;
    }
    if (g_ProcessCbRegistered) {
        PsSetCreateProcessNotifyRoutineEx(OnProcessNotify, TRUE);
        g_ProcessCbRegistered = FALSE;
    }
    if (g_SymLinkCreated) {
        IoDeleteSymbolicLink(&g_SymLinkName);
        g_SymLinkCreated = FALSE;
    }
    if (g_DeviceObject) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;

    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    KeInitializeSpinLock(&g_RingLock);

    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &g_DeviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
        &GUID_TORIUM_DEV_CLASS,
        &g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&g_SymLinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }
    g_SymLinkCreated = TRUE;

    g_DeviceObject->Flags |= DO_BUFFERED_IO;
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload                         = DriverUnload;

    if (NT_SUCCESS(PsSetCreateProcessNotifyRoutineEx(OnProcessNotify, FALSE))) {
        g_ProcessCbRegistered = TRUE;
    }
    if (NT_SUCCESS(PsSetCreateThreadNotifyRoutine(OnThreadNotify))) {
        g_ThreadCbRegistered = TRUE;
    }
    if (NT_SUCCESS(PsSetLoadImageNotifyRoutine(OnImageNotify))) {
        g_ImageCbRegistered = TRUE;
    }

    return STATUS_SUCCESS;
}
