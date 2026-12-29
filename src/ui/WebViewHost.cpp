#include "ui/WebViewHost.h"
#include "common/Types.h"
#include "common/ErrorDecoder.h"
#include "common/SystemDoctor.h"
#include "schema/SchemaRegistry.h"
#include "tracer/DebugTracer.h"
#include "tracer/MemoryMap.h"
#include "kernel/KernelEtwSession.h"
#include "kernel/DriverClient.h"
#include "export/CppReproducer.h"
#include "export/ReScriptExporter.h"
#include "export/TraceDiff.h"
#include "resource.h"

#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <gdiplus.h>
#include <WebView2.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace torium {

namespace {

constexpr UINT WM_TORIUM_POST_JSON = WM_APP + 1;
constexpr wchar_t kWndClass[] = L"ToriumDesktopStudioWnd";

template <typename Interface, typename Arg, typename Fn>
class ComCallback final : public Interface {
public:
    explicit ComCallback(Fn fn) : m_fn(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT a, Arg b) override {
        return m_fn(a, b);
    }
private:
    std::atomic<ULONG> m_ref{1};
    Fn m_fn;
};

template <typename Fn>
class WebMsgCallback final : public ICoreWebView2WebMessageReceivedEventHandler {
public:
    explicit WebMsgCallback(Fn fn) : m_fn(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICoreWebView2WebMessageReceivedEventHandler)) {
            *ppv = static_cast<ICoreWebView2WebMessageReceivedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --m_ref;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2WebMessageReceivedEventArgs* args) override {
        return m_fn(sender, args);
    }
private:
    std::atomic<ULONG> m_ref{1};
    Fn m_fn;
};

std::vector<BYTE> LoadRcBytes(int id) {
    HMODULE mod = GetModuleHandleW(nullptr);
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return {};
    HGLOBAL mem = LoadResource(mod, res);
    if (!mem) return {};
    DWORD sz = SizeofResource(mod, res);
    const BYTE* p = static_cast<const BYTE*>(LockResource(mem));
    if (!p || sz == 0) return {};
    return std::vector<BYTE>(p, p + sz);
}

std::string LoadRcText(int id) {
    auto b = LoadRcBytes(id);
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

std::vector<BYTE> LoadLogoPngBytes() {
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    PathRemoveFileSpecW(exePath);

    std::wstring candidates[] = {
        std::wstring(exePath) + L"\\logo.png",
        std::wstring(exePath) + L"\\assets\\logo.png"
    };
    for (const auto& c : candidates) {
        std::ifstream f(c, std::ios::binary);
        if (f) {
            return std::vector<BYTE>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        }
    }
    return LoadRcBytes(IDR_TORIUM_LOGO_PNG);
}

std::string Base64Encode(const std::vector<BYTE>& data) {
    static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < data.size()) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTab[(v >> 18) & 0x3F]);
        out.push_back(kTab[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < data.size()) ? kTab[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < data.size()) ? kTab[v & 0x3F] : '=');
    }
    return out;
}

HICON CreateIconFromPngBytes(const std::vector<BYTE>& png) {
    if (png.empty()) return nullptr;
    IStream* stm = SHCreateMemStream(png.data(), static_cast<UINT>(png.size()));
    if (!stm) return nullptr;
    HICON hIcon = nullptr;
    Gdiplus::Bitmap bmp(stm);
    if (bmp.GetLastStatus() == Gdiplus::Ok) {
        bmp.GetHICON(&hIcon);
    }
    stm->Release();
    return hIcon;
}

std::string OpenFilePicker(HWND owner, const wchar_t* filter) {
    wchar_t fileBuf[MAX_PATH * 2]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = _countof(fileBuf);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) {
        return WideToUtf8(fileBuf);
    }
    return {};
}

std::string SaveFilePicker(HWND owner, const wchar_t* filter, const wchar_t* defName, const wchar_t* defExt) {
    wchar_t fileBuf[MAX_PATH * 2]{};
    wcsncpy_s(fileBuf, defName, _TRUNCATE);
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = _countof(fileBuf);
    ofn.lpstrDefExt = defExt;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    if (GetSaveFileNameW(&ofn)) {
        return WideToUtf8(fileBuf);
    }
    return {};
}

struct StudioState {
    HWND hwnd = nullptr;
    ICoreWebView2Environment* env = nullptr;
    ICoreWebView2Controller* controller = nullptr;
    ICoreWebView2* webview = nullptr;
    SchemaRegistry schema;
    std::mutex sessionMu;
    TraceSession lastSession;
    std::atomic<bool> workerBusy{false};
    std::atomic<bool> stopRequested{false};
};

void PostJsonToUi(HWND hwnd, const nlohmann::json& j) {
    auto* payload = new std::string(j.dump());
    if (!PostMessageW(hwnd, WM_TORIUM_POST_JSON, 0, reinterpret_cast<LPARAM>(payload))) {
        delete payload;
    }
}

void HandleUiCommand(StudioState* st, const nlohmann::json& msg) {
    const std::string cmd = msg.value("cmd", "");

    if (cmd == "init" || cmd == "doctor") {
        auto rep = RunSystemDoctor();
        auto logoBytes = LoadLogoPngBytes();
        nlohmann::json apis = nlohmann::json::array();
        for (const auto& a : st->schema.Apis()) {
            apis.push_back({{"name", a.name}, {"module", a.module}, {"category", a.category}});
        }
        PostJsonToUi(st->hwnd, {
            {"type", "init"},
            {"logoDataUrl", logoBytes.empty() ? "" : ("data:image/png;base64," + Base64Encode(logoBytes))},
            {"doctor", {
                {"osVersion", rep.osVersion},
                {"architecture", rep.architecture},
                {"isAdmin", rep.isAdmin},
                {"testSigningEnabled", rep.testSigningEnabled},
                {"hvciStatus", rep.hvciStatus},
                {"secureBootStatus", rep.secureBootStatus},
                {"webView2Installed", rep.webView2Installed},
                {"webView2Version", rep.webView2Version},
                {"driverPresentOnDisk", rep.driverPresentOnDisk},
                {"driverLoaded", rep.driverLoaded},
                {"driverPath", rep.driverPath}
            }},
            {"apis", apis}
        });
        return;
    }

    if (cmd == "listProcesses") {
        auto procs = MemoryMap::EnumerateUserProcesses();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& p : procs) {
            arr.push_back({{"pid", p.pid}, {"name", p.name}, {"path", p.path}, {"is64Bit", p.is64Bit}});
        }
        PostJsonToUi(st->hwnd, {{"type", "processes"}, {"items", arr}});
        return;
    }

    if (cmd == "stopTrace") {
        st->stopRequested.store(true);
        return;
    }

    if (cmd == "pickExe") {
        std::string path = OpenFilePicker(st->hwnd, L"Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0");
        PostJsonToUi(st->hwnd, {{"type", "pickedFile"}, {"slot", msg.value("slot", "target")}, {"path", path}});
        return;
    }

    if (cmd == "pickTorium") {
        std::string path = OpenFilePicker(st->hwnd, L"Torium Sessions (*.torium;*.json)\0*.torium;*.json\0All Files (*.*)\0*.*\0");
        PostJsonToUi(st->hwnd, {{"type", "pickedFile"}, {"slot", msg.value("slot", "diffA")}, {"path", path}});
        return;
    }

    if (cmd == "runTrace") {
        if (st->workerBusy.exchange(true)) {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "A capture worker is already running."}});
            return;
        }
        st->stopRequested.store(false);

        TraceOptions opts;
        opts.targetExe = msg.value("targetExe", "");
        opts.targetArgs = msg.value("targetArgs", "");
        opts.attachPid = msg.value("attachPid", uint32_t{0});
        opts.timeoutMs = msg.value("timeoutMs", uint32_t{15000});
        opts.captureStacks = msg.value("captureStacks", false);
        opts.ntOnly = msg.value("ntOnly", false);
        opts.useHardwareBp = msg.value("useHardwareBp", false);
        opts.stopFlag = &st->stopRequested;
        if (msg.contains("categories") && msg["categories"].is_array()) {
            opts.categories = msg["categories"].get<std::vector<std::string>>();
        }
        if (msg.contains("apiFilter") && msg["apiFilter"].is_array()) {
            opts.apiFilter = msg["apiFilter"].get<std::vector<std::string>>();
        }

        std::thread([st, opts]() {
            TraceSession sess;
            std::string err;
            DebugTracer tracer(st->schema);

            std::vector<TraceEvent> batch;
            auto lastFlush = std::chrono::steady_clock::now();
            auto flushBatch = [&]() {
                if (batch.empty()) return;
                PostJsonToUi(st->hwnd, {{"type", "traceBatch"}, {"events", batch}});
                batch.clear();
                lastFlush = std::chrono::steady_clock::now();
            };

            bool ok = tracer.RunSession(opts, sess, err, [&](const TraceEvent& ev) {
                batch.push_back(ev);
                auto now = std::chrono::steady_clock::now();
                if (batch.size() >= 32 ||
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - lastFlush).count() >= 50) {
                    flushBatch();
                }
            });
            flushBatch();

            if (ok) {
                std::string cpp = CppReproducer::Generate(sess);
                {
                    std::lock_guard<std::mutex> lk(st->sessionMu);
                    st->lastSession = sess;
                }
                PostJsonToUi(st->hwnd, {
                    {"type", "traceResult"},
                    {"ok", true},
                    {"session", sess},
                    {"cppRepro", cpp}
                });
            } else {
                PostJsonToUi(st->hwnd, {
                    {"type", "traceResult"},
                    {"ok", false},
                    {"error", err}
                });
            }
            st->workerBusy.store(false);
        }).detach();
        return;
    }

    if (cmd == "runKernel") {
        if (st->workerBusy.exchange(true)) {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "A capture worker is already running."}});
            return;
        }
        bool useDriver = msg.value("useDriver", false);
        uint32_t seconds = msg.value("seconds", uint32_t{2});
        uint32_t filterPid = msg.value("filterPid", uint32_t{0});

        std::thread([st, useDriver, seconds, filterPid]() {
            std::vector<TraceEvent> evs;
            std::string err;
            bool ok = false;
            if (useDriver) {
                ok = DriverClient::ReadEvents(evs, err);
            } else {
                KernelEtwOptions kopts;
                kopts.durationMs = seconds * 1000;
                kopts.filterPid = filterPid;
                ok = KernelEtwSession::Capture(kopts, evs, err);
            }
            PostJsonToUi(st->hwnd, {
                {"type", "kernelResult"},
                {"ok", ok},
                {"mode", useDriver ? "ToriumDrv.sys" : "Kernel ETW"},
                {"events", evs},
                {"error", err}
            });
            st->workerBusy.store(false);
        }).detach();
        return;
    }

    if (cmd == "dumpRegion") {
        uint32_t pid = msg.value("pid", uint32_t{0});
        uint64_t base = msg.value("baseAddress", uint64_t{0});
        uint64_t size = msg.value("size", uint64_t{0});
        if (pid == 0 || base == 0 || size == 0) {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "Invalid PID or region address for dump."}});
            return;
        }
        std::string outPath = SaveFilePicker(st->hwnd, L"Binary Dump (*.bin)\0*.bin\0", L"region_dump.bin", L"bin");
        if (outPath.empty()) return;
        HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProc) {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "OpenProcess failed (target may have exited): " + FormatWin32Error(GetLastError())}});
            return;
        }
        std::string err;
        bool ok = MemoryMap::DumpRegionToFile(hProc, base, size, outPath, err);
        CloseHandle(hProc);
        if (ok) {
            PostJsonToUi(st->hwnd, {{"type", "toast"}, {"message", "Dumped region to " + outPath}});
        } else {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", err}});
        }
        return;
    }

    if (cmd == "exportRe") {
        std::string fmtStr = msg.value("format", "idapython");
        ReScriptFormat fmt = (fmtStr == "x64dbg") ? ReScriptFormat::X64Dbg : ReScriptFormat::IdaPython;
        std::string outPath = SaveFilePicker(
            st->hwnd,
            fmt == ReScriptFormat::X64Dbg ? L"x64dbg Script (*.txt)\0*.txt\0" : L"IDAPython Script (*.py)\0*.py\0",
            fmt == ReScriptFormat::X64Dbg ? L"torium_x64dbg.txt" : L"torium_ida.py",
            fmt == ReScriptFormat::X64Dbg ? L"txt" : L"py");
        if (outPath.empty()) return;
        TraceSession copy;
        {
            std::lock_guard<std::mutex> lk(st->sessionMu);
            copy = st->lastSession;
        }
        std::string script = ReScriptExporter::Generate(copy, fmt);
        std::ofstream f(Utf8ToWide(outPath), std::ios::binary);
        if (f) {
            f.write(script.data(), static_cast<std::streamsize>(script.size()));
            PostJsonToUi(st->hwnd, {{"type", "toast"}, {"message", "Exported RE annotations: " + outPath}});
        } else {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "Failed to save RE script."}});
        }
        return;
    }

    if (cmd == "saveSession") {
        std::string outPath = SaveFilePicker(st->hwnd, L"Torium Session (*.torium)\0*.torium\0", L"session.torium", L"torium");
        if (outPath.empty()) return;
        TraceSession copy;
        {
            std::lock_guard<std::mutex> lk(st->sessionMu);
            copy = st->lastSession;
        }
        std::ofstream f(Utf8ToWide(outPath), std::ios::binary);
        if (f) {
            nlohmann::json j = copy;
            f << j.dump(2);
            PostJsonToUi(st->hwnd, {{"type", "toast"}, {"message", "Saved session: " + outPath}});
        } else {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "Failed to save session file."}});
        }
        return;
    }

    if (cmd == "saveCpp") {
        std::string outPath = SaveFilePicker(st->hwnd, L"C++20 Source (*.cpp)\0*.cpp\0", L"repro.cpp", L"cpp");
        if (outPath.empty()) return;
        std::string cpp = msg.value("code", "");
        std::ofstream f(Utf8ToWide(outPath), std::ios::binary);
        if (f) {
            f.write(cpp.data(), static_cast<std::streamsize>(cpp.size()));
            PostJsonToUi(st->hwnd, {{"type", "toast"}, {"message", "Exported C++20 reproducer: " + outPath}});
        } else {
            PostJsonToUi(st->hwnd, {{"type", "error"}, {"message", "Failed to save C++ file."}});
        }
        return;
    }

    if (cmd == "runDiff") {
        std::string pathA = msg.value("pathA", "");
        std::string pathB = msg.value("pathB", "");
        auto load = [](const std::string& p, TraceSession& out, std::string& e) {
            std::ifstream f(Utf8ToWide(p), std::ios::binary);
            if (!f) { e = "Cannot open: " + p; return false; }
            try { nlohmann::json j; f >> j; out = j.get<TraceSession>(); return true; }
            catch (const std::exception& ex) { e = ex.what(); return false; }
        };
        TraceSession sa, sb;
        std::string err;
        if (!load(pathA, sa, err) || !load(pathB, sb, err)) {
            PostJsonToUi(st->hwnd, {{"type", "diffResult"}, {"ok", false}, {"error", err}});
            return;
        }
        auto rep = TraceDiff::Compare(sa, sb);
        PostJsonToUi(st->hwnd, {{"type", "diffResult"}, {"ok", true}, {"diff", rep.ToJson()}});
        return;
    }
}

LRESULT CALLBACK StudioWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<StudioState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_SIZE:
            if (st && st->controller) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                st->controller->put_Bounds(rc);
            }
            return 0;

        case WM_TORIUM_POST_JSON: {
            auto* payload = reinterpret_cast<std::string*>(lp);
            if (payload) {
                if (st && st->webview) {
                    std::wstring wjson = Utf8ToWide(*payload);
                    st->webview->PostWebMessageAsJson(wjson.c_str());
                }
                delete payload;
            }
            return 0;
        }

        case WM_DESTROY:
            if (st) st->stopRequested.store(true);
            if (st && st->controller) {
                st->controller->Close();
                st->controller->Release();
                st->controller = nullptr;
            }
            if (st && st->webview) {
                st->webview->Release();
                st->webview = nullptr;
            }
            if (st && st->env) {
                st->env->Release();
                st->env = nullptr;
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

std::string BuildCombinedHtml() {
    std::string html = LoadRcText(IDR_TORIUM_UI_HTML);
    std::string css  = LoadRcText(IDR_TORIUM_UI_CSS);
    std::string js   = LoadRcText(IDR_TORIUM_UI_JS);

    auto replaceToken = [](std::string& target, const std::string& token, const std::string& val) {
        size_t pos = target.find(token);
        if (pos != std::string::npos) {
            target.replace(pos, token.size(), val);
        }
    };
    replaceToken(html, "/*__TORIUM_CSS__*/", css);
    replaceToken(html, "/*__TORIUM_JS__*/", js);
    return html;
}

} // namespace

int RunDesktopStudio(int nCmdShow) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    Gdiplus::GdiplusStartupInput gdiInput;
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr);

    auto st = std::make_unique<StudioState>();
    if (!st->schema.LoadEmbeddedResource()) {
        st->schema.LoadFromFile("schemas/win32_core.json");
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = StudioWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kWndClass;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(12, 14, 18));
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0,
        kWndClass,
        L"Torium",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1360, 860,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) {
        Gdiplus::GdiplusShutdown(gdiToken);
        CoUninitialize();
        return 1;
    }

    st->hwnd = hwnd;
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st.get()));

    BOOL darkMode = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &darkMode, sizeof(darkMode));

    auto logoBytes = LoadLogoPngBytes();
    HICON hIcon = CreateIconFromPngBytes(logoBytes);
    if (hIcon) {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(hIcon));
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hIcon));
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    wchar_t localApp[MAX_PATH]{};
    SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, localApp);
    std::wstring udf = std::wstring(localApp) + L"\\Torium\\WebView2";
    SHCreateDirectoryExW(nullptr, udf.c_str(), nullptr);

    StudioState* stPtr = st.get();
    auto* envHandler = new ComCallback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
        ICoreWebView2Environment*,
        std::function<HRESULT(HRESULT, ICoreWebView2Environment*)>>(
        [stPtr](HRESULT hr, ICoreWebView2Environment* env) -> HRESULT {
            if (FAILED(hr) || !env) {
                MessageBoxW(stPtr->hwnd, L"WebView2 Runtime initialization failed.", L"Torium", MB_ICONERROR);
                return hr;
            }
            stPtr->env = env;
            env->AddRef();

            auto* ctrlHandler = new ComCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler,
                ICoreWebView2Controller*,
                std::function<HRESULT(HRESULT, ICoreWebView2Controller*)>>(
                [stPtr](HRESULT chHr, ICoreWebView2Controller* ctrl) -> HRESULT {
                    if (FAILED(chHr) || !ctrl) return chHr;
                    stPtr->controller = ctrl;
                    ctrl->AddRef();
                    ctrl->get_CoreWebView2(&stPtr->webview);

                    RECT rc{};
                    GetClientRect(stPtr->hwnd, &rc);
                    ctrl->put_Bounds(rc);

                    ICoreWebView2Settings* settings = nullptr;
                    if (SUCCEEDED(stPtr->webview->get_Settings(&settings)) && settings) {
                        settings->put_AreDefaultContextMenusEnabled(FALSE);
                        settings->put_IsStatusBarEnabled(FALSE);
                        settings->Release();
                    }

                    EventRegistrationToken tok{};
                    auto* msgCb = new WebMsgCallback<std::function<HRESULT(ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*)>>(
                        [stPtr](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                            LPWSTR jsonW = nullptr;
                            if (SUCCEEDED(args->get_WebMessageAsJson(&jsonW)) && jsonW) {
                                try {
                                    auto j = nlohmann::json::parse(WideToUtf8(jsonW));
                                    HandleUiCommand(stPtr, j);
                                } catch (...) {}
                                CoTaskMemFree(jsonW);
                            }
                            return S_OK;
                        });
                    stPtr->webview->add_WebMessageReceived(msgCb, &tok);
                    msgCb->Release();

                    std::wstring htmlW = Utf8ToWide(BuildCombinedHtml());
                    stPtr->webview->NavigateToString(htmlW.c_str());
                    return S_OK;
                });
            env->CreateCoreWebView2Controller(stPtr->hwnd, ctrlHandler);
            ctrlHandler->Release();
            return S_OK;
        });

    HRESULT wvHr = CreateCoreWebView2EnvironmentWithOptions(nullptr, udf.c_str(), nullptr, envHandler);
    envHandler->Release();
    if (FAILED(wvHr)) {
        MessageBoxW(hwnd, L"Microsoft Edge WebView2 Runtime is required.", L"Torium", MB_ICONERROR);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (hIcon) DestroyIcon(hIcon);
    Gdiplus::GdiplusShutdown(gdiToken);
    CoUninitialize();
    return static_cast<int>(msg.wParam);
}

} // namespace torium
