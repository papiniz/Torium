#include "tracer/HandleTracker.h"
#include <algorithm>

namespace torium {

namespace {

bool IsPseudoOrInvalidHandle(uint64_t h) {
    return h == 0 || h == static_cast<uint64_t>(-1);
}

std::string DescribePredefinedRootKey(uint64_t h) {
    uint32_t low = static_cast<uint32_t>(h);
    if (h != low && (h >> 32) != 0xFFFFFFFFULL) return {};
    switch (low) {
        case 0x80000000U: return "HKEY_CLASSES_ROOT";
        case 0x80000001U: return "HKEY_CURRENT_USER";
        case 0x80000002U: return "HKEY_LOCAL_MACHINE";
        case 0x80000003U: return "HKEY_USERS";
        default: return {};
    }
}

} // namespace

void HandleTracker::OnOpen(uint64_t handleValue,
                           const std::string& kind,
                           const std::string& resourceName,
                           uint64_t seq,
                           const std::string& api) {
    if (IsPseudoOrInvalidHandle(handleValue)) return;
    TrackedHandle th;
    th.handleValue = handleValue;
    th.kind = kind;
    th.resourceName = resourceName;
    th.openedSeq = seq;
    th.openedByApi = api;
    th.closed = false;
    m_handles[handleValue] = std::move(th);
}

void HandleTracker::OnClose(uint64_t handleValue, uint64_t seq) {
    if (IsPseudoOrInvalidHandle(handleValue)) return;
    auto it = m_handles.find(handleValue);
    if (it != m_handles.end()) {
        it->second.closed = true;
        it->second.closedSeq = seq;
    }
}

std::string HandleTracker::Resolve(uint64_t handleValue) const {
    std::string root = DescribePredefinedRootKey(handleValue);
    if (!root.empty()) return root;
    auto it = m_handles.find(handleValue);
    if (it == m_handles.end()) return {};
    std::string label = it->second.kind;
    if (!it->second.resourceName.empty()) {
        label += ":" + it->second.resourceName;
    }
    if (it->second.closed) {
        label += " [closed]";
    }
    return label;
}

std::vector<HandleLeakInfo> HandleTracker::GetUnclosedHandles() const {
    std::vector<HandleLeakInfo> leaks;
    for (const auto& [hv, th] : m_handles) {
        if (!th.closed) {
            leaks.push_back(HandleLeakInfo{
                hv, th.kind, th.resourceName, th.openedSeq, th.openedByApi
            });
        }
    }
    std::sort(leaks.begin(), leaks.end(), [](const HandleLeakInfo& a, const HandleLeakInfo& b) {
        return a.openedSeq < b.openedSeq;
    });
    return leaks;
}

void HandleTracker::Clear() {
    m_handles.clear();
}

} // namespace torium
