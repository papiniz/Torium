#pragma once

#include "common/Types.h"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace torium {

struct TrackedHandle {
    uint64_t    handleValue = 0;
    std::string kind;
    std::string resourceName;
    uint64_t    openedSeq = 0;
    std::string openedByApi;
    bool        closed = false;
    uint64_t    closedSeq = 0;
};

class HandleTracker {
public:
    void OnOpen(uint64_t handleValue,
                const std::string& kind,
                const std::string& resourceName,
                uint64_t seq,
                const std::string& api);

    void OnClose(uint64_t handleValue, uint64_t seq);

    std::string Resolve(uint64_t handleValue) const;
    std::vector<HandleLeakInfo> GetUnclosedHandles() const;
    void Clear();

private:
    std::unordered_map<uint64_t, TrackedHandle> m_handles;
};

} // namespace torium
