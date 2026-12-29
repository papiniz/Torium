#pragma once

#include "common/Types.h"
#include <functional>
#include <string>
#include <vector>

namespace torium {

struct KernelEtwOptions {
    uint32_t durationMs = 3000;
    uint32_t filterPid = 0; // 0 = all processes
    uint32_t maxEvents = 5000;
    bool     includeProcess = true;
    bool     includeImageLoad = true;
    bool     includeFileIo = true;
    bool     includeNetwork = true;
};

class KernelEtwSession {
public:
    static bool Capture(const KernelEtwOptions& opts,
                        std::vector<TraceEvent>& outEvents,
                        std::string& outError,
                        const std::function<void(const TraceEvent&)>& onEvent = nullptr);
};

} // namespace torium
