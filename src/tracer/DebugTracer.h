#pragma once

#include "common/Types.h"
#include "schema/SchemaRegistry.h"
#include "tracer/HandleTracker.h"
#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace torium {

struct TraceOptions {
    std::string targetExe;
    std::string targetArgs;
    uint32_t    attachPid = 0;
    std::vector<std::string> categories; // Empty = all categories
    std::vector<std::string> apiFilter;  // Empty = all schema APIs
    uint32_t    timeoutMs = 15000;
    bool        captureStacks = false;
    bool        ntOnly = false;
    bool        useHardwareBp = false;
    uint32_t    maxEvents = 10000;
    std::atomic<bool>* stopFlag = nullptr;
};

using LiveEventCallback = std::function<void(const TraceEvent&)>;

class DebugTracer {
public:
    explicit DebugTracer(const SchemaRegistry& schema);

    bool RunSession(const TraceOptions& opts,
                    TraceSession& outSession,
                    std::string& outError,
                    const LiveEventCallback& onEvent = nullptr);

private:
    const SchemaRegistry& m_schema;
};

} // namespace torium
