#pragma once

#include "common/Types.h"
#include <string>
#include <vector>

namespace torium {

struct DiffDivergence {
    size_t      index = 0;
    std::string kind;   // "API_MISMATCH", "RETURN_DIFF", "EXTRA_IN_B", "MISSING_IN_B"
    std::string apiA;
    std::string apiB;
    std::string detail;
};

struct TraceDiffReport {
    size_t eventsInA = 0;
    size_t eventsInB = 0;
    std::vector<std::string> apisOnlyInA;
    std::vector<std::string> apisOnlyInB;
    std::vector<DiffDivergence> divergences;
    size_t leaksInA = 0;
    size_t leaksInB = 0;

    std::string ToText() const;
    nlohmann::json ToJson() const;
};

class TraceDiff {
public:
    static TraceDiffReport Compare(const TraceSession& a, const TraceSession& b);
};

} // namespace torium
