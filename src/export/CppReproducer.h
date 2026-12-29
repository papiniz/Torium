#pragma once

#include "common/Types.h"
#include <string>

namespace torium {

class CppReproducer {
public:
    static std::string Generate(const TraceSession& session, size_t maxCalls = 500);
};

} // namespace torium
