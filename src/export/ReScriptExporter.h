#pragma once

#include "common/Types.h"
#include <string>

namespace torium {

enum class ReScriptFormat {
    X64Dbg,
    IdaPython
};

class ReScriptExporter {
public:
    static std::string Generate(const TraceSession& session, ReScriptFormat format);
};

} // namespace torium
