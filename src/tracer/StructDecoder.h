#pragma once

#include "common/Types.h"
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace torium {

class StructDecoder {
public:
    static bool DecodeStructArg(HANDLE hProcess,
                                const std::string& typeName,
                                uint64_t ptr,
                                DecodedArg& outArg);
};

} // namespace torium
