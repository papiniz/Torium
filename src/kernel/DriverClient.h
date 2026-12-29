#pragma once

#include "common/Types.h"
#include "ToriumIoctl.h"
#include <string>
#include <vector>

namespace torium {

class DriverClient {
public:
    static bool IsDeviceAccessible();
    static bool QueryStats(TORIUM_DRIVER_STATS& outStats, std::string& outError);
    static bool ReadEvents(std::vector<TraceEvent>& outEvents, std::string& outError);
};

} // namespace torium
