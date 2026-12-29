#include "export/TraceDiff.h"
#include <algorithm>
#include <set>
#include <sstream>

namespace torium {

TraceDiffReport TraceDiff::Compare(const TraceSession& a, const TraceSession& b) {
    TraceDiffReport r;
    r.eventsInA = a.events.size();
    r.eventsInB = b.events.size();
    r.leaksInA = a.leakedHandles.size();
    r.leaksInB = b.leakedHandles.size();

    std::set<std::string> setA, setB;
    for (const auto& e : a.events) setA.insert(e.api);
    for (const auto& e : b.events) setB.insert(e.api);

    for (const auto& api : setA) {
        if (!setB.count(api)) r.apisOnlyInA.push_back(api);
    }
    for (const auto& api : setB) {
        if (!setA.count(api)) r.apisOnlyInB.push_back(api);
    }

    size_t common = std::min(a.events.size(), b.events.size());
    for (size_t i = 0; i < common; ++i) {
        const auto& ea = a.events[i];
        const auto& eb = b.events[i];
        if (ea.api != eb.api) {
            r.divergences.push_back(DiffDivergence{
                i, "API_MISMATCH", ea.api, eb.api,
                "Expected " + ea.api + " at index " + std::to_string(i) + ", got " + eb.api
            });
        } else if (ea.returnFormatted != eb.returnFormatted && ea.errorText != eb.errorText) {
            // Note: valid handles/pointers naturally differ across runs; flag error/status divergence
            bool failA = !ea.errorText.empty();
            bool failB = !eb.errorText.empty();
            if (failA != failB || ea.lastError != eb.lastError) {
                r.divergences.push_back(DiffDivergence{
                    i, "RETURN_DIFF", ea.api, eb.api,
                    "A=[" + ea.returnFormatted + " " + ea.errorText + "] vs B=[" + eb.returnFormatted + " " + eb.errorText + "]"
                });
            }
        }
    }

    if (a.events.size() > b.events.size()) {
        for (size_t i = common; i < a.events.size() && r.divergences.size() < 200; ++i) {
            r.divergences.push_back(DiffDivergence{
                i, "MISSING_IN_B", a.events[i].api, "",
                "Extra event only in Session A: " + a.events[i].api
            });
        }
    } else if (b.events.size() > a.events.size()) {
        for (size_t i = common; i < b.events.size() && r.divergences.size() < 200; ++i) {
            r.divergences.push_back(DiffDivergence{
                i, "EXTRA_IN_B", "", b.events[i].api,
                "Extra event only in Session B: " + b.events[i].api
            });
        }
    }
    return r;
}

std::string TraceDiffReport::ToText() const {
    std::ostringstream ss;
    ss << "Torium Trace Diff\n"
       << "  Session A events: " << eventsInA << " (unclosed handles: " << leaksInA << ")\n"
       << "  Session B events: " << eventsInB << " (unclosed handles: " << leaksInB << ")\n";
    if (!apisOnlyInA.empty()) {
        ss << "  APIs only in A:";
        for (const auto& s : apisOnlyInA) ss << " " << s;
        ss << "\n";
    }
    if (!apisOnlyInB.empty()) {
        ss << "  APIs only in B:";
        for (const auto& s : apisOnlyInB) ss << " " << s;
        ss << "\n";
    }
    ss << "  Divergences (" << divergences.size() << "):\n";
    for (size_t i = 0; i < divergences.size() && i < 25; ++i) {
        const auto& d = divergences[i];
        ss << "    [" << d.index << "] " << d.kind << ": " << d.detail << "\n";
    }
    return ss.str();
}

nlohmann::json TraceDiffReport::ToJson() const {
    nlohmann::json divs = nlohmann::json::array();
    for (const auto& d : divergences) {
        divs.push_back({
            {"index", d.index},
            {"kind", d.kind},
            {"apiA", d.apiA},
            {"apiB", d.apiB},
            {"detail", d.detail}
        });
    }
    return nlohmann::json{
        {"eventsInA", eventsInA},
        {"eventsInB", eventsInB},
        {"leaksInA", leaksInA},
        {"leaksInB", leaksInB},
        {"apisOnlyInA", apisOnlyInA},
        {"apisOnlyInB", apisOnlyInB},
        {"divergences", divs}
    };
}

} // namespace torium
