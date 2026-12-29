#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace torium {

struct DecodedField {
    std::string name;
    std::string value;
};

struct DecodedArg {
    std::string name;
    std::string type;
    std::string direction;     // "in", "out", "inout"
    uint64_t    rawValue = 0;
    std::string formatted;     // Human-readable decoded value
    std::string stringValue;   // Extracted UTF-8 string if pointer to string
    std::string resolvedHandle;
    std::vector<DecodedField> fields;
};

struct TraceEvent {
    uint64_t    seq = 0;
    uint64_t    parentSeq = 0;
    uint32_t    depth = 0;
    uint64_t    timestampUs = 0;
    uint32_t    pid = 0;
    uint32_t    tid = 0;
    std::string source = "user";   // "user", "etw", "driver"
    std::string category;
    std::string module;
    std::string api;
    uint64_t    callerAddress = 0;
    std::string callerModule;
    std::string callerSection;
    std::string callerFormatted;
    std::string bufferHexPreview;
    std::vector<DecodedArg> args;
    uint64_t    returnValue = 0;
    std::string returnFormatted;
    uint32_t    lastError = 0;
    std::string errorText;
    uint64_t    durationUs = 0;
    std::vector<std::string> callStack;
};

struct MemoryRegionInfo {
    uint64_t    baseAddress = 0;
    uint64_t    size = 0;
    uint32_t    protect = 0;
    std::string protectStr;
    std::string stateStr;
    std::string typeStr;
    std::string ownerModule;
    std::string sectionName;
    bool        isExec = false;
    bool        isRwx = false;
    double      entropy = 0.0;
    bool        hasPeHeader = false;
};

struct DynamicImportEntry {
    std::string callerModule;
    std::string callerSection;
    uint64_t    sampleCallerAddr = 0;
    std::string targetModule;
    std::string targetApi;
    uint64_t    resolvedAddress = 0;
    std::string viaResolver;   // "LdrGetProcedureAddress", "GetProcAddress", "DirectNT"
    uint32_t    hitCount = 1;
};

struct CodeTransitionAlert {
    uint64_t    seq = 0;
    uint64_t    baseAddress = 0;
    uint64_t    size = 0;
    std::string protectStr;
    double      entropy = 0.0;
    bool        hasPeHeader = false;
    std::string callerFormatted;
    std::string api;
};

struct ProcessInfoEntry {
    uint32_t    pid = 0;
    std::string name;
    std::string path;
    bool        is64Bit = true;
};

struct HandleLeakInfo {
    uint64_t    handleValue = 0;
    std::string kind;
    std::string resourceName;
    uint64_t    openedSeq = 0;
    std::string openedByApi;
};

struct TraceSession {
    std::string targetPath;
    std::string commandLine;
    uint32_t    rootPid = 0;
    uint64_t    startedUtcMs = 0;
    uint64_t    endedUtcMs = 0;
    uint32_t    exitCode = 0;
    std::string engineMode = "INT3";
    std::vector<TraceEvent>          events;
    std::vector<HandleLeakInfo>      leakedHandles;
    std::vector<MemoryRegionInfo>    memoryRegions;
    std::vector<DynamicImportEntry>  dynamicImports;
    std::vector<CodeTransitionAlert> codeTransitions;
    std::vector<std::string>         warnings;
};

struct SystemDoctorReport {
    std::string osVersion;
    std::string architecture;
    bool        isAdmin = false;
    bool        testSigningEnabled = false;
    std::string hvciStatus;
    std::string secureBootStatus;
    bool        webView2Installed = false;
    std::string webView2Version;
    bool        driverPresentOnDisk = false;
    bool        driverLoaded = false;
    std::string driverPath;
};

inline void to_json(nlohmann::json& j, const DecodedField& f) {
    j = nlohmann::json{{"name", f.name}, {"value", f.value}};
}

inline void from_json(const nlohmann::json& j, DecodedField& f) {
    f.name = j.value("name", "");
    f.value = j.value("value", "");
}

inline void to_json(nlohmann::json& j, const DecodedArg& a) {
    j = nlohmann::json{
        {"name", a.name},
        {"type", a.type},
        {"direction", a.direction},
        {"raw", a.rawValue},
        {"formatted", a.formatted},
        {"stringValue", a.stringValue},
        {"resolvedHandle", a.resolvedHandle},
        {"fields", a.fields}
    };
}

inline void from_json(const nlohmann::json& j, DecodedArg& a) {
    a.name = j.value("name", "");
    a.type = j.value("type", "");
    a.direction = j.value("direction", "in");
    a.rawValue = j.value("raw", uint64_t{0});
    a.formatted = j.value("formatted", "");
    a.stringValue = j.value("stringValue", "");
    a.resolvedHandle = j.value("resolvedHandle", "");
    if (j.contains("fields")) a.fields = j.at("fields").get<std::vector<DecodedField>>();
}

inline void to_json(nlohmann::json& j, const TraceEvent& e) {
    j = nlohmann::json{
        {"seq", e.seq},
        {"parentSeq", e.parentSeq},
        {"depth", e.depth},
        {"timestampUs", e.timestampUs},
        {"pid", e.pid},
        {"tid", e.tid},
        {"source", e.source},
        {"category", e.category},
        {"module", e.module},
        {"api", e.api},
        {"callerAddress", e.callerAddress},
        {"callerModule", e.callerModule},
        {"callerSection", e.callerSection},
        {"callerFormatted", e.callerFormatted},
        {"bufferHexPreview", e.bufferHexPreview},
        {"args", e.args},
        {"returnValue", e.returnValue},
        {"returnFormatted", e.returnFormatted},
        {"lastError", e.lastError},
        {"errorText", e.errorText},
        {"durationUs", e.durationUs},
        {"callStack", e.callStack}
    };
}

inline void from_json(const nlohmann::json& j, TraceEvent& e) {
    e.seq = j.value("seq", uint64_t{0});
    e.parentSeq = j.value("parentSeq", uint64_t{0});
    e.depth = j.value("depth", uint32_t{0});
    e.timestampUs = j.value("timestampUs", uint64_t{0});
    e.pid = j.value("pid", uint32_t{0});
    e.tid = j.value("tid", uint32_t{0});
    e.source = j.value("source", "user");
    e.category = j.value("category", "");
    e.module = j.value("module", "");
    e.api = j.value("api", "");
    e.callerAddress = j.value("callerAddress", uint64_t{0});
    e.callerModule = j.value("callerModule", "");
    e.callerSection = j.value("callerSection", "");
    e.callerFormatted = j.value("callerFormatted", "");
    e.bufferHexPreview = j.value("bufferHexPreview", "");
    if (j.contains("args")) e.args = j.at("args").get<std::vector<DecodedArg>>();
    e.returnValue = j.value("returnValue", uint64_t{0});
    e.returnFormatted = j.value("returnFormatted", "");
    e.lastError = j.value("lastError", uint32_t{0});
    e.errorText = j.value("errorText", "");
    e.durationUs = j.value("durationUs", uint64_t{0});
    if (j.contains("callStack")) e.callStack = j.at("callStack").get<std::vector<std::string>>();
}

inline void to_json(nlohmann::json& j, const MemoryRegionInfo& m) {
    j = nlohmann::json{
        {"baseAddress", m.baseAddress},
        {"size", m.size},
        {"protect", m.protect},
        {"protectStr", m.protectStr},
        {"stateStr", m.stateStr},
        {"typeStr", m.typeStr},
        {"ownerModule", m.ownerModule},
        {"sectionName", m.sectionName},
        {"isExec", m.isExec},
        {"isRwx", m.isRwx},
        {"entropy", m.entropy},
        {"hasPeHeader", m.hasPeHeader}
    };
}

inline void from_json(const nlohmann::json& j, MemoryRegionInfo& m) {
    m.baseAddress = j.value("baseAddress", uint64_t{0});
    m.size = j.value("size", uint64_t{0});
    m.protect = j.value("protect", uint32_t{0});
    m.protectStr = j.value("protectStr", "");
    m.stateStr = j.value("stateStr", "");
    m.typeStr = j.value("typeStr", "");
    m.ownerModule = j.value("ownerModule", "");
    m.sectionName = j.value("sectionName", "");
    m.isExec = j.value("isExec", false);
    m.isRwx = j.value("isRwx", false);
    m.entropy = j.value("entropy", 0.0);
    m.hasPeHeader = j.value("hasPeHeader", false);
}

inline void to_json(nlohmann::json& j, const DynamicImportEntry& d) {
    j = nlohmann::json{
        {"callerModule", d.callerModule},
        {"callerSection", d.callerSection},
        {"sampleCallerAddr", d.sampleCallerAddr},
        {"targetModule", d.targetModule},
        {"targetApi", d.targetApi},
        {"resolvedAddress", d.resolvedAddress},
        {"viaResolver", d.viaResolver},
        {"hitCount", d.hitCount}
    };
}

inline void from_json(const nlohmann::json& j, DynamicImportEntry& d) {
    d.callerModule = j.value("callerModule", "");
    d.callerSection = j.value("callerSection", "");
    d.sampleCallerAddr = j.value("sampleCallerAddr", uint64_t{0});
    d.targetModule = j.value("targetModule", "");
    d.targetApi = j.value("targetApi", "");
    d.resolvedAddress = j.value("resolvedAddress", uint64_t{0});
    d.viaResolver = j.value("viaResolver", "");
    d.hitCount = j.value("hitCount", uint32_t{1});
}

inline void to_json(nlohmann::json& j, const CodeTransitionAlert& c) {
    j = nlohmann::json{
        {"seq", c.seq},
        {"baseAddress", c.baseAddress},
        {"size", c.size},
        {"protectStr", c.protectStr},
        {"entropy", c.entropy},
        {"hasPeHeader", c.hasPeHeader},
        {"callerFormatted", c.callerFormatted},
        {"api", c.api}
    };
}

inline void from_json(const nlohmann::json& j, CodeTransitionAlert& c) {
    c.seq = j.value("seq", uint64_t{0});
    c.baseAddress = j.value("baseAddress", uint64_t{0});
    c.size = j.value("size", uint64_t{0});
    c.protectStr = j.value("protectStr", "");
    c.entropy = j.value("entropy", 0.0);
    c.hasPeHeader = j.value("hasPeHeader", false);
    c.callerFormatted = j.value("callerFormatted", "");
    c.api = j.value("api", "");
}

inline void to_json(nlohmann::json& j, const HandleLeakInfo& h) {
    j = nlohmann::json{
        {"handle", h.handleValue},
        {"kind", h.kind},
        {"resource", h.resourceName},
        {"openedSeq", h.openedSeq},
        {"openedByApi", h.openedByApi}
    };
}

inline void from_json(const nlohmann::json& j, HandleLeakInfo& h) {
    h.handleValue = j.value("handle", uint64_t{0});
    h.kind = j.value("kind", "");
    h.resourceName = j.value("resource", "");
    h.openedSeq = j.value("openedSeq", uint64_t{0});
    h.openedByApi = j.value("openedByApi", "");
}

inline void to_json(nlohmann::json& j, const TraceSession& s) {
    j = nlohmann::json{
        {"targetPath", s.targetPath},
        {"commandLine", s.commandLine},
        {"rootPid", s.rootPid},
        {"startedUtcMs", s.startedUtcMs},
        {"endedUtcMs", s.endedUtcMs},
        {"exitCode", s.exitCode},
        {"engineMode", s.engineMode},
        {"events", s.events},
        {"leakedHandles", s.leakedHandles},
        {"memoryRegions", s.memoryRegions},
        {"dynamicImports", s.dynamicImports},
        {"codeTransitions", s.codeTransitions},
        {"warnings", s.warnings}
    };
}

inline void from_json(const nlohmann::json& j, TraceSession& s) {
    s.targetPath = j.value("targetPath", "");
    s.commandLine = j.value("commandLine", "");
    s.rootPid = j.value("rootPid", uint32_t{0});
    s.startedUtcMs = j.value("startedUtcMs", uint64_t{0});
    s.endedUtcMs = j.value("endedUtcMs", uint64_t{0});
    s.exitCode = j.value("exitCode", uint32_t{0});
    s.engineMode = j.value("engineMode", "INT3");
    if (j.contains("events")) s.events = j.at("events").get<std::vector<TraceEvent>>();
    if (j.contains("leakedHandles")) s.leakedHandles = j.at("leakedHandles").get<std::vector<HandleLeakInfo>>();
    if (j.contains("memoryRegions")) s.memoryRegions = j.at("memoryRegions").get<std::vector<MemoryRegionInfo>>();
    if (j.contains("dynamicImports")) s.dynamicImports = j.at("dynamicImports").get<std::vector<DynamicImportEntry>>();
    if (j.contains("codeTransitions")) s.codeTransitions = j.at("codeTransitions").get<std::vector<CodeTransitionAlert>>();
    if (j.contains("warnings")) s.warnings = j.at("warnings").get<std::vector<std::string>>();
}

} // namespace torium
