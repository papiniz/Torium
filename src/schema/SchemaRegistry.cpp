#include "schema/SchemaRegistry.h"
#include "resource.h"
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace torium {

namespace {

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

} // namespace

bool SchemaRegistry::LoadEmbeddedResource() {
    HMODULE mod = GetModuleHandleW(nullptr);
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(IDR_TORIUM_SCHEMA_JSON), RT_RCDATA);
    if (!res) return false;
    HGLOBAL mem = LoadResource(mod, res);
    if (!mem) return false;
    DWORD sz = SizeofResource(mod, res);
    const char* data = static_cast<const char*>(LockResource(mem));
    if (!data || sz == 0) return false;
    return LoadFromJsonString(std::string(data, sz));
}

bool SchemaRegistry::LoadFromFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    return LoadFromJsonString(ss.str());
}

bool SchemaRegistry::LoadFromJsonString(const std::string& jsonText) {
    try {
        auto j = nlohmann::json::parse(jsonText);
        if (j.contains("enums") && j["enums"].is_object()) {
            for (auto& [k, arr] : j["enums"].items()) {
                std::vector<EnumEntry> entries;
                for (const auto& item : arr) {
                    entries.push_back(EnumEntry{
                        item.value("name", ""),
                        item.value("value", uint64_t{0})
                    });
                }
                m_enums[k] = std::move(entries);
            }
        }
        if (j.contains("apis") && j["apis"].is_array()) {
            for (const auto& a : j["apis"]) {
                ApiSchema api;
                api.module = ToLowerAscii(a.value("module", ""));
                if (a.contains("altModules") && a["altModules"].is_array()) {
                    for (const auto& am : a["altModules"]) {
                        api.altModules.push_back(ToLowerAscii(am.get<std::string>()));
                    }
                }
                api.name = a.value("name", "");
                api.category = a.value("category", "General");
                api.returnType = a.value("returnType", "DWORD");
                api.opensHandleKind = a.value("opensHandle", "");
                api.handleOutArg = a.value("handleOutArg", -1);
                api.handleNameArg = a.value("handleNameArg", -1);
                api.closesHandleArg = a.value("closesHandleArg", -1);
                api.bufferPtrArg = a.value("bufferPtrArg", -1);
                api.bufferLenArg = a.value("bufferLenArg", -1);
                if (a.contains("args") && a["args"].is_array()) {
                    for (const auto& arg : a["args"]) {
                        ArgSchema as;
                        as.name = arg.value("name", "");
                        as.type = arg.value("type", "PTR");
                        as.enumName = arg.value("enum", "");
                        as.isFlags = arg.value("flags", false);
                        as.dir = arg.value("dir", "in");
                        api.args.push_back(std::move(as));
                    }
                }
                auto it = std::find_if(m_apis.begin(), m_apis.end(), [&](const ApiSchema& existing) {
                    return existing.name == api.name && existing.module == api.module;
                });
                if (it != m_apis.end()) {
                    *it = std::move(api);
                } else {
                    m_apis.push_back(std::move(api));
                }
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

const ApiSchema* SchemaRegistry::FindApi(const std::string& moduleName, const std::string& apiName) const {
    std::string mod = ToLowerAscii(moduleName);
    for (const auto& api : m_apis) {
        if (api.name != apiName) continue;
        if (api.module == mod) return &api;
        for (const auto& alt : api.altModules) {
            if (alt == mod) return &api;
        }
    }
    return nullptr;
}

std::string SchemaRegistry::FormatEnumOrFlags(const std::string& enumName, bool isFlags, uint64_t value) const {
    auto it = m_enums.find(enumName);
    if (it == m_enums.end()) return {};

    const auto& entries = it->second;
    if (!isFlags) {
        for (const auto& e : entries) {
            if (e.value == value) return e.name;
        }
        return {};
    }

    // Prefer exact composite matches (e.g. KEY_READ) before bit decomposition
    for (const auto& e : entries) {
        if (e.value != 0 && e.value == value) return e.name;
    }

    uint64_t remaining = value;
    std::string out;
    for (const auto& e : entries) {
        if (e.value == 0) continue;
        // Single-bit or fully matched composite flag
        if ((remaining & e.value) == e.value) {
            if (!out.empty()) out += " | ";
            out += e.name;
            remaining &= ~e.value;
        }
    }
    if (remaining != 0) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(remaining));
        if (!out.empty()) out += " | ";
        out += buf;
    }
    return out;
}

} // namespace torium
