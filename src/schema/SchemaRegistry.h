#pragma once

#include "common/Types.h"
#include <string>
#include <unordered_map>
#include <vector>

namespace torium {

struct ArgSchema {
    std::string name;
    std::string type;
    std::string enumName;
    bool        isFlags = false;
    std::string dir = "in";
};

struct ApiSchema {
    std::string module;
    std::vector<std::string> altModules;
    std::string name;
    std::string category;
    std::string returnType;
    std::string opensHandleKind;
    int         handleOutArg = -1;     // -1 means return value is the handle
    int         handleNameArg = -1;
    int         closesHandleArg = -1;
    int         bufferPtrArg = -1;
    int         bufferLenArg = -1;
    std::vector<ArgSchema> args;
};

class SchemaRegistry {
public:
    bool LoadEmbeddedResource();
    bool LoadFromFile(const std::string& path);
    bool LoadFromJsonString(const std::string& jsonText);

    const std::vector<ApiSchema>& Apis() const { return m_apis; }
    const ApiSchema* FindApi(const std::string& moduleName, const std::string& apiName) const;
    std::string FormatEnumOrFlags(const std::string& enumName, bool isFlags, uint64_t value) const;

private:
    struct EnumEntry {
        std::string name;
        uint64_t    value = 0;
    };

    std::vector<ApiSchema> m_apis;
    std::unordered_map<std::string, std::vector<EnumEntry>> m_enums;
};

} // namespace torium
