#pragma once

#include <cstdint>
#include <string>

namespace torium {

std::string FormatWin32Error(uint32_t errorCode);
std::string FormatNtStatus(uint32_t status);
std::string FormatHex64(uint64_t value);
std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);

} // namespace torium
