// SPDX-License-Identifier: GPL-2.0-or-later
// The only two functions the ZeroTier core needs from osdep/OSUtils.cpp; the rest of that file is
// about files and folders of a normal computer.
#include <cstdio>
#include "osdep/OSUtils.hpp"

namespace ZeroTier {
std::string OSUtils::networkIDStr(const uint64_t nwid) {
    char text[32];
    std::snprintf(text, sizeof(text), "%.16llx", static_cast<unsigned long long>(nwid));
    return text;
}
std::string OSUtils::nodeIDStr(const uint64_t nid) {
    char text[32];
    std::snprintf(text, sizeof(text), "%.10llx", static_cast<unsigned long long>(nid));
    return text;
}
} // namespace ZeroTier
