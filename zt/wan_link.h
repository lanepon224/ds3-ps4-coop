// SPDX-License-Identifier: GPL-2.0-or-later
// Encrypted datagrams to a few known devices over the internet, without router changes or accounts.
// Uses the ZeroTier core (MPL 2.0) with its public root servers: direct when possible, else relayed.
// Everything that knows about ZeroTier stays in wan_link.cpp, so it can be replaced.
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace WanLink {
// This device's address on its current network, or empty without a network.
std::string OwnAddress();

struct Path {
    bool direct = false; // false: relayed, or not connected yet
    int latency_ms = -1;
};
struct Config {
    std::string identity_file;    // created on the first start; keep it private
    std::vector<uint64_t> peers;  // ids that may talk to us; all others are ignored
    bool relay_only = false;      // tests: never use a direct connection
    bool allow_local = true;      // tests: false ignores home network addresses
    // Called on the link's own thread.
    std::function<void(uint64_t from, uint8_t channel, std::string_view data)> received;
    std::function<void(const std::string&)> log;
};
class Link {
public:
    static std::unique_ptr<Link> Start(const Config& config); // null if it cannot start
    virtual ~Link() = default;
    virtual uint64_t Id() const = 0;
    virtual bool Online() const = 0; // a root server answers
    virtual void Send(uint64_t to, uint8_t channel, std::string_view data) = 0; // any thread, may be lost
    virtual Path GetPath(uint64_t peer) const = 0;
};
constexpr size_t MAX_DATA = 4000; // larger datagrams are refused
} // namespace WanLink
