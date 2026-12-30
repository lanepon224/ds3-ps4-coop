// SPDX-License-Identifier: GPL-2.0-or-later
// Joins consoles in different houses, every one with every other. Game datagrams sent to our own address and "relay_port"
// come out on the other console, and answers arrive from that same port, so the game needs no
// changes. Two TCP streams connect the servers the same way.
#pragma once
#include <memory>
#include "wan_link.h"

namespace WanLink {
struct TunnelConfig {
    Config link;                    // one lane per peer; lane i uses the ports below + 3 * i
    std::string address;            // this console on the home network
    uint16_t relay_port = 31350;
    uint16_t game_port = 3658;      // where the game listens
    uint16_t stream_ports[2] = {31351, 31352};  // connect here to reach ...
    uint16_t stream_targets[2] = {31316, 31345}; // ... these ports on the other console
};
class Tunnel {
public:
    static std::unique_ptr<Tunnel> Start(const TunnelConfig& config);
    virtual ~Tunnel() = default;
    virtual bool Dials(size_t lane) const = 0; // only one side opens the streams
    virtual uint16_t RelayPort(size_t lane) const = 0;
    virtual uint16_t StreamPort(size_t lane, int stream) const = 0;
};
} // namespace WanLink
