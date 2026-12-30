// SPDX-FileCopyrightText: Copyright 2026 shadNet Project
// SPDX-License-Identifier: GPL-2.0-or-later
// Small sign-in server for DS3 co-op: login, friends, invites, rooms and signaling addresses.
// Behaviour follows https://github.com/shadps4-emu/shadNet, reduced to what the plugin uses.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace MiniServer {
struct Account {
    std::string name, password; // account id = position + 1; everybody is friends with everybody
};
struct Config {
    std::vector<Account> accounts;
    uint16_t tcp_port = 31313, udp_port = 31314, web_port = 31315, link_port = 31316;
    std::vector<std::string> peers; // linked servers, "ip" or "ip:port"; may include our own address
    std::string tunnel_address; // this console, where the internet tunnel takes game traffic
    std::map<std::string, uint16_t> tunnel_ports; // player -> port there; empty: no tunnel
    std::string link_secret;        // the same on all of them
    std::function<void(const std::string&)> log;
};
// Runs until stop is set. False if a port could not be opened.
bool Run(const Config& config, const std::atomic<bool>& stop);
} // namespace MiniServer
