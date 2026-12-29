// SPDX-License-Identifier: GPL-2.0-or-later
// Small Dark Souls III game server: login, character upload and summon signs.
// Protocol from ds3os (https://github.com/TLeonardUK/ds3os, MIT, Copyright (C) 2021 Tim Leonard).
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace MiniServer {
struct GameConfig {
    std::string private_key; // PEM text, "RSA PRIVATE KEY"
    uint16_t login_port = 50042, auth_port = 50000, game_port = 50010, link_port = 31345;
    std::vector<std::string> peers; // linked servers
    std::string link_secret;        // the same on all of them
    std::function<void(const std::string&)> log;
};
// Runs until stop is set. False if the key or a port cannot be used.
bool RunGame(const GameConfig& config, const std::atomic<bool>& stop);
} // namespace MiniServer
