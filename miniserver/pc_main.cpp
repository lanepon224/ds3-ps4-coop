// SPDX-License-Identifier: GPL-2.0-or-later
// PC program: miniserver <accounts file> [tcp udp web [private key file login auth game]]
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>
#include "game_server.h"
#include "mini_server.h"
#ifdef _WIN32
#include <winsock2.h>
#endif
int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    MiniServer::Config config;
    std::ifstream file(argc > 1 ? argv[1] : "accounts.txt");
    for (std::string line; std::getline(file, line);) {
        std::istringstream words(line);
        std::string name, word, last;
        words >> name;
        while (words >> word) {
            last = word;
        }
        if (!last.empty()) {
            config.accounts.push_back({name, last});
        }
    }
    const auto port = [&](int i) { return static_cast<uint16_t>(std::atoi(argv[i])); };
    if (argc > 4) {
        config.tcp_port = port(2);
        config.udp_port = port(3);
        config.web_port = port(4);
    }
    std::mutex mutex;
    config.log = [&](const std::string& text) { std::scoped_lock lock(mutex); std::printf("%s\n", text.c_str()); std::fflush(stdout); };
    std::atomic<bool> stop{false};
    MiniServer::GameConfig game;
    if (argc > 8) {
        std::ifstream key(argv[5]);
        game.private_key.assign(std::istreambuf_iterator<char>(key), {});
        game.login_port = port(6);
        game.auth_port = port(7);
        game.game_port = port(8);
        game.log = config.log;
        if (argc > 12) { // link port, game link port, peer, game peer
            config.link_port = port(9);
            game.link_port = port(10);
            config.peers = {argv[11]};
            game.peers = {argv[12]};
            config.link_secret = game.private_key;
        }
        std::thread([&] { MiniServer::RunGame(game, stop); }).detach();
    }
    return MiniServer::Run(config, stop) ? 0 : 1;
}
