// SPDX-License-Identifier: GPL-2.0-or-later
// Connects the servers of several consoles. Every server dials the others; when both directions
// work, the one dialed by the lower server id stays. Both sides prove that they know the secret.
#pragma once
#include <algorithm>
#include <functional>
#include <list>
#include "mini_common.h"

namespace MiniServer {
namespace {
struct Link {
    Socket socket = NO_SOCKET;
    bool dialed = false, connecting = false, greeted = false, ready = false, dead = false;
    int peer = -1; // index in the list of addresses
    string in, out, address, nonce, id;
    uint64_t heard = 0, sent = 0;
    string announced; // for the owner: last state sent
    uint64_t away_since = 0; // broken, but the same server may be back in a moment
    const char* why = "";
    // Through the internet tunnel, which ends on this console. The home network is preferred.
    bool Tunneled() const {
        return address == "127.0.0.1";
    }
    bool Usable() const {
        return (ready && !dead) || away_since != 0;
    }
};

class Links {
public:
    std::function<void(Link&)> up;
    std::function<void(Link&, uint8_t, string_view)> frame;
    std::function<void(Link&, Link*)> lost; // second: the link that took over, or null
    std::function<void(const string&)> log;
    std::list<Link> links;
    const string id = RandomBytes(8);

    // Addresses are "ip" or "ip:port".
    bool Open(uint16_t port_, const std::vector<string>& peers_, const string& secret_) {
        port = port_;
        peers = peers_;
        secret = Sha1("DS3 link" + secret_);
        next_dial.assign(peers.size(), 0);
        if (peers.empty()) {
            return true;
        }
        listener = OpenPort(SOCK_STREAM, port);
        return listener != NO_SOCKET;
    }
    bool Active() const {
        return !peers.empty();
    }
    void Send(Link& link, uint8_t type, string_view body) {
        Put<uint32_t>(link.out, static_cast<uint32_t>(body.size() + 1));
        link.out += static_cast<char>(type);
        link.out += body;
        link.sent = NowMs(false);
        link.dead |= link.out.size() > (8 << 20);
    }
    void SendAll(uint8_t type, string_view body) {
        for (Link& link : links) {
            if (link.Usable()) {
                Send(link, type, body);
            }
        }
    }
    Socket Fill(fd_set& readable, fd_set& writable, Socket highest) const {
        if (listener != NO_SOCKET) {
            FD_SET(listener, &readable);
            highest = std::max(highest, listener);
        }
        for (const Link& link : links) {
            if (link.away_since != 0) {
                continue;
            }
            if (!link.connecting) {
                FD_SET(link.socket, &readable);
            }
            if (link.connecting || !link.out.empty()) {
                FD_SET(link.socket, &writable);
            }
            highest = std::max(highest, link.socket);
        }
        return highest;
    }
    void Work(const fd_set& readable, const fd_set& writable) {
        static constexpr uint64_t HANDSHAKE = 8000, SILENCE = 20000, PING = 5000, DIAL = 2000,
                                  AWAY = 10000;
        if (!Active()) {
            return;
        }
        const uint64_t now = NowMs(false);
        for (Link& link : links) {
            if (link.dead || link.away_since != 0) {
                continue;
            }
            if (link.connecting && FD_ISSET(link.socket, &writable)) {
                int error = 0;
                SockLen size = sizeof(error);
                ::getsockopt(link.socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size);
                link.dead = error != 0;
                link.connecting = false;
            } else if (!link.connecting && FD_ISSET(link.socket, &readable)) {
                std::vector<char> data(16384);
                const auto got = ::recv(link.socket, data.data(), static_cast<int>(data.size()), 0);
                if (got > 0) {
                    link.in.append(data.data(), static_cast<size_t>(got));
                    link.heard = now;
                    Read(link);
                } else if (got == 0 || !WouldBlock()) {
                    link.why = got == 0 ? "closed by the other side" : "receive error";
                    link.dead = true;
                }
            }
            if (link.ready && now - link.sent > PING) {
                Send(link, 0, {});
            }
            if (!link.dead && !link.connecting && !link.out.empty()) {
                const auto sent = ::send(link.socket, link.out.data(), static_cast<int>(link.out.size()), 0);
                if (sent > 0) {
                    link.out.erase(0, static_cast<size_t>(sent));
                } else if (!WouldBlock()) {
                    link.why = "send error";
                    link.dead = true;
                }
            }
            if (now - std::min(now, link.heard) > (link.ready ? SILENCE : HANDSHAKE)) {
                link.why = "silence";
                link.dead = true;
            }
        }
        for (auto it = links.begin(); it != links.end();) {
            if (it->away_since != 0) {
                if (now - it->away_since > AWAY) {
                    log("link to " + it->address + " did not come back");
                    lost(*it, nullptr);
                    it = links.erase(it);
                } else {
                    ++it;
                }
                continue;
            }
            if (!it->dead) {
                ++it;
                continue;
            }
            CloseSocket(it->socket);
            if (it->ready) { // keep its players for a moment, Adopt hands them to the new link
                log("link to " + it->address + " broke: " + it->why);
                const auto other = std::find_if(links.begin(), links.end(), [&](const Link& l) {
                    return &l != &*it && l.ready && !l.dead && l.id == it->id;
                });
                if (other != links.end()) {
                    lost(*it, &*other);
                    it = links.erase(it);
                    continue;
                }
                it->ready = it->dead = false;
                it->socket = NO_SOCKET;
                it->peer = -1;
                it->out.clear(); // may hold half a message; new ones are kept from here on
                it->away_since = now;
                ++it;
                continue;
            }
            it = links.erase(it);
        }
        if (FD_ISSET(listener, &readable)) {
            sockaddr_in from{};
            SockLen size = sizeof(from);
            const Socket s = ::accept(listener, reinterpret_cast<sockaddr*>(&from), &size);
            const bool only_tunnel = std::all_of(peers.begin(), peers.end(), [](const string& p) {
                return p.starts_with("127.0.0.1");
            });
            if (s != NO_SOCKET && (links.size() >= 16 ||
                                   (only_tunnel && from.sin_addr.s_addr != htonl(INADDR_LOOPBACK)))) {
                CloseSocket(s);
            } else if (s != NO_SOCKET) {
                Add(s, from);
            }
        }
        for (size_t i = 0; i < peers.size(); i++) {
            const bool busy = std::any_of(links.begin(), links.end(),
                                          [&](const Link& l) { return l.peer == static_cast<int>(i); });
            const bool home = peers[i].starts_with("127.0.0.1") &&
                              std::any_of(links.begin(), links.end(), [](const Link& l) { return l.ready && !l.Tunneled(); });
            if (busy || home || now < next_dial[i]) {
                continue;
            }
            next_dial[i] = now + DIAL;
            const size_t colon = peers[i].find(':');
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(colon == string::npos
                                    ? port
                                    : static_cast<uint16_t>(std::strtoul(peers[i].c_str() + colon + 1, nullptr, 10)));
            const Socket s = inet_pton(AF_INET, peers[i].substr(0, colon).c_str(), &to.sin_addr) == 1
                                 ? ::socket(AF_INET, SOCK_STREAM, 0) : NO_SOCKET;
            if (s == NO_SOCKET) {
                continue;
            }
            Link& link = Add(s, to);
            link.dialed = link.connecting = true;
            link.peer = static_cast<int>(i);
            ::connect(s, reinterpret_cast<sockaddr*>(&to), sizeof(to)); // finishes in the background
        }
    }
    void Close() {
        for (const Link& link : links) {
            if (link.away_since == 0) {
                CloseSocket(link.socket);
            }
        }
        if (listener != NO_SOCKET) {
            CloseSocket(listener);
        }
    }

private:
    static constexpr string_view MAGIC = "DS3L";
    static constexpr size_t NONCE = 16, ID = 8, PROOF = 20, MAX_FRAME = 2 << 20;
    uint16_t port = 0;
    std::vector<string> peers;
    std::vector<uint64_t> next_dial;
    string secret;
    Socket listener = NO_SOCKET;

    Link& Add(Socket s, const sockaddr_in& address) {
        SetNonBlocking(s);
        char text[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &address.sin_addr, text, sizeof(text));
        Link& link = links.emplace_back();
        link.socket = s;
        link.address = text;
        link.nonce = RandomBytes(NONCE);
        link.heard = NowMs(false);
        link.out = string(MAGIC) + link.nonce + id;
        return link;
    }
    void Read(Link& link) {
        if (!link.greeted) {
            if (link.in.size() < MAGIC.size() + NONCE + ID) {
                return;
            }
            const string theirs = link.in.substr(MAGIC.size(), NONCE);
            link.id = link.in.substr(MAGIC.size() + NONCE, ID);
            if (!link.in.starts_with(MAGIC) || link.id == id) {
                if (link.id == id && link.peer >= 0) {
                    next_dial[link.peer] = ~uint64_t{0}; // our own address, no need to try again
                }
                link.dead = true;
                return;
            }
            link.in.erase(0, MAGIC.size() + NONCE + ID);
            link.greeted = true;
            link.out += Sha1(secret + theirs + link.nonce + id);
            link.nonce = Sha1(secret + link.nonce + theirs + link.id); // what they have to send
        }
        if (!link.ready) {
            if (link.in.size() < PROOF) {
                return;
            }
            if (link.in.compare(0, PROOF, link.nonce) != 0) {
                log("link from " + link.address + " refused, different key");
                link.dead = true;
                return;
            }
            link.in.erase(0, PROOF);
            link.ready = true;
            if (!Adopt(link)) {
                return;
            }
        }
        while (!link.dead && link.in.size() >= 4) {
            const uint32_t size = Get<uint32_t>(link.in.data());
            if (size == 0 || size > MAX_FRAME) {
                link.dead = true;
                return;
            }
            if (link.in.size() < 4 + size) {
                return;
            }
            const string body = link.in.substr(4, size);
            link.in.erase(0, 4 + size);
            if (body[0] != 0) {
                frame(link, static_cast<uint8_t>(body[0]), string_view(body).substr(1));
            }
        }
    }
    bool Adopt(Link& link) {
        for (Link& other : links) {
            if (&other == &link || !other.ready || other.dead || other.id != link.id) {
                continue;
            }
            const bool keep_dialed = id < link.id;
            const bool keep_new = link.Tunneled() != other.Tunneled()
                                      ? other.Tunneled()
                                      : other.dialed == link.dialed || link.dialed == keep_dialed;
            Link &winner = keep_new ? link : other, &loser = keep_new ? other : link;
            if (link.Tunneled() == other.Tunneled()) {
                winner.peer = std::max(winner.peer, loser.peer);
                loser.peer = -1;
            }
            loser.dead = true;
            loser.ready = false;
            if (!keep_new) {
                return false;
            }
            lost(loser, &winner);
        }
        for (auto it = links.begin(); it != links.end();) {
            if (it->away_since != 0 && it->id == link.id) {
                link.out += it->out;
                lost(*it, &link);
                it = links.erase(it);
            } else {
                ++it;
            }
        }
        log("linked with " + link.address);
        up(link);
        return true;
    }
};
} // namespace
} // namespace MiniServer
