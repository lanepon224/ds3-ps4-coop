// SPDX-License-Identifier: GPL-2.0-or-later
#include "mini_common.h"
#include "wan_tunnel.h"

#include <algorithm>
#include <atomic>
#include <deque>
#include <mutex>
#include <pthread.h>

namespace WanLink {
namespace {
using namespace MiniServer;
enum Channel : uint8_t { GAME = 1, STREAM = 2 };
enum Kind : uint8_t { OPEN = 1, OPENED = 2, DATA = 3, ACK = 4, CLOSE = 5, HELLO = 6 };
constexpr size_t HEAD = 18;

// One TCP connection carried over datagrams that may get lost or change places.
struct Stream {
    static constexpr size_t SEGMENT = 1100, WINDOW = 48, MAX_WAITING = 1 << 20;
    Socket socket = NO_SOCKET, listener = NO_SOCKET;
    uint32_t epoch = 0, next = 0, acked = 0, expected = 0;
    bool opened = false, ack_due = false;
    uint64_t opened_at = 0;
    struct Segment {
        uint32_t number;
        string data;
        uint64_t sent;
    };
    std::deque<Segment> unacked;
    std::map<uint32_t, string> early;
    string to_socket;
};

// The way to one friend.
class Lane {
public:
    Lane(const TunnelConfig& c, size_t number)
        : config(Shift(c, number)), peer(c.link.peers[number]), game_port(c.game_port) {}
    void Stop() {
        stop = true;
        if (running) {
            pthread_join(thread, nullptr);
            running = false;
        }
    }
    ~Lane() { // the link has ended before, it uses the relay socket
        Stop();
        for (Stream& s : streams) {
            Reset(s);
            if (s.listener != NO_SOCKET) {
                CloseSocket(s.listener);
            }
        }
        if (relay != NO_SOCKET) {
            CloseSocket(relay);
        }
    }
    bool OpenRelay() {
        if (inet_pton(AF_INET, config.address.c_str(), &own) != 1) {
            return false;
        }
        relay = OpenPort(SOCK_DGRAM, config.relay_port);
        if (relay == NO_SOCKET) {
            Log("relay port not available");
        }
        return relay != NO_SOCKET;
    }
    void Receive(uint8_t channel, std::string_view data) {
        if (channel == GAME) { // straight to the game, no waiting
            ToGame(data);
        } else if (channel == STREAM) {
            std::scoped_lock lock(mutex);
            if (arrived.size() < 2000) {
                arrived.emplace_back(data);
            }
        }
    }
    bool Begin(Link* shared) {
        link = shared;
        for (int i = 0; i < 2 && Dials(); i++) {
            streams[i].listener = OpenPort(SOCK_STREAM, config.stream_ports[i]);
            if (streams[i].listener == NO_SOCKET) {
                Log("stream port not available");
                return false;
            }
        }
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, 1024 * 1024);
        running = pthread_create(&thread, &attributes,
                                 [](void* self) -> void* {
                                     static_cast<Lane*>(self)->Run();
                                     return nullptr;
                                 }, this) == 0;
        pthread_attr_destroy(&attributes);
        return running;
    }
    bool Dials() const {
        return link->Id() < peer;
    }
    const TunnelConfig& Ports() const {
        return config;
    }
    uint64_t Peer() const {
        return peer;
    }

private:
    static TunnelConfig Shift(TunnelConfig c, size_t number) {
        const auto by = static_cast<uint16_t>(3 * number);
        c.relay_port += by;
        c.stream_ports[0] += by;
        c.stream_ports[1] += by;
        return c;
    }
    const TunnelConfig config;
    const uint64_t peer;
    in_addr own{};
    std::atomic<uint16_t> game_port;
    Link* link = nullptr;
    Socket relay = NO_SOCKET;
    Stream streams[2];
    std::mutex mutex; // guards arrived
    std::deque<string> arrived;
    std::atomic<bool> stop{false};
    bool running = false;
    pthread_t thread{};
    std::atomic<uint64_t> game_in{0}, game_out{0};
    // A console that restarts gets a new number, so its old connections end at once.
    const uint32_t run = Get<uint32_t>(RandomBytes(4).data()) | 1;
    uint32_t peer_run = 0;
    uint64_t peer_heard = 0, next_hello = 0;

    void Log(const string& text) const {
        if (config.link.log) {
            config.link.log("tunnel " + std::to_string(config.relay_port) + ": " + text);
        }
    }
    void ToGame(std::string_view data) {
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(game_port);
        to.sin_addr = own;
        ::sendto(relay, data.data(), static_cast<int>(data.size()), 0, reinterpret_cast<sockaddr*>(&to), sizeof(to));
        game_in++;
    }
    void Tell(int index, Kind kind, uint32_t number, std::string_view data = {}) {
        Stream& s = streams[index];
        string out;
        out += static_cast<char>(index);
        out += static_cast<char>(kind);
        Put<uint32_t>(out, run);
        Put<uint32_t>(out, s.epoch);
        Put<uint32_t>(out, number);
        Put<uint32_t>(out, s.expected); // everything below this has arrived
        out += data;
        link->Send(peer, STREAM, out);
        s.ack_due = false;
    }
    void Reset(Stream& s) {
        if (s.socket != NO_SOCKET) {
            CloseSocket(s.socket);
        }
        const Socket listener = s.listener;
        s = Stream{};
        s.listener = listener;
    }
    void Arrived(const string& in) {
        if (in.size() < HEAD || static_cast<uint8_t>(in[0]) > 1) {
            return;
        }
        peer_heard = NowMs(false);
        if (const uint32_t theirs = Get<uint32_t>(in.data() + 2); theirs != peer_run) {
            if (peer_run != 0) {
                Log("the other console started again");
                for (Stream& s : streams) {
                    Reset(s);
                }
            }
            peer_run = theirs;
        }
        if (static_cast<uint8_t>(in[1]) == HELLO) {
            return;
        }
        const int index = in[0];
        const uint8_t kind = static_cast<uint8_t>(in[1]);
        const uint32_t epoch = Get<uint32_t>(in.data() + 6), number = Get<uint32_t>(in.data() + 10),
                       ack = Get<uint32_t>(in.data() + 14);
        Stream& s = streams[index];
        if (kind == OPEN && !Dials()) {
            if (s.epoch != epoch) {
                Reset(s);
                sockaddr_in to{};
                to.sin_family = AF_INET;
                to.sin_port = htons(config.stream_targets[index]);
                to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                const Socket k = ::socket(AF_INET, SOCK_STREAM, 0);
                if (k == NO_SOCKET || ::connect(k, reinterpret_cast<sockaddr*>(&to), sizeof(to)) != 0) {
                    if (k != NO_SOCKET) {
                        CloseSocket(k);
                    }
                    return; // the server there is not ready, the other side asks again
                }
                SetNonBlocking(k);
                s.socket = k;
                s.epoch = epoch;
                s.opened = true;
            }
            Tell(index, OPENED, 0);
            return;
        }
        if (epoch != s.epoch || s.socket == NO_SOCKET) {
            if (kind == DATA) { // tell the other side that this connection is over
                const uint32_t mine = s.epoch;
                s.epoch = epoch;
                Tell(index, CLOSE, 0);
                s.epoch = mine;
            }
            return;
        }
        if (kind == CLOSE) {
            Reset(s);
            return;
        }
        s.opened = true;
        if (ack - s.acked <= s.next - s.acked) {
            s.acked = ack;
            while (!s.unacked.empty() && static_cast<int32_t>(ack - s.unacked.front().number) > 0) {
                s.unacked.pop_front();
            }
        }
        if (kind == DATA) {
            s.ack_due = true;
            if (number - s.expected < 2 * Stream::WINDOW && s.to_socket.size() < Stream::MAX_WAITING) {
                s.early.emplace(number, in.substr(HEAD));
                for (auto it = s.early.find(s.expected); it != s.early.end(); it = s.early.find(s.expected)) {
                    s.to_socket += it->second;
                    s.early.erase(it);
                    s.expected++;
                }
            }
        }
    }
    void Pump(int index, const fd_set& readable) {
        static constexpr uint64_t REPEAT = 400, OPEN_TIMEOUT = 7000;
        Stream& s = streams[index];
        const uint64_t now = NowMs(false);
        if (s.listener != NO_SOCKET && FD_ISSET(s.listener, &readable)) {
            const Socket k = ::accept(s.listener, nullptr, nullptr);
            if (k != NO_SOCKET) {
                Reset(s);
                SetNonBlocking(k);
                s.socket = k;
                s.epoch = Get<uint32_t>(RandomBytes(4).data()) | 1;
                s.opened_at = now;
                s.unacked.clear();
            }
        }
        if (s.socket == NO_SOCKET) {
            return;
        }
        if (!s.opened) {
            if (now - s.opened_at > OPEN_TIMEOUT) {
                Reset(s);
            } else if ((now - s.opened_at) / 500 >= s.next) { // s.next is unused until opened
                s.next++;
                Tell(index, OPEN, 0);
            }
            if (s.socket != NO_SOCKET && s.opened) {
                s.next = 0;
            }
            return;
        }
        if (!s.to_socket.empty()) {
            const auto sent = ::send(s.socket, s.to_socket.data(), static_cast<int>(s.to_socket.size()), 0);
            if (sent > 0) {
                s.to_socket.erase(0, static_cast<size_t>(sent));
            } else if (!WouldBlock()) {
                Tell(index, CLOSE, 0);
                Reset(s);
                return;
            }
        }
        while (s.unacked.size() < Stream::WINDOW) {
            char data[Stream::SEGMENT];
            const auto got = ::recv(s.socket, data, sizeof(data), 0);
            if (got > 0) {
                s.unacked.push_back({s.next++, string(data, static_cast<size_t>(got)), now});
                Tell(index, DATA, s.unacked.back().number, s.unacked.back().data);
            } else {
                if (got == 0 || !WouldBlock()) {
                    Tell(index, CLOSE, 0);
                    Reset(s);
                    return;
                }
                break;
            }
        }
        for (Stream::Segment& segment : s.unacked) {
            if (now - segment.sent > REPEAT) {
                segment.sent = now;
                Tell(index, DATA, segment.number, segment.data);
            }
        }
        if (s.ack_due) {
            Tell(index, ACK, 0);
        }
    }
    void Run() {
        std::vector<char> buffer(4096);
        uint64_t next_report = NowMs(false) + 60000;
        while (!stop) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(relay, &readable);
            Socket highest = relay;
            for (const Stream& s : streams) {
                for (const Socket k : {s.listener, s.opened && s.unacked.size() < Stream::WINDOW ? s.socket : NO_SOCKET}) {
                    if (k != NO_SOCKET) {
                        FD_SET(k, &readable);
                        highest = std::max(highest, k);
                    }
                }
            }
            timeval wait{0, 10000};
            if (::select(static_cast<int>(highest) + 1, &readable, nullptr, nullptr, &wait) < 0) {
                FD_ZERO(&readable);
            }
            if (FD_ISSET(relay, &readable)) {
                for (int i = 0; i < 256; i++) {
                    sockaddr_in from{};
                    SockLen size = sizeof(from);
                    const auto got = ::recvfrom(relay, buffer.data(), static_cast<int>(buffer.size()), 0,
                                                reinterpret_cast<sockaddr*>(&from), &size);
                    if (got <= 0) {
                        break;
                    }
                    if (from.sin_addr.s_addr == own.s_addr) { // only our own game
                        game_port = ntohs(from.sin_port);
                        link->Send(peer, GAME, {buffer.data(), static_cast<size_t>(got)});
                        game_out++;
                    }
                }
            }
            std::deque<string> batch;
            {
                std::scoped_lock lock(mutex);
                batch.swap(arrived);
            }
            for (const string& message : batch) {
                if (message.empty()) {
                    continue;
                }
                Stream& s = streams[static_cast<uint8_t>(message[0]) & 1];
                const bool was_open = s.opened;
                Arrived(message);
                if (!was_open && s.opened && Dials()) {
                    s.next = 0; // numbering starts now
                }
            }
            static constexpr uint64_t HELLO_EVERY = 2000, GONE = 12000;
            const uint64_t clock = NowMs(false);
            if (clock >= next_hello) {
                next_hello = clock + HELLO_EVERY;
                const bool due = streams[0].ack_due;
                Tell(0, HELLO, 0);
                streams[0].ack_due = due;
            }
            if (peer_heard != 0 && clock - peer_heard > GONE) {
                Log("the other console is gone");
                peer_heard = 0;
                for (Stream& s : streams) {
                    Reset(s);
                }
            }
            for (int i = 0; i < 2; i++) {
                Pump(i, readable);
            }
            if (const uint64_t now = NowMs(false); now >= next_report) {
                next_report = now + 60000;
                const Path path = link->GetPath(peer);
                Log(string(link->Online() ? "online" : "offline") + (path.direct ? ", direct" : ", relayed") +
                    ", latency " + std::to_string(path.latency_ms) + ", game out " + std::to_string(game_out) +
                    " in " + std::to_string(game_in));
            }
        }
    }
};

class TunnelImpl final : public Tunnel {
public:
    ~TunnelImpl() override {
        for (const auto& lane : lanes) {
            lane->Stop();
        }
        link.reset();
    }
    bool Begin(const TunnelConfig& config) {
        for (size_t i = 0; i < config.link.peers.size(); i++) {
            lanes.push_back(std::make_unique<Lane>(config, i));
            if (!lanes.back()->OpenRelay()) {
                return false;
            }
        }
        Config c = config.link;
        c.received = [this](uint64_t from, uint8_t channel, std::string_view data) {
            for (const auto& lane : lanes) {
                if (lane->Peer() == from) {
                    lane->Receive(channel, data);
                }
            }
        };
        link = lanes.empty() ? nullptr : Link::Start(c);
        return link != nullptr &&
               std::all_of(lanes.begin(), lanes.end(), [&](const auto& lane) { return lane->Begin(link.get()); });
    }
    bool Dials(size_t lane) const override {
        return lanes[lane]->Dials();
    }
    uint16_t RelayPort(size_t lane) const override {
        return lanes[lane]->Ports().relay_port;
    }
    uint16_t StreamPort(size_t lane, int stream) const override {
        return lanes[lane]->Ports().stream_ports[stream];
    }

private:
    std::vector<std::unique_ptr<Lane>> lanes;
    std::unique_ptr<Link> link;
};
} // namespace

std::unique_ptr<Tunnel> Tunnel::Start(const TunnelConfig& config) {
    auto tunnel = std::make_unique<TunnelImpl>();
    return tunnel->Begin(config) ? std::move(tunnel) : nullptr;
}
} // namespace WanLink
