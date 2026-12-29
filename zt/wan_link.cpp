// SPDX-License-Identifier: GPL-2.0-or-later
#include "mini_common.h" // sockets
#include "wan_link.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>
#include <pthread.h>
#include "include/ZeroTierOne.h"

namespace WanLink {
namespace {
constexpr uint64_t MESSAGE_TYPE = 0x4453334c494e4b00; // "DS3LINK" + channel

int64_t Now() { // ZeroTier wants wall clock milliseconds
    return static_cast<int64_t>(MiniServer::NowMs());
}

bool IsLocal(const sockaddr_storage* address) {
    if (address->ss_family != AF_INET) {
        return true;
    }
    const uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
    return ip >> 24 == 10 || ip >> 24 == 127 || ip >> 16 == 0xc0a8 || ip >> 20 == 0xac1 || ip >> 16 == 0xa9fe;
}

class ZeroTierLink final : public Link {
public:
    explicit ZeroTierLink(const Config& config_) : config(config_) {}
    ~ZeroTierLink() override {
        stop = true;
        if (running) {
            pthread_join(thread, nullptr);
        }
        if (node != nullptr) {
            ZT_Node_delete(node);
        }
        if (udp != NO_SOCKET) {
            CloseSocket(udp);
        }
    }
    bool Begin() {
        std::ifstream in(config.identity_file, std::ios::binary);
        identity.assign(std::istreambuf_iterator<char>(in), {});
        in.close();
        udp = MiniServer::OpenPort(SOCK_DGRAM, 0);
        if (udp == NO_SOCKET) {
            Log("no socket");
            return false;
        }
        int size = 1 << 20;
        ::setsockopt(udp, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&size), sizeof(size));
        ZT_Node_Callbacks calls{};
        calls.statePutFunction = [](ZT_Node*, void* self, void*, ZT_StateObjectType type, const uint64_t*,
                                    const void* data, int length) {
            static_cast<ZeroTierLink*>(self)->Put(type, data, length);
        };
        calls.stateGetFunction = [](ZT_Node*, void* self, void*, ZT_StateObjectType type, const uint64_t*,
                                    void* data, unsigned int length) {
            const std::string& id = static_cast<ZeroTierLink*>(self)->identity;
            if (type != ZT_STATE_OBJECT_IDENTITY_SECRET || id.empty() || id.size() > length) {
                return -1;
            }
            std::memcpy(data, id.data(), id.size());
            return static_cast<int>(id.size());
        };
        calls.wirePacketSendFunction = [](ZT_Node*, void* self, void*, int64_t, const sockaddr_storage* to,
                                          const void* data, unsigned int length, unsigned int) {
            const auto* link = static_cast<ZeroTierLink*>(self);
            if (to->ss_family != AF_INET) {
                return -1;
            }
            return ::sendto(link->udp, static_cast<const char*>(data), static_cast<int>(length), 0,
                            reinterpret_cast<const sockaddr*>(to), sizeof(sockaddr_in)) >= 0 ? 0 : -1;
        };
        calls.virtualNetworkFrameFunction = [](ZT_Node*, void*, void*, uint64_t, void**, uint64_t, uint64_t,
                                               unsigned int, unsigned int, const void*, unsigned int) {};
        calls.virtualNetworkConfigFunction = [](ZT_Node*, void*, void*, uint64_t, void**,
                                                ZT_VirtualNetworkConfigOperation,
                                                const ZT_VirtualNetworkConfig*) { return -1; };
        calls.eventCallback = [](ZT_Node*, void* self, void*, ZT_Event event, const void* data) {
            static_cast<ZeroTierLink*>(self)->Event(event, data);
        };
        calls.pathCheckFunction = [](ZT_Node*, void* self, void*, uint64_t peer, int64_t,
                                     const sockaddr_storage* address) {
            const Config& c = static_cast<ZeroTierLink*>(self)->config;
            const bool friendly = std::find(c.peers.begin(), c.peers.end(), peer) != c.peers.end();
            return friendly && (c.relay_only || (!c.allow_local && IsLocal(address))) ? 0 : 1;
        };
        const ZT_Node_Config options{};
        if (ZT_Node_new(&node, &options, this, nullptr, &calls, Now()) != ZT_RESULT_OK) {
            node = nullptr;
            Log("could not start");
            return false;
        }
        id = ZT_Node_address(node);
        AddLocalAddress();
        // The core uses large buffers on the stack; default threads on the PS4 are too small for it.
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, 1024 * 1024);
        running = pthread_create(&thread, &attributes,
                                 [](void* self) -> void* {
                                     static_cast<ZeroTierLink*>(self)->Run();
                                     return nullptr;
                                 }, this) == 0;
        pthread_attr_destroy(&attributes);
        return running;
    }
    uint64_t Id() const override {
        return id;
    }
    bool Online() const override {
        return online;
    }
    void Send(uint64_t to, uint8_t channel, std::string_view data) override {
        if (data.size() <= MAX_DATA) {
            ZT_Node_sendUserMessage(node, nullptr, to, MESSAGE_TYPE | channel, data.data(),
                                    static_cast<unsigned int>(data.size()));
        }
    }
    Path GetPath(uint64_t peer) const override {
        Path path;
        ZT_PeerList* list = ZT_Node_peers(node);
        for (unsigned long i = 0; list != nullptr && i < list->peerCount; i++) {
            const ZT_Peer& p = list->peers[i];
            if (p.address == peer) {
                path.latency_ms = p.latency;
                for (unsigned int k = 0; k < p.pathCount; k++) {
                    path.direct |= !p.paths[k].expired;
                }
            }
        }
        if (list != nullptr) {
            ZT_Node_freeQueryResult(node, list);
        }
        return path;
    }

private:
    Config config;
    std::string identity;
    Socket udp = NO_SOCKET;
    ZT_Node* node = nullptr;
    uint64_t id = 0;
    std::atomic<bool> stop{false}, online{false};
    bool running = false;
    pthread_t thread{};

    void Log(const std::string& text) const {
        if (config.log) {
            config.log("wan: " + text);
        }
    }
    void Put(ZT_StateObjectType type, const void* data, int length) {
        if (type != ZT_STATE_OBJECT_IDENTITY_SECRET || length <= 0) {
            return;
        }
        identity.assign(static_cast<const char*>(data), static_cast<size_t>(length));
        std::ofstream out(config.identity_file, std::ios::binary | std::ios::trunc);
        out << identity;
        if (!out) {
            Log("could not save the identity, the id will change next time");
        }
    }
    void Event(ZT_Event event, const void* data) {
        if (event == ZT_EVENT_USER_MESSAGE) {
            const auto& m = *static_cast<const ZT_UserMessage*>(data);
            if ((m.typeId & ~uint64_t{0xff}) == MESSAGE_TYPE && config.received &&
                std::find(config.peers.begin(), config.peers.end(), m.origin) != config.peers.end()) {
                static_cast<ZT_UserMessage*>(const_cast<void*>(data))->trusted = 1;
                config.received(m.origin, static_cast<uint8_t>(m.typeId),
                                {static_cast<const char*>(m.data), m.length});
            }
        } else if (event == ZT_EVENT_ONLINE || event == ZT_EVENT_OFFLINE) {
            online = event == ZT_EVENT_ONLINE;
            Log(online ? "online" : "offline");
        } else if (event == ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION) {
            Log("identity already in use, delete the identity file");
        }
    }
    // Lets two devices in one house find each other directly.
    void AddLocalAddress() {
        sockaddr_in bound{}, mine{};
        SockLen size = sizeof(bound);
        if (inet_pton(AF_INET, OwnAddress().c_str(), &mine.sin_addr) != 1 ||
            ::getsockname(udp, reinterpret_cast<sockaddr*>(&bound), &size) != 0) {
            return;
        }
        mine.sin_family = AF_INET;
        mine.sin_port = bound.sin_port;
        sockaddr_storage address{};
        std::memcpy(&address, &mine, sizeof(mine));
        ZT_Node_addLocalInterfaceAddress(node, &address);
    }
    void Run() {
        std::vector<char> buffer(16384);
        volatile int64_t deadline = 0;
        while (!stop) {
            const int64_t now = Now();
            if (now >= deadline) {
                ZT_Node_processBackgroundTasks(node, nullptr, now, &deadline);
            }
            const int64_t left = std::clamp<int64_t>(deadline - Now(), 1, 100);
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(udp, &readable);
            timeval wait{0, static_cast<int>(left * 1000)};
            if (::select(static_cast<int>(udp) + 1, &readable, nullptr, nullptr, &wait) <= 0) {
                continue;
            }
            for (int i = 0; i < 256; i++) {
                sockaddr_storage from{};
                SockLen size = sizeof(from);
                const auto got = ::recvfrom(udp, buffer.data(), static_cast<int>(buffer.size()), 0,
                                            reinterpret_cast<sockaddr*>(&from), &size);
                if (got <= 0) {
                    break;
                }
                ZT_Node_processWirePacket(node, nullptr, Now(), static_cast<int64_t>(udp), &from, buffer.data(),
                                          static_cast<unsigned int>(got), &deadline);
            }
        }
    }
};
} // namespace

std::string OwnAddress() {
    const Socket probe = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (probe == NO_SOCKET) {
        return {};
    }
    sockaddr_in to{}, mine{};
    to.sin_family = AF_INET;
    to.sin_port = htons(53);
    to.sin_addr.s_addr = htonl(0x08080808); // nothing is sent, this only picks our interface
    SockLen size = sizeof(mine);
    char text[INET_ADDRSTRLEN]{};
    if (::connect(probe, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0 &&
        ::getsockname(probe, reinterpret_cast<sockaddr*>(&mine), &size) == 0 && mine.sin_addr.s_addr != 0) {
        inet_ntop(AF_INET, &mine.sin_addr, text, sizeof(text));
    }
    CloseSocket(probe);
    return text;
}

std::unique_ptr<Link> Link::Start(const Config& config) {
    auto link = std::make_unique<ZeroTierLink>(config);
    return link->Begin() ? std::move(link) : nullptr;
}
} // namespace WanLink
