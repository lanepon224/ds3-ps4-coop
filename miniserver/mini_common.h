// SPDX-License-Identifier: GPL-2.0-or-later
// Sockets and just enough protobuf for both small servers.
#pragma once
#include <chrono>
#include <cstdint>
#include <map>
#ifndef _WIN32
#include <orbis/libkernel.h>
#endif
#include <random>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using Socket = SOCKET;
using SockLen = int;
static constexpr Socket NO_SOCKET = INVALID_SOCKET;
static void CloseSocket(Socket s) { closesocket(s); }
static bool WouldBlock() { return WSAGetLastError() == WSAEWOULDBLOCK; }
static void SetNonBlocking(Socket s) { u_long on = 1; ioctlsocket(s, FIONBIO, &on); }
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using Socket = int;
using SockLen = socklen_t;
static constexpr Socket NO_SOCKET = -1;
static void CloseSocket(Socket s) { ::close(s); }
static bool WouldBlock() { return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR; }
static void SetNonBlocking(Socket s) {
    int on = 1;
#ifdef SO_NOSIGPIPE // writing to a closed connection must not end the game
    ::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
#ifdef SO_NBIO
    ::setsockopt(s, SOL_SOCKET, SO_NBIO, &on, sizeof(on));
#else
    (void)on;
#endif
}
#endif

namespace MiniServer {
namespace {
using std::string;
using std::string_view;

// "wall" false: only for measuring time. On the PS4 std::chrono::steady_clock asks for clock 1, which
// is "monotonic" on Linux but the CPU time used by the process on the console: far too slow at the
// title screen, too fast while playing.
uint64_t NowMs(bool wall = true) {
    using namespace std::chrono;
    if (wall) {
        return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    }
#ifdef _WIN32
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
#else
    return sceKernelGetProcessTime() / 1000;
#endif
}

template <typename T>
void Put(string& out, T value) { // little endian
    for (size_t i = 0; i < sizeof(T); i++) {
        out += static_cast<char>(static_cast<uint64_t>(value) >> (8 * i));
    }
}
template <typename T>
T Get(const char* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(T); i++) {
        v |= static_cast<uint64_t>(static_cast<uint8_t>(p[i])) << (8 * i);
    }
    return static_cast<T>(v);
}
void PutBlob(string& out, string_view blob) {
    Put<uint32_t>(out, static_cast<uint32_t>(blob.size()));
    out += blob;
}

// Just enough protobuf: varints and byte strings. Zero and empty values are left out (proto3).
struct Writer {
    string out;
    void Varint(uint64_t v) {
        for (; v >= 0x80; v >>= 7) {
            out += static_cast<char>(v | 0x80);
        }
        out += static_cast<char>(v);
    }
    Writer& Int(uint32_t field, uint64_t v) {
        if (v != 0) {
            Varint(field << 3);
            Varint(v);
        }
        return *this;
    }
    Writer& Always(uint32_t field, uint64_t v) { // proto2 keeps zeros
        Varint(field << 3);
        Varint(v);
        return *this;
    }
    Writer& Message(uint32_t field, string_view v) { // also written when empty
        Varint(field << 3 | 2);
        Varint(v.size());
        out += v;
        return *this;
    }
    Writer& Bytes(uint32_t field, string_view v) {
        return v.empty() ? *this : Message(field, v);
    }
};
struct Reader {
    std::map<uint32_t, uint64_t> ints;
    std::multimap<uint32_t, string> blobs;
    bool ok = true;

    explicit Reader(string_view in) {
        size_t pos = 0;
        const auto varint = [&]() -> uint64_t {
            uint64_t v = 0;
            for (int shift = 0; shift < 64; shift += 7) {
                if (pos >= in.size()) {
                    break;
                }
                const uint8_t c = in[pos++];
                v |= static_cast<uint64_t>(c & 0x7f) << shift;
                if ((c & 0x80) == 0) {
                    return v;
                }
            }
            ok = false;
            return 0;
        };
        while (ok && pos < in.size()) {
            const uint64_t key = varint();
            const uint32_t field = static_cast<uint32_t>(key >> 3);
            switch (key & 7) {
            case 0:
                ints[field] = varint();
                break;
            case 2: {
                const uint64_t size = varint();
                if (!ok || size > in.size() - pos) {
                    ok = false;
                    break;
                }
                blobs.emplace(field, string(in.substr(pos, size)));
                pos += size;
                break;
            }
            case 1:
            case 5: {
                const size_t size = (key & 7) == 1 ? 8 : 4;
                ok = in.size() - pos >= size;
                pos += ok ? size : 0;
                break;
            }
            default:
                ok = false;
            }
        }
    }
    uint64_t Int(uint32_t field) const {
        const auto it = ints.find(field);
        return it == ints.end() ? 0 : it->second;
    }
    string Bytes(uint32_t field) const {
        const auto it = blobs.find(field);
        return it == blobs.end() ? string() : it->second;
    }
    std::vector<string> All(uint32_t field) const {
        std::vector<string> all;
        for (auto [it, end] = blobs.equal_range(field); it != end; ++it) {
            all.push_back(it->second);
        }
        return all;
    }
};

Socket OpenPort(int type, uint16_t port) {
    const Socket s = ::socket(AF_INET, type, 0);
    if (s == NO_SOCKET) {
        return NO_SOCKET;
    }
#ifndef _WIN32 // on Windows this option would let two servers share a port
    int on = 1;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&on), sizeof(on));
#endif
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (::bind(s, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        (type == SOCK_STREAM && ::listen(s, 16) != 0)) {
#ifdef _WIN32 // keep the reason for the log
        const int error = WSAGetLastError();
        CloseSocket(s);
        WSASetLastError(error);
#else
        const int error = errno;
        CloseSocket(s);
        errno = error;
#endif
        return NO_SOCKET;
    }
    SetNonBlocking(s);
    return s;
}


string RandomBytes(size_t count) {
    std::random_device random;
    string out(count, '\0');
    for (char& c : out) {
        c = static_cast<char>(random());
    }
    return out;
}

template <typename T>
void PutBig(string& out, T value) {
    for (size_t i = sizeof(T); i-- > 0;) {
        out += static_cast<char>(static_cast<uint64_t>(value) >> (8 * i));
    }
}
template <typename T>
T GetBig(const char* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(T); i++) {
        v = v << 8 | static_cast<uint8_t>(p[i]);
    }
    return static_cast<T>(v);
}

string Sha1(string_view in) {
    uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    string data(in);
    data += '\x80';
    while (data.size() % 64 != 56) {
        data += '\0';
    }
    PutBig<uint64_t>(data, in.size() * 8);
    const auto rotate = [](uint32_t v, int n) { return v << n | v >> (32 - n); };
    for (size_t at = 0; at < data.size(); at += 64) {
        uint32_t w[80];
        for (int i = 0; i < 80; i++) {
            w[i] = i < 16 ? GetBig<uint32_t>(data.data() + at + 4 * i)
                          : rotate(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            const uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d
                             : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            static constexpr uint32_t K[] = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6};
            const uint32_t next = rotate(a, 5) + f + e + K[i / 20] + w[i];
            e = d;
            d = c;
            c = rotate(b, 30);
            b = a;
            a = next;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }
    string out;
    for (const uint32_t v : h) {
        PutBig(out, v);
    }
    return out;
}

} // namespace
} // namespace MiniServer
