// SPDX-License-Identifier: GPL-2.0-or-later
// Protocol from ds3os (MIT, Copyright (C) 2021 Tim Leonard), reduced to what co-op needs.
#include "mini_common.h"
#include "mini_link.h"
#include "game_server.h"

#include <algorithm>
#include <cstring>
#include <deque>
#include <list>
#include <memory>
#include <random>
#include <set>
#include "cwc.h"
#include "zlib.h"

namespace MiniServer {
namespace {

// ---- RSA, only what the first two messages need ----

// XORs data with the MGF1-SHA1 mask of seed.
void Mask(string& data, const string& seed) {
    for (uint32_t block = 0; block * 20 < data.size(); block++) {
        string input = seed;
        PutBig(input, block);
        const string mask = Sha1(input);
        for (size_t i = 0; i < 20 && block * 20 + i < data.size(); i++) {
            data[block * 20 + i] ^= mask[i];
        }
    }
}

using Limbs = std::vector<uint32_t>; // little endian
Limbs ToLimbs(string_view bytes, size_t count) {
    Limbs out(count);
    for (size_t i = 0; i < bytes.size() && i / 4 < count; i++) {
        out[i / 4] |= static_cast<uint32_t>(static_cast<uint8_t>(bytes[bytes.size() - 1 - i])) << (i % 4 * 8);
    }
    return out;
}
string ToBytes(const Limbs& limbs) {
    string out;
    for (size_t i = limbs.size(); i-- > 0;) {
        PutBig(out, limbs[i]);
    }
    return out;
}
bool Less(const Limbs& a, const Limbs& b) {
    return std::lexicographical_compare(a.rbegin(), a.rend(), b.rbegin(), b.rend());
}
void Subtract(Limbs& a, const Limbs& b) {
    int64_t borrow = 0;
    for (size_t i = 0; i < a.size(); i++) {
        borrow += static_cast<int64_t>(a[i]) - b[i];
        a[i] = static_cast<uint32_t>(borrow);
        borrow >>= 32;
    }
}

// base^exponent mod n for an odd n, with Montgomery multiplication.
Limbs ModPow(const Limbs& base, string_view exponent, const Limbs& n) {
    const size_t k = n.size();
    uint32_t inverse = 1;
    for (int i = 0; i < 5; i++) {
        inverse *= 2 - n[0] * inverse;
    }
    inverse = 0 - inverse;
    const auto multiply = [&](const Limbs& a, const Limbs& b) {
        Limbs t(k + 2);
        for (size_t i = 0; i < k; i++) {
            uint64_t carry = 0;
            for (size_t j = 0; j < k; j++) {
                carry += static_cast<uint64_t>(a[j]) * b[i] + t[j];
                t[j] = static_cast<uint32_t>(carry);
                carry >>= 32;
            }
            carry += t[k];
            t[k] = static_cast<uint32_t>(carry);
            t[k + 1] = static_cast<uint32_t>(carry >> 32);
            const uint32_t m = t[0] * inverse;
            carry = (static_cast<uint64_t>(m) * n[0] + t[0]) >> 32;
            for (size_t j = 1; j < k; j++) {
                carry += static_cast<uint64_t>(m) * n[j] + t[j];
                t[j - 1] = static_cast<uint32_t>(carry);
                carry >>= 32;
            }
            carry += t[k];
            t[k - 1] = static_cast<uint32_t>(carry);
            t[k] = t[k + 1] + static_cast<uint32_t>(carry >> 32);
        }
        const bool over = t[k] != 0;
        t.resize(k);
        if (over || !Less(t, n)) {
            Subtract(t, n);
        }
        return t;
    };
    Limbs square(k), one(k); // square = 2^(64k) mod n
    one[0] = square[0] = 1;
    for (size_t i = 0; i < 64 * k; i++) {
        uint32_t carry = 0;
        for (uint32_t& limb : square) {
            const uint32_t next = limb >> 31;
            limb = limb << 1 | carry;
            carry = next;
        }
        if (carry != 0 || !Less(square, n)) {
            Subtract(square, n);
        }
    }
    const Limbs x = multiply(base, square);
    Limbs result = multiply(one, square);
    for (const char c : exponent) {
        for (int bit = 7; bit >= 0; bit--) {
            result = multiply(result, result);
            if (c >> bit & 1) {
                result = multiply(result, x);
            }
        }
    }
    return multiply(result, one);
}

struct RsaKey {
    string n, e, d; // big endian, no leading zeros

    bool Load(const string& pem) {
        static constexpr string_view BEGIN = "-----BEGIN RSA PRIVATE KEY-----";
        const size_t start = pem.find(BEGIN), end = pem.find("-----END", start);
        if (start == string::npos || end == string::npos) {
            return false;
        }
        string der;
        uint32_t bits = 0, count = 0;
        for (size_t i = start + BEGIN.size(); i < end; i++) {
            static constexpr string_view ALPHABET =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            const size_t value = ALPHABET.find(pem[i]);
            if (value == string_view::npos) {
                continue;
            }
            bits = bits << 6 | static_cast<uint32_t>(value);
            if ((count += 6) >= 8) {
                count -= 8;
                der += static_cast<char>(bits >> count);
            }
        }
        size_t at = 0;
        const auto open = [&](char tag) -> size_t { // returns the length, at = content
            if (at + 2 > der.size() || der[at] != tag) {
                return 0;
            }
            size_t length = static_cast<uint8_t>(der[at + 1]);
            at += 2;
            if (length >= 0x80) {
                size_t bytes = length & 0x7f;
                length = 0;
                for (; bytes > 0 && at < der.size(); bytes--) {
                    length = length << 8 | static_cast<uint8_t>(der[at++]);
                }
            }
            return length <= der.size() - at ? length : 0;
        };
        const auto integer = [&] {
            const size_t length = open(0x02);
            string value = der.substr(at, length);
            at += length;
            value.erase(0, std::min(value.find_first_not_of('\0'), value.size()));
            return value;
        };
        if (open(0x30) == 0) {
            return false;
        }
        integer(); // version
        n = integer();
        e = integer();
        d = integer();
        return n.size() == 256 && !e.empty() && !d.empty() && (n.back() & 1);
    }

    bool Decrypt(string_view in, string& out) const { // OAEP with SHA-1
        const Limbs modulus = ToLimbs(n, n.size() / 4), value = ToLimbs(in, n.size() / 4);
        if (in.size() != n.size() || !Less(value, modulus)) {
            return false;
        }
        const string block = ToBytes(ModPow(value, d, modulus));
        string seed = block.substr(1, 20), data = block.substr(21);
        Mask(seed, data);
        Mask(data, seed);
        const size_t one = data.find_first_not_of('\0', 20);
        if (block[0] != 0 || data.compare(0, 20, Sha1("")) != 0 || one == string::npos || data[one] != 1) {
            return false;
        }
        out = data.substr(one + 1);
        return true;
    }

    string Sign(string_view in) const { // X9.31 padding, "private encrypt"
        string block(1, '\x6b');
        block.append(n.size() - in.size() - 3, '\xbb');
        block += '\xba';
        block += in;
        block += '\xcc';
        const Limbs modulus = ToLimbs(n, n.size() / 4);
        const Limbs result = ModPow(ToLimbs(block, modulus.size()), d, modulus);
        Limbs other = modulus;
        Subtract(other, result);
        return ToBytes(Less(other, result) ? other : result);
    }
};

// ---- CWC-AES ----

struct Cwc {
    static constexpr size_t IV = 11, TAG = 16;
    cwc_ctx context;

    explicit Cwc(const string& key) {
        cwc_init_and_key(reinterpret_cast<const unsigned char*>(key.data()),
                         static_cast<unsigned long>(key.size()), &context);
    }
    static unsigned char* Raw(string& s) {
        return reinterpret_cast<unsigned char*>(s.data());
    }
    // Returns iv + tag; data is encrypted in place. The extra bytes are only authenticated.
    string Encrypt(string& data, string_view extra = {}) {
        string iv = RandomBytes(IV), tag(TAG, '\0'), header = iv + string(extra);
        cwc_encrypt_message(Raw(iv), IV, Raw(header), static_cast<unsigned long>(header.size()), Raw(data),
                            static_cast<unsigned long>(data.size()), Raw(tag), TAG, &context);
        return iv + tag;
    }
    bool Decrypt(string iv, string tag, string& data, string_view extra = {}) {
        string header = iv + string(extra);
        return cwc_decrypt_message(Raw(iv), IV, Raw(header), static_cast<unsigned long>(header.size()),
                                   Raw(data), static_cast<unsigned long>(data.size()), Raw(tag), TAG,
                                   &context) != RETURN_ERROR;
    }
};

// ---- Game messages ----

enum Opcode : uint8_t { SYN = 2, DAT = 4, HBT = 5, FIN = 6, RST = 7, ACK = 0x31, SYN_ACK = 0x32,
                        DAT_ACK = 0x34, FIN_ACK = 0x36 };
constexpr uint32_t WRAP = 4096;
constexpr size_t MAX_FRAGMENT = 900, COMPRESS_FROM = 512, MAX_MESSAGE = 1 << 20;
constexpr uint32_t PUSH = 0x320, REPLY = 0;

string ReliablePacket(uint8_t opcode, uint32_t local, uint32_t remote, string_view payload = {}) {
    string out("\xf5\x02", 2);
    out += static_cast<char>(local);
    out += static_cast<char>((local >> 8 & 15) << 4 | (remote >> 8 & 15));
    out += static_cast<char>(remote);
    out += static_cast<char>(opcode);
    out += '\xff';
    out += payload;
    return out;
}
bool ReadHeader(string_view in, uint8_t& opcode, uint32_t& local, uint32_t& remote) {
    if (in.size() < 7 || in[0] != '\xf5' || in[1] != 2) {
        return false;
    }
    const auto at = [&](size_t i) { return static_cast<uint32_t>(static_cast<uint8_t>(in[i])); };
    local = at(2) | (at(3) >> 4) << 8;
    remote = at(4) | (at(3) & 15) << 8;
    opcode = static_cast<uint8_t>(in[5]);
    return true;
}

string GameMessage(uint32_t type, uint32_t index, string_view body) {
    string out;
    PutBig<uint32_t>(out, 12);
    PutBig<uint32_t>(out, type);
    Put<uint32_t>(out, index);
    if (type == REPLY) {
        for (const uint32_t v : {0, 1, 0, 0}) {
            Put<uint32_t>(out, v);
        }
    }
    out += body;
    return out;
}

// Splits one message into fragments, compressed the way the game insists on.
std::vector<string> Fragments(const string& message, uint16_t counter) {
    string data = message;
    const bool compress = message.size() >= COMPRESS_FROM;
    if (compress) {
        data.resize(compressBound(static_cast<uLong>(message.size())) + 64);
        z_stream z{};
        deflateInit2(&z, 7, Z_DEFLATED, 13, 9, Z_DEFAULT_STRATEGY);
        z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(message.data()));
        z.avail_in = static_cast<uInt>(message.size());
        z.next_out = reinterpret_cast<Bytef*>(data.data());
        z.avail_out = static_cast<uInt>(data.size());
        deflate(&z, Z_FINISH);
        data.resize(z.total_out);
        deflateEnd(&z);
    }
    std::vector<string> out;
    for (size_t at = 0; at < data.size(); at += MAX_FRAGMENT) {
        const string part = data.substr(at, MAX_FRAGMENT);
        string& f = out.emplace_back();
        Put<uint16_t>(f, counter);
        f += static_cast<char>(compress);
        f.append(3, '\0');
        PutBig<uint16_t>(f, static_cast<uint16_t>(data.size()));
        f += '\0';
        f += static_cast<char>(out.size() - 1);
        PutBig<uint16_t>(f, static_cast<uint16_t>(part.size()));
        if (compress && at == 0) {
            PutBig<uint32_t>(f, static_cast<uint32_t>(message.size()));
        }
        f += part;
    }
    return out;
}

struct Assembler {
    string data;
    uint32_t full_size = 0;
    // True when a whole message is ready in out.
    bool Add(string_view f, string& out) {
        if (f.size() < 12) {
            return false;
        }
        const bool compressed = f[2] != 0;
        const size_t total = GetBig<uint16_t>(f.data() + 6);
        const bool first = f[9] == 0;
        f.remove_prefix(12);
        if (first) {
            data.clear();
            if (compressed) {
                if (f.size() < 4) {
                    return false;
                }
                full_size = GetBig<uint32_t>(f.data());
                f.remove_prefix(4);
            }
        }
        data += f;
        if (data.size() < total) {
            return false;
        }
        if (compressed) {
            if (full_size > MAX_MESSAGE) {
                return false;
            }
            out.assign(full_size, '\0');
            uLongf size = full_size;
            if (uncompress(reinterpret_cast<Bytef*>(out.data()), &size,
                           reinterpret_cast<const Bytef*>(data.data()), static_cast<uLong>(data.size())) != Z_OK) {
                return false;
            }
            out.resize(size);
        } else {
            out = data;
        }
        data.clear();
        return true;
    }
};

struct TcpClient {
    Socket socket = NO_SOCKET;
    bool auth = false, dead = false;
    string in, out, server_ip, game_key;
    uint64_t since = 0;
    int step = 0;
    uint16_t sent = 0;
    bool rsa = true;
    std::unique_ptr<Cwc> cwc; // plain when rsa is false and this is empty
};

struct InFlight {
    uint32_t local = 0;
    string packet;
    uint64_t sent = 0;
    int attempts = 0;
};
struct Peer {
    sockaddr_in address{};
    string token, steam;
    std::unique_ptr<Cwc> cwc;
    enum { Waiting, SynReceived, Established } state = Waiting;
    bool dead = false;
    uint32_t local = 0, local_acked = 0, remote = 0, remote_acked = 0, player = 0;
    uint16_t messages = 0;
    std::deque<InFlight> waiting, in_flight;
    Assembler assembler;
    uint64_t last_seen = 0, last_ack = 0;
};

struct Sign {
    uint32_t id = 0, area = 0, type = 0, player = 0, summoner = 0;
    string steam, parameters, data;
    std::set<uint32_t> aware;
    Link* link = nullptr;          // the server it lives on, null = here
    Link* summoner_link = nullptr; // where the summoner plays, null = here
};

// Same rules and limits as the ds3os configuration we used before.
bool CanMatch(const Reader& host, const Reader& guest) {
    if (host.Bytes(10) != guest.Bytes(10)) {
        return false;
    }
    if (!host.Bytes(10).empty()) {
        return true;
    }
    static constexpr uint32_t WEAPON[] = {1, 2, 3, 4, 6, 7, 8, 9, 10, 10, 10};
    const float a = static_cast<float>(host.Int(6)), b = static_cast<float>(guest.Int(6));
    const uint32_t wa = static_cast<uint32_t>(std::min<uint64_t>(host.Int(14), 10)),
                   wb = static_cast<uint32_t>(std::min<uint64_t>(guest.Int(14), 10));
    const bool level = a >= 351 ? b >= 351 : b >= a * 0.9f - 10 && b <= a * 1.1f + 10;
    return level && wb <= WEAPON[wa] && wa <= WEAPON[wb];
}

// The game ignores signs whose data names a map it has not loaded. Gives a copy the host's map and
// area; the host's plugin then moves it to the exact position.
string Relabel(string data, uint32_t from, uint32_t to) {
    const auto map = [](uint32_t area) { return (area / 10000) << 24 | (area / 1000 % 10) << 16; };
    const auto at = [&](size_t offset) { return Get<uint32_t>(data.data() + offset); };
    if (data.size() < 68 || at(12) != 10 || at(16) != 4 || at(20) != map(from) || at(56) != 10 ||
        at(60) != 4 || at(64) != from) {
        return data;
    }
    string value;
    Put<uint32_t>(value, map(to));
    Put<uint32_t>(value, to);
    data.replace(20, 4, value, 0, 4);
    data.replace(64, 4, value, 4, 4);
    return data;
}

constexpr uint16_t UPLOAD_MASK[] = {
    0x2, 0x0, 0x64, 0x24, 0x66, 0x10, 0x69, 0x5, 0x6b, 0x3, 0x6c, 0x2, 0x6d, 0x6,
    0x6e, 0x12, 0x6f, 0x4, 0x70, 0x14, 0x72, 0x1, 0x74, 0x7, 0x75, 0x8, 0x76, 0x9,
    0x77, 0xf, 0x78, 0xc, 0x79, 0x11, 0x7a, 0xd, 0x7b, 0xe, 0x7c, 0xf, 0x7d, 0x13,
    0x7e, 0x15, 0x7f, 0x16, 0x80, 0x17, 0x81, 0x18, 0x82, 0x19, 0x83, 0x1a, 0x84, 0x1b,
    0x85, 0x1c, 0x86, 0x1d, 0x87, 0x1e, 0x88, 0x1f, 0x8b, 0x20, 0x8c, 0xb, 0x8d, 0x21,
    0x8e, 0x22, 0x8f, 0x23, 0x90, 0x25, 0x130, 0x90, 0x136, 0x91, 0x137, 0x92, 0x138, 0x93,
    0x139, 0x94, 0x13a, 0x95, 0x190, 0x26, 0x191, 0x27, 0x192, 0x28, 0x193, 0x29, 0x194, 0x2a,
    0x195, 0x2b, 0x196, 0x2c, 0x197, 0x2d, 0x198, 0x2e, 0x199, 0x2f, 0x19a, 0x30, 0x19b, 0x31,
    0x384, 0x51, 0x258, 0x32, 0x259, 0x33, 0x25a, 0x34, 0x25b, 0x35, 0x25c, 0x36, 0x25d, 0x37,
    0x2bC, 0x38, 0x2bd, 0x39, 0x2be, 0x3a, 0x2bf, 0x3b, 0x2c0, 0x3c, 0x2c1, 0x3d, 0x2c2, 0x3e,
    0x2c3, 0x3f, 0x2c4, 0x40, 0x2c5, 0x41, 0x2c6, 0x42, 0x2c7, 0x43, 0x2c8, 0x44, 0x2c9, 0x45,
    0x2ca, 0x46, 0x2cb, 0x47, 0x2cc, 0x48, 0x2cd, 0x49, 0x2ce, 0x4a, 0x2cf, 0x96, 0x2d0, 0x97,
    0x2d1, 0x98, 0x2d2, 0x99, 0x320, 0x4b, 0x323, 0x4c, 0x324, 0x4d, 0x325, 0x4e, 0x326, 0x4f,
    0x327, 0x50, 0x385, 0x52, 0x386, 0x53, 0x3e8, 0x54, 0x3e9, 0x55, 0x3ea, 0x56, 0x3eb, 0x57,
    0x3ec, 0x58, 0x3ed, 0x59, 0x3ee, 0x5a, 0x3ef, 0x5b, 0x3f0, 0x5c, 0x3f1, 0x5d, 0x3f2, 0x5e,
    0x3f3, 0x5f, 0x3f4, 0x60, 0x3f5, 0x61, 0x3f6, 0x62, 0x3f7, 0x63, 0x3f8, 0x64, 0x3f9, 0x65,
    0x3fa, 0x66, 0x3fb, 0x67, 0x3fc, 0x68, 0x3fd, 0x69, 0x3fe, 0x6c, 0x3ff, 0x6d, 0x400, 0x6e,
    0x401, 0x6f, 0x402, 0x70, 0x403, 0x71, 0x404, 0x72, 0x405, 0x73, 0x406, 0x74, 0x407, 0x75,
    0x408, 0x76, 0x409, 0x77, 0x40a, 0x78, 0x40b, 0x79, 0x40c, 0x7a, 0x40d, 0x7b, 0x40e, 0x7c,
    0x40f, 0x7d, 0x410, 0x7e, 0x411, 0x7f, 0x412, 0x80, 0x413, 0x81, 0x414, 0x82, 0x415, 0x6a,
    0x416, 0x6b, 0x417, 0x83, 0x418, 0x84, 0x419, 0x85, 0x41a, 0x86, 0x41b, 0x87, 0x41c, 0x88,
    0x41d, 0x89, 0x41e, 0x8a, 0x41f, 0x8b, 0x420, 0x8c, 0x421, 0x8d, 0x422, 0x8e, 0x423, 0x8f,
};

class GameServer {
public:
    GameServer(const GameConfig& config_, const std::atomic<bool>& stop_) : config(config_), stop(stop_) {}
    bool Run();

private:
    GameConfig config; // the ports may move, see OpenFree
    const std::atomic<bool>& stop;
    RsaKey key;
    Socket udp = NO_SOCKET;
    std::list<TcpClient> clients;
    std::map<uint64_t, Peer> peers; // by address and port
    std::map<string, std::pair<string, uint64_t>> tokens; // token -> game key, last use
    std::vector<string> players;                          // player id = position + 1
    std::map<std::pair<uint32_t, uint32_t>, string> characters;
    std::map<uint32_t, Sign> signs;
    uint32_t next_sign = 1000, next_message = 1;
    Links links;
    enum Frame : uint8_t { SIGN = 1, SIGN_GONE = 2, SUMMON_SIGN = 3, REJECT_SIGN = 4, CHARACTER = 5 };
    static string PackSign(const Sign& s) {
        return Writer{}.Int(1, s.id).Int(2, s.area).Int(3, s.type).Int(4, s.player).Bytes(5, s.steam)
            .Bytes(6, s.parameters).Bytes(7, s.data).out;
    }
    static string PackCharacter(uint32_t player, uint32_t character, string_view data) {
        return Writer{}.Int(1, player).Int(2, character).Bytes(3, data).out;
    }
    void OnFrame(Link& link, uint8_t type, string_view body);
    // The owner of one of our signs gets the summon. False if that is not possible.
    bool Summon(uint32_t id, uint32_t player, const string& steam, const string& data, Link* from);

    void Log(const string& text) const {
        if (config.log) {
            config.log("game: " + text);
        }
    }
    // Players are told these port numbers while logging in, so the next free one is fine too.
    Socket OpenFree(int type, uint16_t& port, int tries) {
        for (; tries > 0; tries--, port++) {
            if (const Socket s = OpenPort(type, port); s != NO_SOCKET) {
                return s;
            }
#ifdef _WIN32
            const int error = WSAGetLastError();
#else
            const int error = errno;
#endif
            Log((type == SOCK_STREAM ? "tcp " : "udp ") + std::to_string(port) + " not available, error " +
                std::to_string(error));
        }
        return NO_SOCKET;
    }
    void Accept(Socket listener, bool auth);
    void Reply(TcpClient& c, uint32_t index, string body);
    bool Handle(TcpClient& c, uint32_t type, uint32_t index, const string& body);
    void Read(TcpClient& c);

    void Raw(Peer& p, string packet);
    void SendAck(Peer& p, uint32_t remote);
    void Send(Peer& p, uint32_t type, uint32_t index, string_view body, uint32_t ack);
    void Push(Peer& p, uint32_t id, string_view message);
    void Flush(Peer& p);
    void Datagram(const sockaddr_in& from, string_view in);
    void Packet(Peer& p, string_view in);
    void Message(Peer& p, const string& in, uint32_t ack);
    string SignList(Peer& p, const Reader& r);
    void RemoveSign(std::map<uint32_t, Sign>::iterator it);
    void Lost(Peer& p);
    Peer* FindPlayer(uint32_t player) {
        for (auto& [address, p] : peers) {
            if (p.player == player && player != 0 && !p.dead) {
                return &p;
            }
        }
        return nullptr;
    }
};

void GameServer::Accept(Socket listener, bool auth) {
    const Socket s = ::accept(listener, nullptr, nullptr);
    if (s == NO_SOCKET) {
        return;
    }
    if (clients.size() >= 20) {
        CloseSocket(s);
        return;
    }
    SetNonBlocking(s);
    // The address this player used to reach us is also the right one for the next steps.
    sockaddr_in local{};
    SockLen size = sizeof(local);
    ::getsockname(s, reinterpret_cast<sockaddr*>(&local), &size);
    char text[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &local.sin_addr, text, sizeof(text));
    TcpClient& c = clients.emplace_back();
    c.socket = s;
    c.auth = auth;
    c.server_ip = text;
    c.since = NowMs(false);
}

void GameServer::Reply(TcpClient& c, uint32_t index, string body) {
    if (c.rsa) {
        body = key.Sign(body);
    } else if (c.cwc) {
        const string head = c.cwc->Encrypt(body);
        body = head + body;
    }
    string message;
    for (const uint32_t v : {12u, REPLY}) {
        PutBig<uint32_t>(message, v);
    }
    Put<uint32_t>(message, index);
    for (const uint32_t v : {0, 1, 0, 0}) {
        PutBig<uint32_t>(message, v);
    }
    message += body;
    PutBig<uint16_t>(c.out, static_cast<uint16_t>(12 + message.size()));
    PutBig<uint16_t>(c.out, ++c.sent);
    c.out.append(2, '\0');
    PutBig<uint32_t>(c.out, static_cast<uint32_t>(message.size()));
    c.out.append(2, '\0');
    PutBig<uint16_t>(c.out, static_cast<uint16_t>(message.size()));
    c.out += message;
}

bool GameServer::Handle(TcpClient& c, uint32_t type, uint32_t index, const string& body) {
    enum { KEY_MATERIAL = 1, SERVICE_STATUS = 2, TICKET = 3, LOGIN_INFO = 5, HANDSHAKE = 6 };
    const Reader r(type == LOGIN_INFO || type == HANDSHAKE || type == SERVICE_STATUS ? body : string());
    if (!r.ok) {
        return false;
    }
    if (!c.auth) {
        if (type != LOGIN_INFO) {
            return false;
        }
        Reply(c, index, Writer{}.Always(1, config.auth_port).Message(2, c.server_ip).out);
        return true;
    }
    static constexpr uint32_t ORDER[] = {HANDSHAKE, SERVICE_STATUS, KEY_MATERIAL, TICKET};
    if (c.step >= 4 || type != ORDER[c.step]) {
        return false;
    }
    switch (c.step++) {
    case 0: {
        const string session = r.Bytes(1);
        if (session.size() != 16) {
            return false;
        }
        c.rsa = false;
        Reply(c, index, RandomBytes(11) + string(16, '\0')); // the only plain message
        c.cwc = std::make_unique<Cwc>(session);
        return true;
    }
    case 1:
        Reply(c, index, Writer{}.Always(1, 2).Message(2, "").Always(3, 0).Always(4, r.Int(4)).out);
        return true;
    case 2:
        if (body.size() != 8) {
            return false;
        }
        c.game_key = body + RandomBytes(8);
        Reply(c, index, c.game_key);
        return true;
    default: {
        if (body.size() < 16) {
            return false;
        }
        const string token = RandomBytes(8);
        string info = token + c.server_ip;
        info.resize(8 + 16 + 112);
        PutBig<uint16_t>(info, config.game_port);
        PutBig<uint16_t>(info, 0);
        for (const uint32_t v : {0x8000, 0x8000, 0xa000, 0xa000, 0x80, 0x8000, 0xa000, 0x493e0, 0x61a8, 0xc, 0}) {
            PutBig<uint32_t>(info, v);
        }
        tokens[token] = {c.game_key, NowMs(false)};
        Reply(c, index, info);
        return true;
    }
    }
}

void GameServer::Read(TcpClient& c) {
    while (!c.dead && c.in.size() >= 2) {
        const size_t size = GetBig<uint16_t>(c.in.data());
        if (size < 24) {
            c.dead = true;
            return;
        }
        if (c.in.size() < 2 + size) {
            return;
        }
        const string message = c.in.substr(2 + 12, size - 12);
        c.in.erase(0, 2 + size);
        string body = message.substr(12);
        bool ok = true;
        if (c.rsa) {
            const string encrypted = body;
            ok = key.Decrypt(encrypted, body);
        } else if (c.cwc) {
            ok = body.size() > Cwc::IV + Cwc::TAG;
            if (ok) {
                const string iv = body.substr(0, Cwc::IV), tag = body.substr(Cwc::IV, Cwc::TAG);
                body.erase(0, Cwc::IV + Cwc::TAG);
                ok = c.cwc->Decrypt(iv, tag, body);
            }
        }
        if (!ok || !Handle(c, GetBig<uint32_t>(message.data() + 4), Get<uint32_t>(message.data() + 8), body)) {
            Log("login step refused");
            c.dead = true;
        }
        c.since = NowMs(false);
    }
}

void GameServer::Raw(Peer& p, string packet) {
    const string out = p.cwc->Encrypt(packet) + packet;
    ::sendto(udp, out.data(), static_cast<int>(out.size()), 0, reinterpret_cast<const sockaddr*>(&p.address),
             sizeof(p.address));
}

void GameServer::SendAck(Peer& p, uint32_t remote) {
    Raw(p, ReliablePacket(ACK, 0, remote));
    p.remote_acked = remote;
    p.last_ack = NowMs(false);
}

void GameServer::Send(Peer& p, uint32_t type, uint32_t index, string_view body, uint32_t ack) {
    for (const string& f : Fragments(GameMessage(type, index, body), p.messages)) {
        InFlight& packet = p.waiting.emplace_back();
        packet.local = p.local;
        packet.packet = ReliablePacket(ack != 0 ? DAT_ACK : DAT, p.local, ack, f);
        p.local = (p.local + 1) % WRAP;
        ack = 0; // only the first fragment carries it
    }
    p.messages++;
    Flush(p);
}

void GameServer::Push(Peer& p, uint32_t id, string_view message) {
    Send(p, PUSH, 0xffffffff, Writer{}.Always(1, id).out + string(message), 0);
}

// Sends what may go out and repeats the oldest packet until it is acknowledged.
void GameServer::Flush(Peer& p) {
    static constexpr size_t MAX_IN_FLIGHT = 32;
    static constexpr uint64_t FIRST_REPEAT = 1000, REPEAT = 200;
    static constexpr int MAX_ATTEMPTS = 160;
    const uint64_t now = NowMs(false);
    while (!p.in_flight.empty() && (p.local_acked - p.in_flight.front().local) % WRAP < WRAP / 2) {
        p.in_flight.pop_front();
    }
    if (!p.in_flight.empty()) {
        InFlight& first = p.in_flight.front();
        if (now - first.sent > (first.attempts == 0 ? FIRST_REPEAT : REPEAT)) {
            first.sent = now;
            if (++first.attempts > MAX_ATTEMPTS) {
                p.dead = true;
                return;
            }
            Raw(p, first.packet);
        }
        if (first.attempts > 0) {
            return;
        }
    }
    while (!p.waiting.empty() && p.in_flight.size() < MAX_IN_FLIGHT) {
        p.in_flight.push_back(std::move(p.waiting.front()));
        p.waiting.pop_front();
        p.in_flight.back().sent = now;
        Raw(p, p.in_flight.back().packet);
    }
}

void GameServer::Datagram(const sockaddr_in& from, string_view in) {
    static constexpr size_t HEAD = 8 + Cwc::IV + Cwc::TAG + 1;
    if (in.size() <= HEAD) {
        return;
    }
    const string token(in.substr(0, 8));
    const auto known = tokens.find(token);
    if (known == tokens.end()) {
        return;
    }
    const uint64_t address = static_cast<uint64_t>(from.sin_addr.s_addr) << 16 | from.sin_port;
    auto it = peers.find(address);
    const bool fresh = it == peers.end() || it->second.token != token;
    std::unique_ptr<Cwc> cwc = fresh ? std::make_unique<Cwc>(known->second.first) : nullptr;
    string data(in.substr(HEAD));
    if (!(fresh ? *cwc : *it->second.cwc)
             .Decrypt(string(in.substr(8, Cwc::IV)), string(in.substr(8 + Cwc::IV, Cwc::TAG)), data,
                      token + in[HEAD - 1])) {
        return;
    }
    string_view packet = data;
    static constexpr size_t FIRST_DATA = 35; // the player's id twice, before the first packet
    if (packet.size() > FIRST_DATA && packet[0] != '\xf5' && packet[0] != '\x25') {
        packet.remove_prefix(FIRST_DATA);
    }
    if (fresh) {
        uint8_t opcode = 0;
        uint32_t local = 0, remote = 0;
        if (!ReadHeader(packet, opcode, local, remote) || opcode != SYN || peers.size() >= 32) {
            return;
        }
        if (it != peers.end()) {
            Lost(it->second);
        }
        Peer& p = peers[address] = Peer{};
        p.address = from;
        p.token = token;
        p.cwc = std::move(cwc);
        p.local = Get<uint16_t>(RandomBytes(2).data()) % WRAP;
        p.local_acked = (p.local + WRAP - 1) % WRAP;
        it = peers.find(address);
    }
    it->second.last_seen = known->second.second = NowMs(false);
    Packet(it->second, packet);
}

void GameServer::Packet(Peer& p, string_view in) {
    uint8_t opcode = 0;
    uint32_t local = 0, remote = 0;
    if (!ReadHeader(in, opcode, local, remote)) {
        return;
    }
    // Only believe acknowledgements for packets we really numbered.
    const auto acknowledged = [&] {
        const uint32_t ahead = (remote - p.local_acked) % WRAP;
        if (ahead <= (p.local - 1 - p.local_acked) % WRAP) {
            p.local_acked = remote;
        }
    };
    switch (opcode) {
    case SYN: {
        static constexpr string_view ANSWER("\x12\x10\x20\x20\x00\x01\x00\x00", 8);
        p.state = Peer::SynReceived;
        Raw(p, ReliablePacket(SYN_ACK, p.local, local, ANSWER));
        p.remote = local;
        p.local = (p.local + 1) % WRAP;
        SendAck(p, local);
        break;
    }
    case ACK:
        if (p.state == Peer::SynReceived) {
            p.state = Peer::Established;
        }
        acknowledged();
        break;
    case HBT:
        acknowledged();
        Raw(p, ReliablePacket(HBT, 0, p.remote_acked));
        break;
    case FIN:
        Raw(p, ReliablePacket(FIN_ACK, p.local, local));
        p.dead = true;
        return;
    case RST:
        p.dead = true;
        return;
    case DAT:
    case DAT_ACK:
    case FIN_ACK: {
        if (p.state != Peer::Established || local != (p.remote + 1) % WRAP) {
            if (NowMs(false) - p.last_ack > 150) {
                SendAck(p, p.remote_acked);
            }
            break;
        }
        p.remote = local;
        if (opcode == FIN_ACK) {
            p.dead = true;
            return;
        }
        if (opcode == DAT_ACK) {
            acknowledged();
        }
        SendAck(p, local);
        if (string message; p.assembler.Add(in.substr(7), message)) {
            Message(p, message, local);
        }
        break;
    }
    default:
        break;
    }
    Flush(p);
}

void GameServer::RemoveSign(std::map<uint32_t, Sign>::iterator it) {
    const Sign sign = std::move(it->second);
    signs.erase(it);
    if (sign.link == nullptr) {
        links.SendAll(SIGN_GONE, Writer{}.Int(1, sign.id).out);
    }
    const string message = Writer{}.Message(2, Writer{}.Always(1, sign.player).Always(2, sign.id).out).out;
    for (const uint32_t player : sign.aware) {
        if (Peer* p = FindPlayer(player)) {
            Push(*p, 0x33d, message);
        }
    }
}

bool GameServer::Summon(uint32_t id, uint32_t player, const string& steam, const string& data, Link* from) {
    const auto it = signs.find(id);
    if (it == signs.end() || it->second.summoner != 0) {
        return false;
    }
    Sign& sign = it->second;
    if (sign.link != nullptr) {
        links.Send(*sign.link, SUMMON_SIGN, Writer{}.Int(1, id).Int(2, player).Bytes(3, steam).Bytes(4, data).out);
    } else if (Peer* owner = FindPlayer(sign.player)) {
        const string info = Writer{}.Always(1, sign.player).Always(2, id).out;
        Push(*owner, 0x33e, Writer{}.Message(2, Writer{}.Always(1, player).Message(2, steam).Message(3, info)
                                                   .Message(4, data).out).out);
    } else {
        return false;
    }
    sign.summoner = player;
    sign.summoner_link = from;
    return true;
}

void GameServer::OnFrame(Link& link, uint8_t type, string_view body) {
    const Reader r(body);
    if (!r.ok) {
        return;
    }
    const uint32_t id = static_cast<uint32_t>(r.Int(1)), second = static_cast<uint32_t>(r.Int(2));
    const auto it = signs.find(id);
    switch (type) {
    case SIGN:
        if (signs.size() < 200 && (it == signs.end() || it->second.link != nullptr)) {
            Sign& sign = signs[id];
            sign.id = id;
            sign.area = second;
            sign.type = static_cast<uint32_t>(r.Int(3));
            sign.player = static_cast<uint32_t>(r.Int(4));
            sign.steam = r.Bytes(5);
            sign.parameters = r.Bytes(6);
            sign.data = r.Bytes(7);
            sign.link = &link;
            Log("sign " + std::to_string(id) + " from " + link.address);
        }
        break;
    case SIGN_GONE:
        if (it != signs.end() && it->second.link == &link) {
            RemoveSign(it);
        }
        break;
    case SUMMON_SIGN: {
        const bool ok = (it == signs.end() || it->second.link == nullptr) &&
                        Summon(id, second, r.Bytes(3), r.Bytes(4), &link);
        Log("sign " + std::to_string(id) + " summoned from " + link.address + (ok ? "" : ", refused"));
        if (!ok) {
            links.Send(link, REJECT_SIGN, Writer{}.Int(1, id).Int(2, second).out);
        }
        break;
    }
    case REJECT_SIGN:
        if (it != signs.end() && it->second.link == &link) {
            it->second.summoner = 0;
        }
        if (Peer* host = FindPlayer(second)) {
            Push(*host, 0x33f, Writer{}.Message(2, Writer{}.Always(1, id).Always(2, 1).out).out);
        }
        break;
    case CHARACTER:
        if (characters.size() < 200 && FindPlayer(id) == nullptr) {
            characters[{id, second}] = r.Bytes(3);
        }
        break;
    default:
        break;
    }
}

void GameServer::Lost(Peer& p) {
    const uint32_t player = p.player;
    p.dead = true;
    p.player = 0;
    if (player == 0) {
        return;
    }
    Log("player " + std::to_string(player) + " left");
    for (auto it = signs.begin(); it != signs.end();) {
        const auto next = std::next(it);
        if (it->second.player == player) {
            RemoveSign(it);
        }
        it = next;
    }
}

string GameServer::SignList(Peer& p, const Reader& r) {
    const Reader mine(r.Bytes(4));
    uint64_t left = r.Int(3);
    std::set<uint32_t> known, asked;
    uint32_t first_area = 0;
    std::vector<string> infos, datas;
    const auto add = [&](Sign& sign, uint32_t area, bool known_here) {
        const string info = Writer{}.Always(1, sign.player).Always(2, sign.id).out;
        if (known_here) {
            infos.push_back(info);
        } else {
            datas.push_back(Writer{}.Message(1, info).Always(2, area).Message(3, sign.parameters)
                                .Message(4, area == sign.area ? sign.data : Relabel(sign.data, sign.area, area))
                                .Message(5, sign.steam).Always(6, sign.type).out);
        }
        if (sign.aware.insert(p.player).second) {
            Log("sign " + std::to_string(sign.id) + " shown to player " + std::to_string(p.player));
        }
        left--;
    };
    for (const string& raw : r.All(2)) {
        const Reader area(raw);
        const uint32_t id = static_cast<uint32_t>(area.Int(1));
        first_area = asked.empty() ? id : first_area;
        asked.insert(id);
        std::set<uint32_t> have;
        for (const string& info : area.All(3)) {
            have.insert(static_cast<uint32_t>(Reader(info).Int(2)));
        }
        known.insert(have.begin(), have.end());
        uint64_t room = std::min(area.Int(2), left);
        for (auto it = signs.rbegin(); it != signs.rend() && room > 0; ++it) {
            // Never the player's own sign: the game would offer it like a stranger's.
            if (it->second.area == id && it->second.player != p.player &&
                CanMatch(mine, Reader(it->second.parameters))) {
                add(it->second, id, have.count(it->first) != 0);
                room--;
            }
        }
    }
    // An invited friend may stand anywhere in the same map.
    if (!mine.Bytes(10).empty()) {
        for (auto& [id, sign] : signs) {
            const bool same_map = std::any_of(asked.begin(), asked.end(),
                                              [&](uint32_t a) { return a / 1000 == sign.area / 1000; });
            if (left > 0 && sign.player != p.player && asked.count(sign.area) == 0 && same_map &&
                CanMatch(mine, Reader(sign.parameters))) {
                add(sign, first_area, known.count(id) != 0);
            }
        }
    }
    Writer result;
    for (const string& info : infos) {
        result.Message(1, info);
    }
    for (const string& data : datas) {
        result.Message(2, data);
    }
    return Writer{}.Message(1, result.out).out;
}

void GameServer::Message(Peer& p, const string& in, uint32_t ack) {
    enum : uint32_t {
        LOGIN = 0x386, CREATE_STAIN = 0x391, DEADING_GHOST = 0x393, UPDATE_CHARACTER = 0x394,
        GET_CHARACTER = 0x395, CREATE_MESSAGE = 0x397, LOGIN_CHARACTER = 0x3a2, VISITORS = 0x3b4,
        ANNOUNCEMENTS = 0x3c6, FIRST_NOTE = 0x3cd, LAST_NOTE = 0x3d8, COUNT_RANKING = 0x3eb,
        CREATE_SIGN = 0x456, REMOVE_SIGN = 0x458, SIGN_LIST = 0x459, SUMMON = 0x45a, REJECT = 0x45b,
    };
    if (in.size() < 12) {
        return;
    }
    const uint32_t type = GetBig<uint32_t>(in.data() + 4), index = Get<uint32_t>(in.data() + 8);
    // These are only told to the server, nobody waits for an answer.
    if (type == REPLY || type == CREATE_STAIN || (type >= FIRST_NOTE && type <= LAST_NOTE)) {
        return;
    }
    const auto answer = [&](string_view body) { Send(p, REPLY, index, body, ack); };
    const Reader r(string_view(in).substr(12));
    const auto number = [&](uint32_t field) { return static_cast<uint32_t>(r.Int(field)); };
    if (type == LOGIN) {
        p.steam = r.Bytes(1);
        auto it = std::find(players.begin(), players.end(), p.steam);
        if (it == players.end()) {
            if (players.size() >= 1000) {
                p.dead = true;
                return;
            }
            it = players.insert(players.end(), p.steam);
        }
        uint32_t player = static_cast<uint32_t>(it - players.begin() + 1);
        if (links.Active()) { // the same number on every linked server
            player = (GetBig<uint32_t>(Sha1(p.steam).data()) & 0x3fffffff) | 1;
        }
        if (Peer* old = FindPlayer(player); old != nullptr && old != &p) {
            Lost(*old); // the same console after a lost connection
        }
        p.player = player;
        Log("player " + std::to_string(player) + " logged in");
        answer(Writer{}.Message(1, p.steam).Always(2, player).out);
        Writer mask;
        for (const uint16_t value : UPLOAD_MASK) {
            mask.Always(1, value);
        }
        mask.Always(2, 15);
        Push(p, 0x38c, Writer{}.Message(2, mask.out).Always(3, 600).Always(4, 300).out);
        return;
    }
    if (p.player == 0) {
        return;
    }
    switch (type) {
    case ANNOUNCEMENTS:
        answer(Writer{}.Message(1, "").Message(2, "").out);
        break;
    case LOGIN_CHARACTER: {
        const string rank = Writer{}.Always(1, 0).Always(2, 0).out;
        answer(Writer{}.Always(1, r.Int(1)).Message(2, rank).Message(3, rank).out);
        break;
    }
    case UPDATE_CHARACTER:
        if (characters.size() < 200) {
            characters[{p.player, number(1)}] = r.Bytes(2);
            links.SendAll(CHARACTER, PackCharacter(p.player, number(1), r.Bytes(2)));
        }
        answer("");
        break;
    case GET_CHARACTER: {
        const auto it = characters.find({number(1), number(2)});
        answer(Writer{}.Always(1, r.Int(1)).Always(2, r.Int(2))
                   .Message(3, it == characters.end() ? string() : it->second).out);
        break;
    }
    case CREATE_MESSAGE:
        answer(Writer{}.Always(1, next_message++).out);
        break;
    case DEADING_GHOST:
        answer(Writer{}.Always(1, r.Int(1)).Always(2, r.Int(2)).Message(3, "").out);
        break;
    case VISITORS:
        answer(Writer{}.Always(1, r.Int(1)).Always(2, r.Int(2)).out);
        break;
    case COUNT_RANKING:
        answer(Writer{}.Always(1, 0).out);
        break;
    case CREATE_SIGN: {
        if (!r.ok || signs.size() >= 200) {
            break;
        }
        Sign& sign = signs[next_sign];
        sign.id = next_sign++;
        sign.area = number(2);
        sign.parameters = r.Bytes(3);
        sign.type = number(4);
        sign.data = r.Bytes(5);
        sign.player = p.player;
        sign.steam = p.steam;
        Log("sign " + std::to_string(sign.id) + " by player " + std::to_string(p.player) + " in area " +
            std::to_string(sign.area));
        links.SendAll(SIGN, PackSign(sign));
        answer(Writer{}.Always(1, sign.id).out);
        break;
    }
    case REMOVE_SIGN:
        if (const auto it = signs.find(number(3)); it != signs.end()) {
            if (it->second.player == p.player && it->second.link == nullptr) {
                RemoveSign(it);
            }
            answer("");
        }
        break;
    case SIGN_LIST:
        answer(SignList(p, r));
        break;
    case SUMMON: {
        const uint32_t id = static_cast<uint32_t>(Reader(r.Bytes(3)).Int(2));
        const bool ok = Summon(id, p.player, p.steam, r.Bytes(4), nullptr);
        Log("sign " + std::to_string(id) + " summoned by player " + std::to_string(p.player) +
            (ok ? "" : ", refused"));
        answer("");
        if (!ok) {
            Push(p, 0x33f, Writer{}.Message(2, Writer{}.Always(1, id).Always(2, 1).out).out);
        }
        break;
    }
    case REJECT:
        if (const auto it = signs.find(number(3)); it != signs.end()) {
            if (it->second.summoner != 0 && it->second.summoner_link != nullptr) {
                links.Send(*it->second.summoner_link, REJECT_SIGN,
                           Writer{}.Int(1, it->first).Int(2, it->second.summoner).out);
            } else if (Peer* host = FindPlayer(it->second.summoner)) {
                Push(*host, 0x33f, Writer{}.Message(2, Writer{}.Always(1, it->first).Always(2, 1).out).out);
            }
            it->second.summoner = 0;
            it->second.summoner_link = nullptr;
            answer("");
        }
        break;
    default: // lists of messages, stains, ghosts...: an empty answer means "nothing there"
        answer("");
    }
}

bool GameServer::Run() {
    static constexpr uint64_t LOGIN_TIMEOUT = 30000, PLAYER_TIMEOUT = 120000, TOKEN_TIMEOUT = 30000;
    if (!key.Load(config.private_key)) {
        Log("the key file cannot be used");
        return false;
    }
    static constexpr int TRIES = 20;
    const Socket login = OpenFree(SOCK_STREAM, config.login_port, 1),
                 auth = OpenFree(SOCK_STREAM, config.auth_port, TRIES);
    udp = OpenFree(SOCK_DGRAM, config.game_port, TRIES);
    links.log = [this](const string& text) { Log(text); };
    links.frame = [this](Link& link, uint8_t type, string_view body) { OnFrame(link, type, body); };
    links.up = [this](Link& link) {
        for (const auto& [id, sign] : signs) {
            if (sign.link == nullptr) {
                links.Send(link, SIGN, PackSign(sign));
            }
        }
        for (const auto& [who, data] : characters) {
            if (FindPlayer(who.first) != nullptr) {
                links.Send(link, CHARACTER, PackCharacter(who.first, who.second, data));
            }
        }
    };
    links.lost = [this](Link& old, Link* next) {
        for (auto it = signs.begin(); it != signs.end();) {
            const auto following = std::next(it);
            Sign& sign = it->second;
            if (sign.summoner_link == &old) {
                sign.summoner_link = next;
                sign.summoner = next != nullptr ? sign.summoner : 0;
            }
            if (sign.link == &old) {
                sign.link = next;
                if (next == nullptr) {
                    sign.link = &old; // still not ours, so nobody else is told
                    RemoveSign(it);
                }
            }
            it = following;
        }
    };
    if (!config.peers.empty()) { // sign numbers must differ between linked servers
        next_sign = (Get<uint32_t>(links.id.data()) & 0x1fffffff) + 1000;
    }
    const bool ready = login != NO_SOCKET && auth != NO_SOCKET && udp != NO_SOCKET &&
                       links.Open(config.link_port, config.peers, config.link_secret);
    Log(ready ? "server ready, ports " + std::to_string(config.login_port) + " " +
                    std::to_string(config.auth_port) + " " + std::to_string(config.game_port)
              : string("could not open its ports"));
    std::vector<char> buffer(65536); // threads on the PS4 have small stacks
    char* const data = buffer.data();
    while (ready && !stop) {
        fd_set readable, writable;
        FD_ZERO(&readable);
        FD_ZERO(&writable);
        Socket highest = std::max({login, auth, udp});
        for (const Socket s : {login, auth, udp}) {
            FD_SET(s, &readable);
        }
        highest = links.Fill(readable, writable, highest);
        for (const TcpClient& c : clients) {
            FD_SET(c.socket, &readable);
            if (!c.out.empty()) {
                FD_SET(c.socket, &writable);
            }
            highest = std::max(highest, c.socket);
        }
        timeval wait{0, 50000};
        if (::select(static_cast<int>(highest) + 1, &readable, &writable, nullptr, &wait) < 0) {
            if (WouldBlock()) {
                continue;
            }
            Log("select failed");
            break;
        }
        if (FD_ISSET(udp, &readable)) {
            for (int i = 0; i < 256; i++) {
                sockaddr_in from{};
                SockLen size = sizeof(from);
                const auto got = ::recvfrom(udp, data, static_cast<int>(buffer.size()), 0, reinterpret_cast<sockaddr*>(&from), &size);
                if (got <= 0) {
                    break;
                }
                Datagram(from, string_view(data, static_cast<size_t>(got)));
            }
        }
        links.Work(readable, writable);
        const uint64_t now = NowMs(false);
        for (auto it = peers.begin(); it != peers.end();) {
            Peer& p = it->second;
            if (!p.dead) {
                Flush(p);
            }
            if (p.dead || now - std::min(now, p.last_seen) > PLAYER_TIMEOUT) {
                Lost(p);
                it = peers.erase(it);
            } else {
                ++it;
            }
        }
        std::erase_if(tokens, [&](const auto& t) {
            const bool used = std::any_of(peers.begin(), peers.end(),
                                          [&](const auto& p) { return p.second.token == t.first; });
            return !used && now - std::min(now, t.second.second) > TOKEN_TIMEOUT;
        });
        for (auto it = clients.begin(); it != clients.end();) {
            TcpClient& c = *it;
            if (FD_ISSET(c.socket, &readable)) {
                const auto got = ::recv(c.socket, data, static_cast<int>(buffer.size()), 0);
                if (got > 0) {
                    c.in.append(data, static_cast<size_t>(got));
                    Read(c);
                } else if (got == 0 || !WouldBlock()) {
                    c.dead = true;
                }
            }
            if (!c.dead && !c.out.empty()) {
                const auto sent = ::send(c.socket, c.out.data(), static_cast<int>(c.out.size()), 0);
                if (sent > 0) {
                    c.out.erase(0, static_cast<size_t>(sent));
                } else if (!WouldBlock()) {
                    c.dead = true;
                }
            }
            if (c.dead || now - std::min(now, c.since) > LOGIN_TIMEOUT) {
                CloseSocket(c.socket);
                it = clients.erase(it);
            } else {
                ++it;
            }
        }
        if (FD_ISSET(login, &readable)) {
            Accept(login, false);
        }
        if (FD_ISSET(auth, &readable)) {
            Accept(auth, true);
        }
    }
    links.Close();
    for (const TcpClient& c : clients) {
        CloseSocket(c.socket);
    }
    for (const Socket s : {login, auth, udp}) {
        if (s != NO_SOCKET) {
            CloseSocket(s);
        }
    }
    return ready;
}
} // namespace

bool RunGame(const GameConfig& config, const std::atomic<bool>& stop) {
    return GameServer(config, stop).Run();
}
} // namespace MiniServer
