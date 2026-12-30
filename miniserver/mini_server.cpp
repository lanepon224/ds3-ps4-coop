// SPDX-FileCopyrightText: Copyright 2026 shadNet Project
// SPDX-License-Identifier: GPL-2.0-or-later
#include "mini_common.h"
#include "mini_link.h"
#include "mini_server.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <list>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string_view>
#include <nlohmann/json.hpp>

namespace MiniServer {
namespace {
using Json = nlohmann::json;

constexpr size_t HEADER = 15, MAX_PACKET = 1 << 20, MAX_OUT = 4 << 20;
constexpr size_t MAX_CONNECTIONS = 40, MAX_SESSIONS = 200;
constexpr uint32_t PROTOCOL_VERSION = 1;
constexpr uint32_t FLAG_FULL = 0x20000000, MEMBER_OWNER = 0x80000000;
constexpr uint32_t EVENT_JOINED = 0x1101, EVENT_LEFT = 0x1102;
constexpr uint32_t CAUSE_LEAVE = 1, CAUSE_SERVER = 4;
enum Error : uint8_t { Ok = 0, Malformed = 1, Invalid = 2, LoginFailed = 8, RoomMissing = 14,
                       RoomAlreadyJoined = 15, RoomFull = 16, NotFound = 26 };

struct BinAttr {
    uint32_t id = 0;
    string data;
    uint64_t date = 0;
    uint32_t member = 0;
    string Pack() const {
        return Writer{}.Int(1, id).Bytes(2, data).Int(3, date).Int(4, member).out;
    }
};
struct Group {
    uint32_t id = 0, slots = 0, members = 0;
    bool password = false, has_label = false;
    string label;
    string Pack() const {
        return Writer{}.Int(1, id).Int(2, password).Int(3, has_label).Bytes(4, label).Int(5, slots)
            .Int(6, members).out;
    }
};
struct Member {
    int account = 0;
    string name, address;
    uint32_t id = 0, port = 0, team = 0, flags = 0, group = 0;
    uint64_t joined = 0;
    std::optional<BinAttr> attr;
    string Pack() const {
        Writer w;
        w.Bytes(1, name).Int(2, id).Int(3, team).Int(4, (flags & MEMBER_OWNER) != 0);
        if (attr) {
            w.Message(6, attr->Pack());
        }
        return w.Int(7, joined).Int(9, flags).Bytes(10, address).Int(11, port).Int(12, group)
            .Int(13, account).Int(14, 3).out;
    }
};
struct Room {
    uint64_t id = 0, password_slots = 0;
    string title;
    uint32_t world = 0, lobby = 0, max = 0, flags = 0, owner = 0, counter = 0;
    std::vector<Group> groups;
    std::map<uint32_t, BinAttr> internal; // attribute id -> data
    std::map<uint32_t, Member> members;

    uint64_t Joined() const {
        uint64_t mask = 0;
        for (const auto& [mid, m] : members) {
            if (const uint32_t slot = mid >> 4; slot > 0 && slot <= 64) {
                mask |= 1ull << (slot - 1);
            }
        }
        return mask;
    }
    Member& Add(Member m) {
        const uint64_t taken = Joined();
        uint32_t slot = 1;
        while (slot <= 64 && (taken >> (slot - 1) & 1)) {
            slot++;
        }
        counter = (counter + 1) & 0xf;
        m.id = slot << 4 | counter;
        return members[m.id] = m;
    }
    string PackData() const {
        const auto count = [](uint64_t v) {
            uint32_t n = 0;
            for (; v != 0; v &= v - 1) {
                n++;
            }
            return n;
        };
        const uint64_t valid = max >= 64 ? ~0ull : (1ull << max) - 1;
        uint64_t locked = password_slots & valid;
        if (locked == 0) {
            uint32_t slot = 0;
            for (const Group& g : groups) {
                for (uint32_t i = 0; i < (g.slots ? g.slots : max) && slot < max && slot < 64;
                     i++, slot++) {
                    locked |= g.password ? 1ull << slot : 0;
                }
            }
            locked &= valid;
        }
        const uint64_t joined = Joined() & valid;
        Writer w;
        w.Int(1, count(valid & ~locked)).Int(2, count(locked)).Int(3, count(valid & ~locked & ~joined))
            .Int(4, count(locked & ~joined)).Int(5, max).Int(6, 1).Int(7, world).Int(8, lobby)
            .Int(9, id).Int(10, password_slots).Int(11, static_cast<uint32_t>(Joined()));
        for (const Group& g : groups) {
            w.Message(12, g.Pack());
        }
        w.Int(13, flags);
        for (const auto& [attr_id, attr] : internal) {
            w.Message(14, attr.Pack());
        }
        return w.out;
    }
    string PackDetails(uint32_t me) const {
        Writer w;
        w.Message(1, PackData());
        for (const auto& [mid, m] : members) {
            w.Message(2, m.Pack());
        }
        return w.Int(3, me).Int(4, owner).out;
    }
};
struct Session {
    string id, name;
    int owner = 0;
};
struct Connection {
    Socket socket = NO_SOCKET;
    bool web = false, dead = false, close_when_sent = false;
    string in, out, address, title;
    uint64_t since = 0;
    int account = 0; // 0 until signed in
    uint32_t context = 0;
    uint64_t room = 0;
    Link* link = nullptr; // set for a player who is signed in to a linked server; no socket then
};

class Server {
public:
    Server(const Config& config_, const std::atomic<bool>& stop_) : config(config_), stop(stop_) {
        for (size_t i = 0; i < config.accounts.size(); i++) {
            tokens.push_back(RandomHex(32));
        }
        if (!config.peers.empty()) {
            next_room = RoomBase(links.id) + 1;
        }
    }
    bool Run();

private:
    const Config& config;
    const std::atomic<bool>& stop;
    std::vector<string> tokens;
    std::list<Connection> connections;
    std::map<uint64_t, Room> rooms;
    std::map<string, std::set<uint32_t>> worlds; // title -> worlds that ever had a room
    std::map<string, std::pair<string, uint16_t>> udp; // account -> address seen by signaling
    std::deque<Session> sessions;
    uint64_t next_room = 1;
    std::random_device random;
    Links links;
    enum Frame : uint8_t { STATE = 1, SESSION = 2, TO_PLAYER = 3, FROM_PLAYER = 4 };

    // Room numbers say which server keeps the room.
    static uint64_t RoomBase(const string& id) {
        return (static_cast<uint64_t>(Get<uint16_t>(id.data()) & 0x3fff) + 1) << 16;
    }
    void Log(const string& text) const {
        if (config.log) {
            config.log(text);
        }
    }
    string RandomHex(size_t bytes) {
        static constexpr char DIGITS[] = "0123456789abcdef";
        string out;
        for (size_t i = 0; i < bytes; i++) {
            const unsigned v = random();
            out += DIGITS[v & 15];
            out += DIGITS[v >> 4 & 15];
        }
        return out;
    }
    string NewId(const char* prefix) {
        string hex = RandomHex(16);
        for (const size_t at : {20, 16, 12, 8}) {
            hex.insert(at, "-");
        }
        return prefix + hex;
    }
    const string& NameOf(int account) const {
        return config.accounts[account - 1].name;
    }
    int FindAccount(string_view name) const {
        for (size_t i = 0; i < config.accounts.size(); i++) {
            if (config.accounts[i].name == name || std::to_string(i + 1) == name) {
                return static_cast<int>(i + 1);
            }
        }
        return 0;
    }
    Connection* Online(int account) {
        for (Connection& c : connections) {
            if (!c.web && !c.dead && c.account == account) {
                return &c;
            }
        }
        return nullptr;
    }
    void Send(Connection& c, string_view data) {
        if (c.link != nullptr) {
            links.Send(*c.link, TO_PLAYER, Writer{}.Bytes(1, NameOf(c.account)).Bytes(2, data).out);
            return;
        }
        c.out += data;
        c.dead |= c.out.size() > MAX_OUT;
    }
    void Notify(int account, uint16_t type, const string& payload) {
        if (Connection* c = Online(account)) {
            string packet(1, '\x02');
            Put<uint16_t>(packet, type);
            Put<uint32_t>(packet, static_cast<uint32_t>(HEADER + payload.size()));
            Put<uint64_t>(packet, 0);
            Send(*c, packet + payload);
        }
    }
    void NotifyMessage(int account, uint16_t type, const string& message) {
        string payload;
        PutBlob(payload, message);
        Notify(account, type, payload);
    }
    void TellFriends(int account, bool online) {
        const string message =
            Writer{}.Bytes(1, NameOf(account)).Int(2, online).Int(3, NowMs() * 1000000).out;
        for (size_t i = 1; i <= config.accounts.size(); i++) {
            const Connection* c = Online(static_cast<int>(i));
            if (static_cast<int>(i) != account && c != nullptr && c->link == nullptr) {
                NotifyMessage(static_cast<int>(i), 8, message);
            }
        }
    }
    void TellRoom(const Room& room, uint32_t context, uint32_t event, uint32_t cause,
                  const Member& member, int except) {
        const string message = Writer{}.Int(1, context).Int(2, room.id).Int(3, event).Int(4, cause)
                                   .Message(6, member.Pack()).out;
        for (const auto& [mid, m] : room.members) {
            if (m.account != except) {
                NotifyMessage(m.account, 10, message);
            }
        }
    }

    void Drop(Connection& c);
    bool LeaveRoom(Connection& c, uint64_t id);
    Member NewMember(const Connection& c, uint32_t team, const std::vector<string>& attrs);
    Error Login(Connection& c, const Reader& r, string& reply);
    Error CreateRoom(Connection& c, const Reader& r, string& reply);
    Error JoinRoom(Connection& c, const Reader& r, string& reply);
    Error Command(Connection& c, uint16_t command, string_view payload, string& reply);
    void ReadPackets(Connection& c);
    void ReadWeb(Connection& c);
    string Web(int account, const string& method, const string& path, const string& body, int& status);
    void Invite(int from, int to, const Session& session);
    void Signal(Socket socket);
    void Announce();
    void OnFrame(Link& link, uint8_t type, string_view body);
    bool Forward(Connection& c, uint16_t command, string_view packet);
    string LocalMember(const string& member) const;
    string LocalPacket(const string& packet) const;
    void Accept(Socket listener, bool web);
};

void Server::Drop(Connection& c) {
    if (c.account != 0 && !c.web) {
        if (c.room != 0) {
            LeaveRoom(c, c.room);
        }
        const int account = c.account;
        c.account = 0;
        udp.erase(NameOf(account));
        std::erase_if(sessions, [&](const Session& s) { return s.owner == account; });
        Log(NameOf(account) + " signed out");
        TellFriends(account, false);
    }
    if (c.link == nullptr) {
        CloseSocket(c.socket);
    }
}

bool Server::LeaveRoom(Connection& c, uint64_t id) {
    const auto it = rooms.find(id);
    if (it == rooms.end()) {
        return false;
    }
    Room& room = it->second;
    const auto me = std::find_if(room.members.begin(), room.members.end(),
                                 [&](const auto& m) { return m.second.account == c.account; });
    if (me == room.members.end()) {
        return false;
    }
    Member left; // the others only get the name and number
    left.id = me->first;
    left.name = me->second.name;
    room.members.erase(me);
    c.room = 0;
    Log("room " + std::to_string(id) + ": " + left.name + " left");
    if (room.members.empty()) {
        rooms.erase(it);
        return true;
    }
    room.flags &= ~FLAG_FULL;
    if (room.owner == left.id) {
        room.owner = room.members.begin()->first;
        room.members.begin()->second.flags |= MEMBER_OWNER;
    }
    TellRoom(room, c.context, EVENT_LEFT, CAUSE_LEAVE, left, 0);
    return true;
}

Member Server::NewMember(const Connection& c, uint32_t team, const std::vector<string>& attrs) {
    Member m;
    m.account = c.account;
    m.name = NameOf(c.account);
    m.address = c.address;
    if (const auto it = udp.find(m.name); it != udp.end()) {
        m.address = it->second.first;
        m.port = it->second.second;
    }
    m.team = team & 0xff;
    m.joined = NowMs() * 1000;
    if (!attrs.empty()) {
        const Reader a(attrs[0]);
        m.attr = BinAttr{static_cast<uint32_t>(a.Int(1)), a.Bytes(2), m.joined, 0};
    }
    return m;
}

Error Server::Login(Connection& c, const Reader& r, string& reply) {
    const string name = r.Bytes(1);
    const int account = FindAccount(name);
    if (account == 0 || NameOf(account) != name || config.accounts[account - 1].password.empty() ||
        config.accounts[account - 1].password != r.Bytes(2)) {
        Log("sign-in refused from " + c.address);
        return LoginFailed;
    }
    if (Connection* old = Online(account); old != nullptr && old != &c) {
        // Usually the same console after a lost connection.
        Log(name + " signed in again, dropping the old connection");
        if (old->room != 0) {
            LeaveRoom(*old, old->room);
        }
        old->account = 0;
        old->dead = true;
    }
    c.account = account;
    c.title = r.Bytes(4);
    Writer w;
    w.Int(2, account);
    for (size_t i = 1; i <= config.accounts.size(); i++) {
        if (static_cast<int>(i) != account) {
            w.Message(3, Writer{}.Bytes(1, config.accounts[i - 1].name)
                             .Int(2, Online(static_cast<int>(i)) != nullptr).out);
        }
    }
    PutBlob(reply, w.out);
    Log(name + " signed in from " + c.address);
    TellFriends(account, true);
    return Ok;
}

Error Server::CreateRoom(Connection& c, const Reader& r, string& reply) {
    if (c.room != 0) {
        LeaveRoom(c, c.room);
    }
    Room room;
    room.id = next_room++;
    room.title = c.title;
    room.max = std::clamp<uint32_t>(static_cast<uint32_t>(r.Int(2) & 0xffff), 1, 64);
    room.world = r.Int(4) ? static_cast<uint32_t>(r.Int(4)) : 1;
    room.lobby = static_cast<uint32_t>(r.Int(5));
    room.flags = static_cast<uint32_t>(r.Int(6)) & ~FLAG_FULL;
    room.password_slots = r.Int(28) ? r.Int(29) : 0;
    const std::vector<string> groups = r.All(26);
    const size_t count = groups.empty() ? std::min<uint64_t>(r.Int(7), 64) : groups.size();
    const string label = r.Bytes(30);
    for (size_t i = 0; i < count && i < 64; i++) {
        Group g;
        g.id = static_cast<uint32_t>(i + 1);
        if (i < groups.size()) {
            const Reader a(groups[i]);
            g.slots = static_cast<uint32_t>(a.Int(1));
            g.has_label = a.Int(2) != 0;
            g.label = g.has_label ? a.Bytes(3) : string();
            g.password = a.Int(4) != 0;
        } else {
            g.password = r.Int(16) != 0;
            g.has_label = !label.empty();
            g.label = label;
        }
        room.groups.push_back(g);
    }
    Member me = NewMember(c, static_cast<uint32_t>(r.Int(3)), r.All(14));
    me.flags = MEMBER_OWNER;
    if (!room.groups.empty()) {
        auto g = std::find_if(room.groups.begin(), room.groups.end(), [&](const Group& x) {
            return !label.empty() && x.has_label && x.label == label;
        });
        g = g == room.groups.end() ? room.groups.begin() : g;
        g->members++;
        me.group = g->id;
    }
    const uint32_t id = room.Add(me).id;
    room.owner = id;
    // Only the two internal attributes (0x57, 0x58) are ever sent back to players.
    for (const uint32_t field : {20, 12, 13}) {
        for (const string& raw : r.All(field)) {
            const Reader a(raw);
            const uint32_t attr = static_cast<uint32_t>(a.Int(1));
            if (attr == 0x57 || attr == 0x58) {
                room.internal[attr] = {attr, a.Bytes(2), me.joined, id};
            }
        }
    }
    c.room = room.id;
    worlds[room.title].insert(room.world);
    PutBlob(reply, Writer{}.Int(1, room.id).Int(2, 1).Int(3, room.world).Int(4, room.lobby).Int(5, id)
                       .Int(6, room.max).Int(7, room.flags).Int(8, 1)
                       .Message(9, room.PackDetails(id)).out);
    Log("room " + std::to_string(room.id) + ": created by " + me.name);
    rooms[room.id] = std::move(room);
    return Ok;
}

Error Server::JoinRoom(Connection& c, const Reader& r, string& reply) {
    const auto it = rooms.find(r.Int(1));
    if (it == rooms.end() || it->second.title != c.title) {
        return RoomMissing;
    }
    Room& room = it->second;
    if (room.members.size() >= room.max) {
        return RoomFull;
    }
    for (const auto& [mid, m] : room.members) {
        if (m.account == c.account) {
            return RoomAlreadyJoined;
        }
    }
    if (c.room != 0) {
        LeaveRoom(c, c.room);
    }
    const Member me = room.Add(NewMember(c, static_cast<uint32_t>(r.Int(3)), r.All(6)));
    if (room.members.size() >= room.max) {
        room.flags |= FLAG_FULL;
    }
    c.room = room.id;
    PutBlob(reply, Writer{}.Int(1, room.id).Int(2, me.id).Int(3, room.max).Int(4, room.flags)
                       .Int(5, room.members.size()).Message(6, room.PackDetails(me.id)).out);
    Log("room " + std::to_string(room.id) + ": " + me.name + " joined");
    TellRoom(room, c.context, EVENT_JOINED, CAUSE_SERVER, me, c.account);
    return Ok;
}

Error Server::Command(Connection& c, uint16_t command, string_view payload, string& reply) {
    enum { LOGIN = 0, FEATURES = 12, VERSION = 13, TOKEN = 39, OFFLINE = 40, CONTEXT_START = 100,
           CREATE = 101, JOIN = 102, LEAVE = 103, CONTEXT_STOP = 106, WORLDS = 111 };
    // Scores, title storage and trophies start with a title id instead of a size. We keep none of
    // that: say "nothing there" and stay connected. DS3 asks for 214 right after signing in.
    static constexpr uint16_t KNOWN[] = {LOGIN, FEATURES, VERSION, TOKEN, OFFLINE, CONTEXT_START,
                                         CREATE, JOIN, LEAVE, CONTEXT_STOP, WORLDS};
    static constexpr uint16_t TITLE_STORAGE = 214; // TssGetData
    if (command == TITLE_STORAGE && c.account != 0) {
        PutBlob(reply, ""); // the old server's answer: fine, but no data in this slot
        return Ok;
    }
    if (std::find(std::begin(KNOWN), std::end(KNOWN), command) == std::end(KNOWN)) {
        Log("command " + std::to_string(command) + " answered with: not found");
        return c.account == 0 ? Invalid : NotFound;
    }
    string_view message;
    if (payload.size() >= 4) {
        const uint32_t size = Get<uint32_t>(payload.data());
        if (size > payload.size() - 4) {
            return Malformed;
        }
        message = payload.substr(4, size);
    } else if (command != TOKEN && command != FEATURES) {
        return Malformed;
    }
    const Reader r(message);
    if (!r.ok) {
        return Malformed;
    }
    if (command == LOGIN) {
        return c.account == 0 ? Login(c, r, reply) : Invalid;
    }
    if (c.account == 0) {
        return Invalid;
    }
    switch (command) {
    case FEATURES:
        PutBlob(reply, Writer{}.Int(1, 1).out); // rooms yes, trophies no
        return Ok;
    case TOKEN:
        PutBlob(reply, Writer{}.Bytes(1, tokens[c.account - 1]).Int(2, c.account)
                           .Bytes(3, NameOf(c.account)).out);
        return Ok;
    case VERSION:
    case OFFLINE:
        return Ok;
    case CONTEXT_START:
        c.context = static_cast<uint32_t>(r.Int(1));
        return Ok;
    case CONTEXT_STOP:
        c.context = 0;
        return Ok;
    case CREATE:
        return CreateRoom(c, r, reply);
    case JOIN:
        return JoinRoom(c, r, reply);
    case LEAVE:
        if (!LeaveRoom(c, r.Int(1))) {
            return RoomMissing;
        }
        PutBlob(reply, Writer{}.Int(1, r.Int(1)).out);
        return Ok;
    case WORLDS: {
        std::set<uint32_t> known = worlds[c.title];
        if (known.empty()) {
            known.insert(1);
        }
        Writer w;
        for (const uint32_t world : known) {
            uint64_t count = 0, players = 0;
            for (const auto& [id, room] : rooms) {
                if (room.title == c.title && room.world == world) {
                    count++;
                    players += room.members.size();
                }
            }
            w.Message(1, Writer{}.Int(1, world).Int(5, count).Int(6, players).out);
        }
        PutBlob(reply, w.out);
        return Ok;
    }
    default:
        Log("command " + std::to_string(command) + " is not supported");
        return Invalid;
    }
}

// Tells the linked servers who is signed in here, whenever that changes.
void Server::Announce() {
    string state;
    for (const Connection& c : connections) {
        if (c.web || c.dead || c.account == 0 || c.link != nullptr) {
            continue;
        }
        Writer w;
        w.Bytes(1, NameOf(c.account)).Bytes(2, c.title).Int(3, c.context);
        if (const auto it = udp.find(NameOf(c.account)); it != udp.end()) {
            w.Bytes(4, it->second.first).Int(5, it->second.second);
        }
        state += Writer{}.Message(1, w.out).out;
    }
    state = Writer{}.Always(2, 1).out + state; // never empty
    for (Link& link : links.links) {
        if (link.ready && !link.dead && link.announced != state) {
            link.announced = state;
            links.Send(link, STATE, state);
        }
    }
}

// A room kept by the other house names addresses that only work there. Puts in the ones for here.
template <typename F>
static string Rewrite(const string& in, F&& change) { // our own messages: numbers and byte strings only
    Writer out;
    const Reader r(in);
    for (const auto& [field, value] : r.ints) {
        out.Always(field, value);
    }
    for (const auto& [field, value] : r.blobs) {
        out.Message(field, change(field, value));
    }
    return out.out;
}

string Server::LocalMember(const string& member) const {
    const string name = Reader(member).Bytes(1);
    const auto it = udp.find(name);
    const auto lane = config.tunnel_ports.find(name); // their own server may not be linked yet
    if (it == udp.end() && lane == config.tunnel_ports.end()) {
        return member;
    }
    const std::pair<string, uint16_t> address =
        it != udp.end() ? it->second : std::pair{config.tunnel_address, lane->second};
    Reader r(member);
    r.ints[11] = address.second;
    Writer out;
    for (const auto& [field, value] : r.ints) {
        out.Always(field, value);
    }
    for (const auto& [field, value] : r.blobs) {
        out.Message(field, field == 10 ? address.first : value);
    }
    return out.out;
}

string Server::LocalPacket(const string& packet) const {
    static constexpr uint16_t JOIN = 102, ROOM_EVENT = 10;
    if (packet.size() < HEADER + 5) {
        return packet;
    }
    const bool reply = packet[0] == 1 && Get<uint16_t>(packet.data() + 1) == JOIN && packet[HEADER] == Ok;
    const bool event = packet[0] == 2 && Get<uint16_t>(packet.data() + 1) == ROOM_EVENT;
    if (!reply && !event) {
        return packet;
    }
    const size_t start = HEADER + (reply ? 1 : 0);
    const string message = Rewrite(packet.substr(start + 4), [&](uint32_t field, const string& value) {
        if (field != 6) {
            return value;
        }
        return event ? LocalMember(value) : Rewrite(value, [&](uint32_t inner, const string& member) {
            return inner == 2 ? LocalMember(member) : member;
        });
    });
    string out = packet.substr(0, 3);
    Put<uint32_t>(out, static_cast<uint32_t>(start + 4 + message.size()));
    out += packet.substr(7, start - 7);
    PutBlob(out, message);
    return out;
}

void Server::OnFrame(Link& link, uint8_t type, string_view body) {
    const Reader r(body);
    if (!r.ok) {
        return;
    }
    const auto exact = [&](const string& name) {
        const int account = FindAccount(name);
        return account != 0 && NameOf(account) == name ? account : 0;
    };
    switch (type) {
    case STATE: {
        std::set<int> present;
        for (const string& raw : r.All(1)) {
            const Reader player(raw);
            const int account = exact(player.Bytes(1));
            Connection* c = account ? Online(account) : nullptr;
            if (account == 0 || (c != nullptr && c->link == nullptr)) {
                continue; // signed in here as well: this console wins
            }
            present.insert(account);
            const bool fresh = c == nullptr;
            if (fresh) {
                c = &connections.emplace_back();
                c->account = account;
            }
            if (c->link != nullptr && c->link != &link && c->room != 0) {
                LeaveRoom(*c, c->room); // that console started again
            }
            c->link = &link;
            c->address = link.address;
            c->title = player.Bytes(2);
            c->context = static_cast<uint32_t>(player.Int(3));
            if (const auto lane = config.tunnel_ports.find(NameOf(account));
                link.Tunneled() && lane != config.tunnel_ports.end()) {
                udp[NameOf(account)] = {config.tunnel_address, lane->second};
            } else if (player.Int(5) != 0) {
                udp[NameOf(account)] = {player.Bytes(4), static_cast<uint16_t>(player.Int(5))};
            }
            if (fresh) {
                Log(NameOf(account) + " is online at " + link.address);
                TellFriends(account, true);
            }
        }
        for (Connection& c : connections) {
            c.dead |= c.link == &link && present.count(c.account) == 0;
        }
        break;
    }
    case SESSION:
        if (const int owner = exact(r.Bytes(3)); owner != 0) {
            if (sessions.size() >= MAX_SESSIONS) {
                sessions.pop_front();
            }
            sessions.push_back({r.Bytes(1), r.Bytes(2), owner});
        }
        break;
    case TO_PLAYER:
        if (const int account = exact(r.Bytes(1)); account != 0) {
            if (Connection* c = Online(account); c != nullptr && c->link == nullptr) {
                Send(*c, link.Tunneled() && !config.tunnel_ports.empty() ? LocalPacket(r.Bytes(2)) : r.Bytes(2));
            }
        }
        break;
    case FROM_PLAYER:
        if (const int account = exact(r.Bytes(1)); account != 0) {
            if (Connection* c = Online(account); c != nullptr && c->link == &link) {
                c->in = r.Bytes(2);
                ReadPackets(*c);
            }
        }
        break;
    default:
        break;
    }
}

// Joining or leaving a room that a linked server keeps: it answers through TO_PLAYER.
bool Server::Forward(Connection& c, uint16_t command, string_view packet) {
    static constexpr uint16_t JOIN = 102, LEAVE = 103;
    if ((command != JOIN && command != LEAVE) || c.link != nullptr || c.account == 0 ||
        packet.size() < HEADER + 4) {
        return false;
    }
    const uint64_t room = Reader(packet.substr(HEADER + 4)).Int(1);
    if (rooms.count(room) != 0) {
        return false;
    }
    for (Link& link : links.links) {
        if (link.Usable() && RoomBase(link.id) == (room & ~uint64_t{0xffff})) {
            links.Send(link, FROM_PLAYER, Writer{}.Bytes(1, NameOf(c.account)).Bytes(2, packet).out);
            return true;
        }
    }
    return false;
}

void Server::ReadPackets(Connection& c) {
    while (!c.dead && !c.close_when_sent && c.in.size() >= HEADER) {
        const uint32_t size = Get<uint32_t>(c.in.data() + 3);
        if (c.in[0] != 0 || size < HEADER || size > MAX_PACKET) {
            c.dead = true;
            return;
        }
        if (c.in.size() < size) {
            return;
        }
        const uint16_t command = Get<uint16_t>(c.in.data() + 1);
        if (Forward(c, command, string_view(c.in).substr(0, size))) {
            c.in.erase(0, size);
            continue;
        }
        string reply;
        const Error error = Command(c, command, string_view(c.in).substr(HEADER, size - HEADER), reply);
        if (error != Ok) {
            reply.clear();
        }
        string packet(1, '\x01');
        Put<uint16_t>(packet, command);
        Put<uint32_t>(packet, static_cast<uint32_t>(HEADER + 1 + reply.size()));
        packet += c.in.substr(7, 8); // packet id
        packet += static_cast<char>(error);
        Send(c, packet + reply);
        c.in.erase(0, size);
        c.close_when_sent = error == Malformed;
    }
}

void Server::Invite(int from, int to, const Session& session) {
    if (const Connection* c = Online(to); c != nullptr && c->link != nullptr) {
        links.Send(*c->link, SESSION, Writer{}.Bytes(1, session.id).Bytes(2, session.name).Bytes(3, NameOf(session.owner)).out);
    }
    const string invitation = NewId("002-");
    const string body = Json{{"invitationId", invitation},
                             {"sessionId", session.id},
                             {"fromUser", {{"onlineId", NameOf(from)}, {"accountId", std::to_string(from)}}}}
                            .dump();
    const std::pair<string, string> extra[] = {{"fromAccountId", std::to_string(from)},
                                               {"fromPlatform", "PS4"},
                                               {"toAccountId", std::to_string(to)},
                                               {"sessionId", session.id},
                                               {"invitationId", invitation}};
    string payload;
    PutBlob(payload, "sessionInvitation");
    Put<uint32_t>(payload, 0);
    PutBlob(payload, "np:service:invitation");
    PutBlob(payload, body);
    PutBlob(payload, NameOf(from));
    PutBlob(payload, NameOf(to));
    Put<uint32_t>(payload, static_cast<uint32_t>(std::size(extra)));
    for (const auto& [key, value] : extra) {
        PutBlob(payload, key);
        PutBlob(payload, value);
    }
    Put<uint64_t>(payload, from);
    Put<uint64_t>(payload, to);
    Notify(to, 17, payload);
}

string Server::Web(int account, const string& method, const string& path, const string& body,
                   int& status) {
    static constexpr string_view SESSIONS = "/v1/sessions";
    const auto fail = [&](int code, const char* text) {
        status = code;
        return Json{{"error", {{"code", code}, {"message", text}}}}.dump();
    };
    if (account == 0) {
        return fail(401, "sign in first");
    }
    // One JSON part inside multipart/mixed.
    Json json;
    if (method == "POST") {
        const size_t start = body.find("\r\n\r\n");
        const size_t end = start == string::npos ? start : body.find("\r\n--", start + 4);
        json = Json::parse(end == string::npos ? body : body.substr(start + 4, end - start - 4),
                           nullptr, false);
    }
    status = 200;
    if (method == "GET" && path.starts_with("/v1/users/") && path.ends_with("/blockList")) {
        return R"({"blockList":[],"start":0,"size":0,"totalResults":0})";
    }
    if (method == "POST" && path == SESSIONS) {
        if (!json.is_object() || !json.contains("sessionName") || !json["sessionName"].is_string()) {
            return fail(400, "sessionName missing");
        }
        if (sessions.size() >= MAX_SESSIONS) {
            sessions.pop_front();
        }
        sessions.push_back({NewId("001-"), json["sessionName"].get<string>(), account});
        return Json{{"sessionId", sessions.back().id}}.dump();
    }
    if (path.starts_with(SESSIONS) && path.size() > SESSIONS.size() + 1) {
        string id = path.substr(SESSIONS.size() + 1);
        static constexpr string_view INVITATIONS = "/invitations";
        const bool invite = id.ends_with(INVITATIONS);
        if (invite) {
            id.resize(id.size() - INVITATIONS.size());
        }
        const auto s = std::find_if(sessions.begin(), sessions.end(),
                                    [&](const Session& x) { return x.id == id; });
        if (s == sessions.end()) {
            return fail(404, "no such session");
        }
        if (method == "GET" && !invite) {
            return Json{{"sessionId", s->id}, {"sessionName", s->name}}.dump();
        }
        if (method == "POST" && invite) {
            if (!json.is_object() || !json.contains("to") || !json["to"].is_array()) {
                return fail(400, "nobody to invite");
            }
            bool known = false;
            for (const Json& to : json["to"]) {
                const int target = to.is_string() ? FindAccount(to.get<string>()) : 0;
                if (target != 0) {
                    known = true;
                    Invite(account, target, *s);
                }
            }
            status = known ? 204 : 400;
            return "";
        }
    }
    return fail(404, "not supported");
}

void Server::ReadWeb(Connection& c) {
    while (!c.dead && !c.close_when_sent) {
        const size_t end = c.in.find("\r\n\r\n");
        if (end == string::npos) {
            c.dead |= c.in.size() > 16384;
            return;
        }
        const auto header = [&](string_view name) -> string {
            for (size_t at = c.in.find("\r\n"); at < end;) {
                at += 2;
                const size_t next = c.in.find("\r\n", at);
                const string_view line = string_view(c.in).substr(at, next - at);
                if (line.size() > name.size() && line[name.size()] == ':' &&
                    std::equal(name.begin(), name.end(), line.begin(), [](char a, char b) {
                        return a == (b >= 'A' && b <= 'Z' ? b + 32 : b);
                    })) {
                    const size_t value = line.find_first_not_of(' ', name.size() + 1);
                    return value == string_view::npos ? "" : string(line.substr(value));
                }
                at = next;
            }
            return "";
        };
        size_t length = 0;
        for (const char d : header("content-length")) {
            if (d < '0' || d > '9' || length > MAX_PACKET) {
                c.dead = true;
                return;
            }
            length = length * 10 + (d - '0');
        }
        if (length > MAX_PACKET || !header("transfer-encoding").empty()) {
            c.dead = true;
            return;
        }
        if (c.in.size() < end + 4 + length) {
            return;
        }
        const string line = c.in.substr(0, c.in.find("\r\n"));
        const size_t a = line.find(' '), b = line.find(' ', a + 1);
        if (a == string::npos || b == string::npos) {
            c.dead = true;
            return;
        }
        string path = line.substr(a + 1, b - a - 1);
        path = path.substr(0, path.find('?'));
        const string bearer = header("authorization");
        int account = 0;
        for (size_t i = 0; i < tokens.size(); i++) {
            account = bearer == "Bearer " + tokens[i] ? static_cast<int>(i + 1) : account;
        }
        int status = 500;
        const string body = Web(account, line.substr(0, a), path, c.in.substr(end + 4, length), status);
        const string connection = header("connection");
        c.close_when_sent = connection == "close" || connection == "Close";
        c.in.erase(0, end + 4 + length);
        string reply = "HTTP/1.1 " + std::to_string(status) + (status < 300 ? " OK\r\n" : " Error\r\n");
        if (status != 204) {
            reply += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
                     "\r\n";
        }
        reply += c.close_when_sent ? "Connection: close\r\n\r\n" : "Connection: keep-alive\r\n\r\n";
        Send(c, status == 204 ? reply : reply + body);
        c.since = NowMs(false);
    }
}

// The plugin asks which address and port its game traffic comes from.
void Server::Signal(Socket socket) {
    static constexpr string_view FRAME("\xFF\x83\xFF\xFF\xFF\xFF", 6);
    for (int i = 0; i < 64; i++) {
        char data[1500];
        sockaddr_in from{};
        SockLen size = sizeof(from);
        const auto got = ::recvfrom(socket, data, sizeof(data), 0, reinterpret_cast<sockaddr*>(&from), &size);
        if (got <= 0) {
            return;
        }
        string_view in(data, static_cast<size_t>(got));
        if (!in.starts_with(FRAME) || in.size() < FRAME.size() + 2 || in[FRAME.size()] != 1) {
            continue;
        }
        in.remove_prefix(FRAME.size() + 1);
        in = in.substr(0, 16);
        const string name(in.substr(0, in.find('\0')));
        const int account = FindAccount(name);
        if (account == 0 || Online(account) == nullptr) {
            continue;
        }
        char text[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &from.sin_addr, text, sizeof(text));
        const std::pair<string, uint16_t> seen{text, ntohs(from.sin_port)};
        if (auto& known = udp[NameOf(account)]; known != seen) {
            known = seen;
            Log(NameOf(account) + " signaling from " + seen.first + ":" + std::to_string(seen.second));
        }
        string reply(FRAME);
        reply.append(reinterpret_cast<const char*>(&from.sin_addr), 4);
        reply.append(reinterpret_cast<const char*>(&from.sin_port), 2);
        ::sendto(socket, reply.data(), static_cast<int>(reply.size()), 0,
                 reinterpret_cast<sockaddr*>(&from), size);
    }
}

void Server::Accept(Socket listener, bool web) {
    sockaddr_in from{};
    SockLen size = sizeof(from);
    const Socket s = ::accept(listener, reinterpret_cast<sockaddr*>(&from), &size);
    if (s == NO_SOCKET) {
        return;
    }
    if (connections.size() >= MAX_CONNECTIONS) {
        CloseSocket(s);
        return;
    }
    SetNonBlocking(s);
    int on = 1;
    ::setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&on), sizeof(on));
    char text[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &from.sin_addr, text, sizeof(text));
    Connection& c = connections.emplace_back();
    c.socket = s;
    c.web = web;
    c.address = text;
    c.since = NowMs(false);
    if (!web) {
        string hello(1, '\x03');
        Put<uint16_t>(hello, 0);
        Put<uint32_t>(hello, HEADER + 4);
        Put<uint64_t>(hello, 0);
        Put<uint32_t>(hello, PROTOCOL_VERSION);
        Send(c, hello);
    }
}

bool Server::Run() {
    static constexpr uint64_t IDLE = 30000; // not signed in, or an unused web connection
    const Socket tcp = OpenPort(SOCK_STREAM, config.tcp_port), web = OpenPort(SOCK_STREAM, config.web_port),
                 signal = OpenPort(SOCK_DGRAM, config.udp_port);
    links.log = [this](const string& text) { Log(text); };
    links.up = [](Link&) {}; // Announce notices it
    links.frame = [this](Link& link, uint8_t type, string_view body) { OnFrame(link, type, body); };
    links.lost = [this](Link& old, Link* next) {
        for (Connection& c : connections) {
            if (c.link == &old) {
                c.link = next != nullptr ? next : c.link;
                c.dead |= next == nullptr;
            }
        }
        if (next == nullptr) { // before the link itself disappears
            for (auto it = connections.begin(); it != connections.end();) {
                if (it->link == &old) {
                    Drop(*it);
                    it = connections.erase(it);
                } else {
                    ++it;
                }
            }
        }
    };
    const bool ready = tcp != NO_SOCKET && web != NO_SOCKET && signal != NO_SOCKET &&
                       links.Open(config.link_port, config.peers, config.link_secret);
    Log(ready ? "server ready" : "a port is already in use");
    while (ready && !stop) {
        fd_set readable, writable;
        FD_ZERO(&readable);
        FD_ZERO(&writable);
        Socket highest = std::max({tcp, web, signal});
        for (const Socket s : {tcp, web, signal}) {
            FD_SET(s, &readable);
        }
        highest = links.Fill(readable, writable, highest);
        for (const Connection& c : connections) {
            if (c.link != nullptr) {
                continue;
            }
            FD_SET(c.socket, &readable);
            if (!c.out.empty()) {
                FD_SET(c.socket, &writable);
            }
            highest = std::max(highest, c.socket);
        }
        timeval wait{0, 200000};
        if (::select(static_cast<int>(highest) + 1, &readable, &writable, nullptr, &wait) < 0) {
            if (WouldBlock()) {
                continue;
            }
            Log("select failed");
            break;
        }
        for (Connection& c : connections) {
            if (c.link == nullptr && FD_ISSET(c.socket, &readable)) {
                char data[16384];
                const auto got = ::recv(c.socket, data, sizeof(data), 0);
                if (got > 0) {
                    c.in.append(data, static_cast<size_t>(got));
                    c.web ? ReadWeb(c) : ReadPackets(c);
                } else if (got == 0 || !WouldBlock()) {
                    c.dead = true;
                }
            }
        }
        if (FD_ISSET(signal, &readable)) {
            Signal(signal);
        }
        Announce();
        links.Work(readable, writable);
        for (Connection& c : connections) {
            if (c.link != nullptr) {
                continue;
            }
            if (!c.dead && !c.out.empty()) {
                const auto sent = ::send(c.socket, c.out.data(), static_cast<int>(c.out.size()), 0);
                if (sent > 0) {
                    c.out.erase(0, static_cast<size_t>(sent));
                } else if (!WouldBlock()) {
                    c.dead = true;
                }
            }
            c.dead |= c.close_when_sent && c.out.empty();
            c.dead |= (c.web || c.account == 0) && NowMs(false) - c.since > IDLE;
        }
        for (auto it = connections.begin(); it != connections.end();) {
            if (it->dead) {
                Drop(*it);
                it = connections.erase(it);
            } else {
                ++it;
            }
        }
        // New connections last: their sockets were not part of the sets above.
        if (FD_ISSET(tcp, &readable)) {
            Accept(tcp, false);
        }
        if (FD_ISSET(web, &readable)) {
            Accept(web, true);
        }
    }
    links.Close();
    for (const Connection& c : connections) {
        if (c.link == nullptr) {
            CloseSocket(c.socket);
        }
    }
    for (const Socket s : {tcp, web, signal}) {
        if (s != NO_SOCKET) {
            CloseSocket(s);
        }
    }
    return ready;
}
} // namespace

bool Run(const Config& config, const std::atomic<bool>& stop) {
    return Server(config, stop).Run();
}
} // namespace MiniServer
