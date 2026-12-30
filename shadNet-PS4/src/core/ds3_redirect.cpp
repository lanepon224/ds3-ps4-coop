// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <cmath>
#include <immintrin.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <xmmintrin.h>
#include <fstream>
#include <string>
#include <utility>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "common/elf_info.h"
#include "common/logging/log.h"
#include "common/shadnet_hook.h"
#include "core/libraries/np/np_handler/np_handler.h"
#include "common/plugin_common.h"
#include "common/types.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <pthread.h>
#include <cstdlib>
#include <memory>
#include <sstream>
#include "core/ds3_redirect.h"
#include "core/ds3_share.h"
#include "game_server.h"
#include "mini_server.h"
#include "shadnet/config.h"
#include "wan_tunnel.h"
#include "shadnet/dialogs/message_dialog.h"

#include <cstddef>
#include <orbis/Pad.h>

#include <GoldHEN.h>

namespace Ds3Redirect {

// Offsets in the CUSA08155 01.03 eboot. The game copies exactly KEY_SIZE bytes of the key.
static constexpr u64 HOST_OFFSET = 0x411f684;
static constexpr u64 KEY_OFFSET = 0x41e7980;
static constexpr u64 KEY_SIZE = 426;
static constexpr char16_t RETAIL_HOST[] = u"fdp-ps4-ope-login.fromsoftware-game.net";
static constexpr char KEY_HEADER[] = "-----BEGIN RSA PUBLIC KEY-----\n";

// Log callback slot used by the game: void(int level, const char16_t* text, void* arg).
static constexpr u64 LOG_CALLBACK_OFFSET = 0x4a4ba38;
using GameLogCallback = void (*)(s32, const char16_t*, void*);
static GameLogCallback s_previous_log = nullptr;
static u64 s_game_base = 0;
static bool s_capture_log = false; // "game_log": true in ds3_server.json; costs disk writes on network threads

static void OnGameLog(s32 level, const char16_t* text, void* arg) {
    if (text != nullptr) {
        std::string out;
        for (u64 i = 0; i < 400 && text[i] != 0; i++) {
            const u32 c = text[i];
            if (c < 0x80) {
                out += (c == '\n' || c == '\r') ? ' ' : static_cast<char>(c);
            } else if (c < 0x800) {
                out += static_cast<char>(0xC0 | (c >> 6));
                out += static_cast<char>(0x80 | (c & 0x3F));
            } else {
                out += static_cast<char>(0xE0 | (c >> 12));
                out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
                out += static_cast<char>(0x80 | (c & 0x3F));
            }
        }
        LOG_INFO(shadNet, "GAME[{}] {}", level, out);
    }
    if (s_previous_log != nullptr) {
        s_previous_log(level, text, arg);
    }
}

void CaptureGameLog() {
    if (s_game_base == 0 || !s_capture_log) {
        return;
    }
    auto* slot = reinterpret_cast<GameLogCallback*>(s_game_base + LOG_CALLBACK_OFFSET);
    if (*slot == &OnGameLog) {
        return;
    }
    s_previous_log = *slot;
    *slot = &OnGameLog;
    LOG_INFO(shadNet, "DS3 session log capture on");
}

// Remote player movement. On each position packet the game divides the error by the time since the
// last packet and teleports when that exceeds 20 m/s. At 60 FPS two packets can be one 1/60 s frame
// apart, halving the distance that triggers a teleport, so fast moves (rolls) slide or jump.
// Using at least 1/30 s gives a 60 FPS console the same limit as a 30 FPS one.
static constexpr u64 REMOTE_UPDATE_OFFSET = 0xcb1d10;
static constexpr u64 REMOTE_UPDATE_SLOT = 0x47b6040; // its only reference, a vtable entry
static constexpr float MIN_PACKET_INTERVAL = 1.0f / 30.0f;
using RemoteUpdate = u64 (*)(u8*, u8*, s32, __m128);
static RemoteUpdate s_remote_update = nullptr;
static bool s_smooth_remote = true;
static bool s_move_trace = false;

struct MoveSample {
    u64 time;
    u32 id;
    float dt, interval;
    bool packet;
    float target[3], before[3], after[3];
};
static std::mutex s_trace_mutex;
static std::vector<MoveSample> s_trace;

static const float* RemotePosition(const u8* owner) {
    const u8* chr = *reinterpret_cast<u8* const*>(owner + 0x8);
    const u8* modules = chr ? *reinterpret_cast<u8* const*>(chr + 0x18c8) : nullptr;
    const u8* physics = modules ? *reinterpret_cast<u8* const*>(modules + 0x68) : nullptr;
    return physics ? reinterpret_cast<const float*>(physics + 0x80) : nullptr;
}

static u64 OnRemoteUpdate(u8* self, u8* owner, s32 flag, __m128 delta) {
    float* interval = reinterpret_cast<float*>(self + 0x39c);
    const float dt = _mm_cvtss_f32(delta);
    const float original = *interval;
    MoveSample sample{};
    if (s_move_trace) {
        if (const float* pos = RemotePosition(owner)) {
            std::memcpy(sample.before, pos, sizeof(sample.before));
        }
    }
    const bool raised = s_smooth_remote && original > 0.0f && original < MIN_PACKET_INTERVAL;
    if (raised) {
        *interval = MIN_PACKET_INTERVAL;
    }
    const u64 result = s_remote_update(self, owner, flag, delta);
    // A packet resets the timer to zero before dt is added; otherwise undo our change.
    const bool packet = *interval == dt;
    if (raised && !packet) {
        *interval = original + dt;
    }
    if (s_move_trace) {
        if (const float* pos = RemotePosition(owner)) {
            std::memcpy(sample.after, pos, sizeof(sample.after));
        }
        std::memcpy(sample.target, self + 0x330, sizeof(sample.target));
        sample.time = sceKernelGetProcessTime();
        sample.id = static_cast<u32>(reinterpret_cast<u64>(self));
        sample.dt = dt;
        sample.interval = original;
        sample.packet = packet;
        std::scoped_lock lk{s_trace_mutex};
        if (s_trace.size() < 4096) {
            s_trace.push_back(sample);
        }
    }
    return result;
}

// Writes samples away from the game's threads. Stops after about 20 minutes at 60 FPS.
static void TraceWriter() {
    std::ofstream out{"/data/ds3coop/move_trace.csv", std::ios::trunc};
    out << "time_us,id,dt,interval,packet,tx,ty,tz,bx,by,bz,ax,ay,az\n";
    for (u64 written = 0; written < 72000 && out;) {
        sceKernelUsleep(2000000);
        std::vector<MoveSample> batch;
        {
            std::scoped_lock lk{s_trace_mutex};
            batch.swap(s_trace);
        }
        for (const auto& s : batch) {
            out << fmt::format("{},{:x},{:.5f},{:.5f},{},{:.3f},{:.3f},{:.3f},{:.3f},{:.3f},{:.3f},"
                               "{:.3f},{:.3f},{:.3f}\n",
                               s.time, s.id, s.dt, s.interval, s.packet ? 1 : 0, s.target[0],
                               s.target[1], s.target[2], s.before[0], s.before[1], s.before[2],
                               s.after[0], s.after[1], s.after[2]);
        }
        out.flush();
        written += batch.size();
    }
    s_move_trace = false;
}

static void HookRemoteUpdate();
static void HookSigns();
static void HookBox();
static void HookCrystal(s32 stage);
static void HookWalls();
static void RemoveEmberRule();
static bool Write(u64 address, const void* data, u64 size);

// Soapstone-free summoning with the game's own functions, always run on the game's thread.
static constexpr u64 SIGN_PROMPT_OFFSET = 0xae9b30; // checks the sign the player stands at
static constexpr u64 SIGN_PROMPT_SLOT = 0x47a59c8;
static constexpr u64 CREATE_SIGN_OFFSET = 0x1071a90; // (local player, sign type)
static constexpr u64 ACCEPT_SIGN_OFFSET = 0xfd15b0;  // (sign manager, sign)
static constexpr u64 EVENT_MAN_OFFSET = 0x4aa36f8;
static constexpr u64 WORLD_CHR_MAN_OFFSET = 0x4ad0b90;
static constexpr u64 ACCEPT_WAIT = 300000000; // time the guest has to answer an invite, in us
static constexpr u64 HOLD_TIME = 1000000;
static constexpr u64 MENU_CLOSE_TIME = 3000000;
using SignPrompt = u64 (*)(u64, u64, u64, u64, u64, u64);
static SignPrompt s_sign_prompt = nullptr;
static bool s_auto_summon = false;
static std::atomic<bool> s_invited_style{false}; // this session started with an invite, not a soapstone
static std::vector<std::string> s_players; // "players" in ds3_server.json
static std::atomic<bool> s_place_requested{false};
struct Invited {
    std::string name;
    u64 until;
};
static std::mutex s_invited_mutex;
static std::vector<Invited> s_invited; // players whose signs we accept

struct SignNode {
    SignNode* left;
    SignNode* parent;
    SignNode* right;
    u8 color, is_nil;
    u8 pad[6];
    u64 key;
    u8* sign; // +0x0 id, +0x22 type (0 = white), +0x24 owner account name
};
static_assert(offsetof(SignNode, is_nil) == 0x19 && offsetof(SignNode, sign) == 0x28);

static u8* SignManager() {
    const u8* events = *reinterpret_cast<u8**>(s_game_base + EVENT_MAN_OFFSET);
    const u8* holder = events ? *reinterpret_cast<u8* const*>(events + 0x60) : nullptr;
    return holder ? *reinterpret_cast<u8* const*>(holder + 0x40) : nullptr;
}

static std::string SignOwner(const u8* sign) {
    // 16 UTF-16 characters plus a terminator; account names are plain ASCII.
    const char16_t* name = reinterpret_cast<const char16_t*>(sign + 0x24);
    std::string out;
    for (u64 i = 0; i < 16 && name[i] != 0; i++) {
        out += static_cast<char>(name[i]);
    }
    return out;
}

static u8* FindInvitedSign(const u8* manager, const std::vector<Invited>& invited) {
    SignNode* head = *reinterpret_cast<SignNode* const*>(manager + 0x10);
    if (head == nullptr) {
        return nullptr;
    }
    SignNode* node = head->left;
    for (u32 i = 0; i < 64 && node != nullptr && node != head; i++) {
        if (node->sign != nullptr && node->sign[0x22] == 0) {
            const std::string owner = SignOwner(node->sign);
            static std::string last_logged;
            if (owner != last_logged) {
                last_logged = owner;
                LOG_INFO(shadNet, "DS3 summon: white sign from '{}'", owner);
            }
            for (const auto& player : invited) {
                if (player.name == owner) {
                    return node->sign;
                }
            }
        }
        if (!node->right->is_nil) {
            node = node->right;
            while (!node->left->is_nil) {
                node = node->left;
            }
        } else {
            SignNode* up = node->parent;
            while (!up->is_nil && node == up->right) {
                node = up;
                up = up->parent;
            }
            node = up;
        }
    }
    return nullptr;
}

// The game's own two-button box (script function ShowGenDialog) with our text.
static constexpr u64 SHOW_BOX_OFFSET = 0xb0cfc0;   // (unused, text id, 0 = second caption pair, type)
static constexpr u64 EVENT_TEXT_OFFSET = 0x172c320; // (messages, text id) -> UTF-16 text
static constexpr u64 TEXT_LOOKUP_OFFSET = 0x470950; // (messages, 0, category, text id)
static constexpr u64 MENU_MAN_OFFSET = 0x4ab4c80;
static constexpr s32 BOX_TEXT_ID = 99990001;
static constexpr s32 BOX_NOT_OPENED = -2;
static constexpr s32 BOX_WAITING = -1;
static constexpr s32 BOX_YES = 1;
struct Invite {
    s32 user_id = 0;
    std::string id, from;
    u64 time = 0;
};
static std::mutex s_invite_mutex;
static std::vector<Invite> s_invites; // received and not answered yet, one per sender
// The box walks through these one by one: "no" moves on to the next.
enum class Act { Invite, OpenPublic, OpenPassword, CloseWorld, JoinWorld, Leave };
struct Choice {
    Invite invite; // empty id when this is somebody to invite
    std::string name;
    Act act = Act::Invite;
    bool locked = false; // JoinWorld: needs a password
};
static std::vector<Choice> s_choices; // game thread only
static u64 s_choice = 0;
static bool s_box_ready = false;
static bool s_box_open = false;
static std::atomic<bool> s_box_dropped{false}; // an item was used, so no question can be on screen
static s32 s_box_user = 0;
static char16_t s_box_text[128];
static std::atomic<s32> s_box_requested{0};
static std::atomic<s32> s_pad_user{0};
static u64 s_box_retry_until = 0; // game thread: a menu may still be closing after item use
static bool s_crystal_ready = false;
static void SendInvite(s32 user_id, std::string name);

// Online friends, plus the names in ds3_server.json that are not friends yet.
static std::vector<std::string> PlayersToInvite(s32 user_id) {
    auto& np = Libraries::Np::NpHandler::Instance();
    const auto id = np.GetNpId(user_id);
    const std::string self(id.handle.data, strnlen(id.handle.data, sizeof(id.handle.data)));
    const auto friends = np.GetFriendList(user_id).friends;
    std::vector<std::string> names;
    for (const auto& f : friends) {
        if (f.online && f.npid != self) {
            names.push_back(f.npid);
        }
    }
    for (const auto& player : s_players) {
        const bool known = std::any_of(friends.begin(), friends.end(),
                                       [&](const auto& f) { return f.npid == player; });
        if (player != self && !known) {
            names.push_back(player);
        }
    }
    return names;
}

// Replaces the game's event text getter; every other text id behaves as before.
static const char16_t* OnEventText(void* messages, s32 id) {
    static constexpr s32 HOST_SENT_HOME[] = {20000420, 20000421};
    if (s_invited_style && (id == HOST_SENT_HOME[0] || id == HOST_SENT_HOME[1])) {
        return u"Sent home by the host. Returning to your world.";
    }
    if (id == BOX_TEXT_ID) {
        return s_box_text;
    }
    const auto lookup = reinterpret_cast<const char16_t* (*)(void*, u32, u32, s32)>(
        s_game_base + TEXT_LOOKUP_OFFSET);
    for (const u32 category : {0x65u, 0x1eu, 0xe7u, 0x10fu}) {
        if (const char16_t* text = lookup(messages, 0, category, id)) {
            return text;
        }
    }
    return u"?ActionEventInfo?";
}

static s32* BoxState() {
    const u8* menu = *reinterpret_cast<u8**>(s_game_base + MENU_MAN_OFFSET);
    return menu ? *reinterpret_cast<s32* const*>(menu + 0x1548) : nullptr;
}

static void BuildChoices(s32 user_id) {
    s_choices.clear();
    s_choice = 0;
    s_box_user = user_id;
    {
        std::scoped_lock lk{s_invite_mutex};
        const u64 now = sceKernelGetProcessTime();
        std::erase_if(s_invites, [&](const Invite& i) { return now - i.time > ACCEPT_WAIT; });
        for (const auto& invite : s_invites) {
            s_choices.push_back({invite, invite.from});
        }
    }
    for (const auto& name : PlayersToInvite(user_id)) {
        s_choices.push_back({{}, name});
    }
    if (s_choices.empty()) {
        LOG_NOTIFICATION(shadNet, "No friends are online");
    }
}

// Host and Join Crystal. The PS4s talk through the invite system: a session name starting with
// "ds3?" is a question and "ds3!" an answer. Those are never shown as invites.
static constexpr s32 HOST_ITEM_ID = 60; // unused goods slots, filled in while the plugin runs
static constexpr s32 JOIN_ITEM_ID = 61;
static constexpr s32 LEAVE_ITEM_ID = 62;
static bool s_leave_requested = false; // game thread only
static bool s_host_item = false;
enum class World { Closed, Public, Password };
enum class Menu { None, Host, Join, Leave };
static constexpr char PASSWORD_FILE[] = "/data/ds3coop/ds3_password.txt";
static constexpr u64 JOIN_WAIT_TIME = 60000000;
struct OpenWorld {
    std::string host;
    bool locked;
};
static std::mutex s_world_mutex; // guards the next five
static World s_world = World::Closed;
static std::string s_world_key;
static std::vector<OpenWorld> s_open_worlds;
static std::string s_joining; // host whose invite is accepted without asking
static std::string s_last_host; // whose world we joined last
static std::string s_last_key;  // the answer to its password question
static std::atomic<u32> s_guest_loads{0}; // maps loaded as a guest
static std::atomic<bool> s_cover_wanted{false}; // a join has started, hide the way there
static std::atomic<bool> s_home_cover{false};   // black on the way home after leaving
static std::atomic<bool> s_home_wanted{false};
static bool s_left_by_choice = false; // game thread: this session ends because somebody asked for it
static u64 s_joining_until = 0;
static std::atomic<Menu> s_menu_requested{Menu::None};
static std::atomic<bool> s_searching{false};
static bool IsGuest();

static std::string PasswordKey(const std::string& password) {
    u64 hash = 0xcbf29ce484222325;
    for (const char c : password) {
        hash = (hash ^ static_cast<u8>(c)) * 0x100000001b3;
    }
    return fmt::format("{:016x}", hash);
}

// Blocks while the PS4 keyboard is open. The last password is filled in already.
static std::string AskPassword(s32 user_id, const char* title) {
    std::string last;
    std::getline(std::ifstream(PASSWORD_FILE), last);
    ::ShadNet::MessageDialog dialog;
    if (!dialog.Begin(user_id)) {
        return "";
    }
    const auto typed = dialog.ShowKeyboard(title, last, ORBIS_TYPE_BASIC_LATIN, false, 16);
    dialog.End();
    if (!typed || typed->empty()) {
        return "";
    }
    std::ofstream(PASSWORD_FILE, std::ios::trunc) << *typed;
    return *typed;
}

static bool SendText(s32 user_id, const std::vector<std::string>& to, const std::string& text) {
    const bool ok = Libraries::Np::NpHandler::Instance().InviteToNewSession(user_id, to, text);
    LOG_INFO(shadNet, "DS3 world: sent {} to {} player(s), ok={}", text.substr(0, 8), to.size(), ok);
    return ok;
}

static bool IsKnownPlayer(s32 user_id, const std::string& name) {
    const auto friends = Libraries::Np::NpHandler::Instance().GetFriendList(user_id).friends;
    return std::find(s_players.begin(), s_players.end(), name) != s_players.end() ||
           std::any_of(friends.begin(), friends.end(), [&](const auto& f) { return f.npid == name; });
}

static void OnWorldText(s32 user_id, const std::string& from, const std::string& text) {
    LOG_INFO(shadNet, "DS3 world: got {} from {}", text.substr(0, 8), from);
    World world;
    std::string key;
    {
        std::scoped_lock lk{s_world_mutex};
        world = IsGuest() || !IsKnownPlayer(user_id, from) ? World::Closed : s_world;
        key = s_world_key;
        if (text.starts_with("ds3!open:")) {
            std::erase_if(s_open_worlds, [&](const OpenWorld& w) { return w.host == from; });
            s_open_worlds.push_back({from, text.back() == '1'});
            return;
        }
        if (text == "ds3!no") {
            if (from == s_joining) {
                s_joining.clear();
                LOG_NOTIFICATION(shadNet, "Wrong password, or {}'s world is closed", from);
            }
            return;
        }
    }
    if (text == "ds3?list" && world != World::Closed) {
        SendText(user_id, {from}, world == World::Password ? "ds3!open:1" : "ds3!open:0");
    } else if (text.starts_with("ds3?join:")) {
        if (world == World::Public || (world == World::Password && text.substr(9) == key)) {
            SendInvite(user_id, from);
        } else {
            SendText(user_id, {from}, "ds3!no");
        }
    }
}

static void OpenWorldTo(s32 user_id, World world) {
    std::string key;
    if (world == World::Password) {
        const std::string password = AskPassword(user_id, "Password for your world");
        if (password.empty()) {
            LOG_NOTIFICATION(shadNet, "Your world was not opened");
            return;
        }
        key = PasswordKey(password);
    }
    {
        std::scoped_lock lk{s_world_mutex};
        s_world = world;
        s_world_key = key;
    }
    LOG_INFO(shadNet, "DS3 world: open, password={}", world == World::Password);
    LOG_NOTIFICATION(shadNet, "Your world is open to friends{}",
                     world == World::Password ? " with the password" : "");
}

static void JoinWorld(s32 user_id, std::string host, bool locked) {
    std::string key = "0";
    if (locked) {
        const std::string password = AskPassword(user_id, "Password for your friend's world");
        if (password.empty()) {
            return;
        }
        key = PasswordKey(password);
    }
    {
        std::scoped_lock lk{s_world_mutex};
        s_joining = host;
        s_last_host = host;
        s_last_key = key;
        s_joining_until = sceKernelGetProcessTime() + JOIN_WAIT_TIME;
    }
    LOG_NOTIFICATION(shadNet, SendText(user_id, {host}, "ds3?join:" + key)
                                  ? "Joining {}"
                                  : "Could not reach {}", host);
}

static void FindWorlds(s32 user_id) {
    static constexpr u32 ANSWER_TIME = 5000000;
    {
        std::scoped_lock lk{s_world_mutex};
        s_open_worlds.clear();
    }
    const auto players = PlayersToInvite(user_id);
    if (players.empty()) {
        LOG_NOTIFICATION(shadNet, "No friends are online");
    } else {
        LOG_NOTIFICATION(shadNet, "Looking for open worlds");
        // One message each: a player who is offline must not stop the others.
        for (const auto& player : players) {
            SendText(user_id, {player}, "ds3?list");
        }
        sceKernelUsleep(ANSWER_TIME);
        s_menu_requested = Menu::Join;
    }
    s_searching = false;
}

static void BuildMenu(Menu menu) {
    s_box_user = s_pad_user;
    s_choice = 0;
    s_box_retry_until = sceKernelGetProcessTime() + MENU_CLOSE_TIME;
    std::scoped_lock lk{s_world_mutex};
    if (menu == Menu::Leave) {
        s_choices.push_back({{}, "", Act::Leave});
    } else if (menu == Menu::Host && s_world != World::Closed) {
        s_choices.push_back({{}, "", Act::CloseWorld, s_world == World::Password});
    } else if (menu == Menu::Host) {
        s_choices.push_back({{}, "", Act::OpenPassword});
        s_choices.push_back({{}, "", Act::OpenPublic});
    } else {
        for (const auto& world : s_open_worlds) {
            s_choices.push_back({{}, world.host, Act::JoinWorld, world.locked});
        }
        if (s_choices.empty()) {
            LOG_NOTIFICATION(shadNet, "None of your friends has an open world");
        }
    }
}

static std::string ChoiceText(const Choice& choice) {
    switch (choice.act) {
    case Act::OpenPassword:
        return "Open your world with a password?";
    case Act::OpenPublic:
        return "Open your world to all friends, without a password?";
    case Act::CloseWorld:
        return choice.locked ? "Stop new players from joining? (password)"
                             : "Stop new players from joining?";
    case Act::Leave:
        return IsGuest() ? "Leave this world?" : "Send everyone home and close your world?";
    case Act::JoinWorld:
        return "Join " + choice.name + "'s world?" + (choice.locked ? " (password)" : "");
    default:
        return choice.invite.id.empty() ? "Invite " + choice.name + " to your world?"
                                        : "Join " + choice.name + "'s world?";
    }
}

static void OnMenuYes(const Choice& choice) {
    if (choice.act == Act::CloseWorld) {
        std::scoped_lock lk{s_world_mutex};
        s_world = World::Closed;
        LOG_NOTIFICATION(shadNet, "Your world is closed to new players");
    } else if (choice.act == Act::Leave) {
        s_leave_requested = true;
    } else if (choice.act == Act::JoinWorld) {
        std::thread(JoinWorld, s_box_user, choice.name, choice.locked).detach();
    } else {
        std::thread(OpenWorldTo, s_box_user,
                    choice.act == Act::OpenPassword ? World::Password : World::Public)
            .detach();
    }
}

static void OpenBox() {
    s32* box = BoxState();
    if (box == nullptr) {
        return;
    }
    const Choice& choice = s_choices[s_choice];
    const std::string text = ChoiceText(choice);
    u64 n = 0;
    for (; n < text.size() && n + 1 < std::size(s_box_text); n++) {
        s_box_text[n] = static_cast<unsigned char>(text[n]);
    }
    s_box_text[n] = 0;
    box[6] = BOX_NOT_OPENED; // the game sets this to -1 when the box really opens
    reinterpret_cast<void (*)(s32, s32, s32, s32)>(s_game_base + SHOW_BOX_OFFSET)(0, BOX_TEXT_ID, 0,
                                                                                 2);
    s_box_open = box[6] != BOX_NOT_OPENED;
    if (s_box_open) {
        LOG_INFO(shadNet, "DS3 box: {}/{} '{}'", s_choice + 1, s_choices.size(), text);
    } else if (sceKernelGetProcessTime() > s_box_retry_until) {
        s_choices.clear();
        LOG_NOTIFICATION(shadNet, "Close the current menu first");
    }
}

// Black Separation Crystal: opens our box when alone, keeps its normal use in co-op.
static constexpr u64 CAN_USE_OFFSET = 0xd28c20;  // (item id, character, ...) -> bool
static constexpr u64 USE_ITEM_OFFSET = 0xc7e820; // (action module, item id, ...) -> bool
static constexpr u64 SESSION_OFFSET = 0x4aac080;
static constexpr s32 CRYSTAL_ID = 103;
static constexpr s32 SOAPSTONE_ID = 100;
using CanUse = u64 (*)(s32, u8*, u64, u64, u64, u64, u64);
using UseItem = u64 (*)(u8*, s32, u64, u64, u64);
static CanUse s_can_use = nullptr;
static UseItem s_use_item = nullptr;

static bool IsLocalPlayerAlone(const u8* character) {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    return character != nullptr && world != nullptr && session != nullptr &&
           *reinterpret_cast<u8* const*>(world + 0x80) == character &&
           *reinterpret_cast<const s32*>(session + 0x1c) <= 1;
}

static bool CanUseItem(s32 id, const u8* character) {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const bool local = character != nullptr && world != nullptr &&
                       *reinterpret_cast<u8* const*>(world + 0x80) == character;
    if (!local || id == HOST_ITEM_ID) {
        return local && !IsGuest();
    }
    const bool alone = IsLocalPlayerAlone(character);
    if (id == JOIN_ITEM_ID) {
        return alone;
    }
    // The session count may be wrong after a guest respawned; the connection list also counts.
    const u8* net = *reinterpret_cast<u8**>(s_game_base + 0x4aeb3c8);
    const bool connected = net != nullptr && *reinterpret_cast<const u64*>(net + 0x100) !=
                                                 *reinterpret_cast<const u64*>(net + 0xf8);
    static s32 last = -1;
    if (const s32 now = alone * 2 + connected; now != last) {
        last = now;
        LOG_INFO(shadNet, "DS3 leave: usable check alone={} connected={}", alone, connected);
    }
    return !alone || connected;
}

static u64 OnCanUse(s32 id, u8* character, u64 c, u64 d, u64 e, u64 f, u64 g) {
    if (!s_host_item && id == CRYSTAL_ID && IsLocalPlayerAlone(character)) {
        return 1;
    }
    if (s_host_item && id >= HOST_ITEM_ID && id <= LEAVE_ITEM_ID) {
        return CanUseItem(id, character);
    }
    return s_can_use(id, character, c, d, e, f, g);
}

static u64 OnUseItem(u8* module, s32 id, u64 c, u64 d, u64 e) {
    if (!s_host_item && id == CRYSTAL_ID &&
        IsLocalPlayerAlone(*reinterpret_cast<u8**>(module + 0xa8))) {
        LOG_INFO(shadNet, "DS3 crystal: used");
        s_box_retry_until = sceKernelGetProcessTime() + MENU_CLOSE_TIME;
        s_box_dropped = true;
        s_box_requested = s_pad_user.load();
        return 0;
    }
    if (s_host_item && id >= HOST_ITEM_ID && id <= LEAVE_ITEM_ID) {
        if (CanUseItem(id, *reinterpret_cast<u8**>(module + 0xa8))) {
            LOG_INFO(shadNet, "DS3 item: {} used", id);
        s_box_dropped = true;
            if (id == HOST_ITEM_ID) {
                s_menu_requested = Menu::Host;
            } else if (id == LEAVE_ITEM_ID) {
                s_menu_requested = Menu::Leave;
            } else if (!s_searching.exchange(true)) {
                std::thread(FindWorlds, s_pad_user.load()).detach();
            }
        }
        return 0;
    }
    if (id == SOAPSTONE_ID && IsLocalPlayerAlone(*reinterpret_cast<u8**>(module + 0xa8))) {
        s_invited_style = false; // a real summon sign: phantom again
    }
    return s_use_item(module, id, c, d, e);
}

static void UpdateBox() {
    // Sitting down at a bonfire removes our question without an answer; the game still says "waiting".
    if (s_box_dropped.exchange(false) && s_box_open) {
        LOG_INFO(shadNet, "DS3 box: the last question was closed by the game");
        s_box_open = false;
        s_choices.clear();
    }
    if (const s32 user_id = s_box_requested.exchange(0); user_id != 0 && s_choices.empty()) {
        s_box_retry_until = std::max(s_box_retry_until, sceKernelGetProcessTime() + 500000);
        BuildChoices(user_id);
    }
    if (s_choices.empty()) {
        if (const Menu menu = s_menu_requested.exchange(Menu::None); menu != Menu::None) {
            BuildMenu(menu);
        }
    }
    if (s_choices.empty()) {
        return;
    }
    if (!s_box_open) {
        OpenBox();
        return;
    }
    const s32* box = BoxState();
    if (box != nullptr && box[0] == BOX_TEXT_ID && box[6] == BOX_WAITING) {
        return;
    }
    s_box_open = false;
    const s32 answer = box != nullptr && box[0] == BOX_TEXT_ID ? box[6] : 0;
    LOG_INFO(shadNet, "DS3 box: answer={}", answer);
    if (answer == BOX_YES) {
        const Choice choice = s_choices[s_choice];
        s_choices.clear();
        if (choice.act != Act::Invite) {
            OnMenuYes(choice);
            return;
        }
        if (choice.invite.id.empty()) {
            std::thread(SendInvite, s_box_user, choice.name).detach();
            return;
        }
        {
            std::scoped_lock lk{s_invite_mutex};
            std::erase_if(s_invites, [&](const Invite& i) { return i.id == choice.invite.id; });
        }
        Libraries::Np::NpHandler::Instance().AcceptSessionInvitation(choice.invite.user_id,
                                                                     choice.invite.id);
        return;
    }
    // An unanswered invite stays available until it runs out.
    if (answer == 0 || ++s_choice >= s_choices.size()) {
        s_choices.clear();
        return;
    }
    s_box_retry_until = sceKernelGetProcessTime() + MENU_CLOSE_TIME;
}

static void QueueInvite(s32 user_id, const std::string& invitation_id, const std::string& from) {
    {
        std::scoped_lock lk{s_invite_mutex};
        std::erase_if(s_invites, [&](const Invite& i) { return i.from == from; });
        s_invites.push_back({user_id, invitation_id, from, sceKernelGetProcessTime()});
    }
    LOG_NOTIFICATION(shadNet, "{} invited you. {} to answer", from,
                     s_crystal_ready ? "Use the Black Separation Crystal"
                                     : "Hold L3 + D-pad Down");
}

// Sorts out messages between Host and Join Crystals. Blocks on the web request.
static void SortInvite(s32 user_id, std::string invitation_id, std::string from) {
    auto& np = Libraries::Np::NpHandler::Instance();
    std::string name;
    for (const auto& invite : np.GetPendingInvitations(user_id)) {
        if (invite.invitation_id == invitation_id) {
            name = np.GetSessionName(user_id, invite.session_id);
        }
    }
    if (name.starts_with("ds3?") || name.starts_with("ds3!")) {
        np.DeclineSessionInvitation(user_id, invitation_id); // only forgets it on this PS4
        OnWorldText(user_id, from, name);
        return;
    }
    bool expected = false;
    {
        std::scoped_lock lk{s_world_mutex};
        expected = from == s_joining && sceKernelGetProcessTime() < s_joining_until;
        if (expected) {
            s_joining.clear();
        }
    }
    if (expected) {
        np.AcceptSessionInvitation(user_id, invitation_id);
    } else { // too late, or not asked for: worlds are joined with the Join Crystal only
        LOG_INFO(shadNet, "DS3 world: ignored an invite from {}", from);
        np.DeclineSessionInvitation(user_id, invitation_id);
    }
}

bool OnInviteReceived(int user_id, const char* invitation_id, const char* from) {
    if (!s_box_ready) {
        return false;
    }
    if (s_host_item) {
        std::thread(SortInvite, user_id, std::string(invitation_id), std::string(from)).detach();
    } else {
        QueueInvite(user_id, invitation_id, from);
    }
    return true;
}

// Join from anywhere: a sign from another map, or far away in this one, is moved to the host.
static constexpr u64 MAP_LIST_OFFSET = 0x4aabfe8;
static constexpr float NEAR_SIGN = 10.0f;
static bool s_join_anywhere = false;

// The invite sent to the guest is built from the server's copy of the sign, so the spot must be
// changed there as well: {type 3, size 28, map, x, y, z, angle, ...} inside the request data.
static constexpr u64 SEND_SUMMON_OFFSET = 0x628a00;
static constexpr u64 SEND_SUMMON_SLOT = 0x47797c8;
using SendSummon = u64 (*)(u64, u64, u64, u64, u8**, u64);
static SendSummon s_send_summon = nullptr;
static std::mutex s_spot_mutex;
static bool s_spot_set = false;
static u32 s_spot_map = 0;
static float s_spot[3];

static u64 OnSendSummon(u64 self, u64 b, u64 area, u64 info, u8** data, u64 f) {
    std::scoped_lock lk{s_spot_mutex};
    if (s_spot_set && data != nullptr && data[1] != nullptr && data[2] > data[1]) {
        u8* p = data[1];
        const u8* end = data[2];
        bool moved = false;
        while (end - p >= 8) {
            u32 head[2];
            std::memcpy(head, p, sizeof(head));
            if (head[1] > static_cast<u64>(end - p) - 8) {
                break;
            }
            if (head[0] == 3 && head[1] == 28) {
                std::memcpy(p + 8, &s_spot_map, sizeof(s_spot_map));
                std::memcpy(p + 12, s_spot, sizeof(s_spot));
                moved = true;
                break;
            }
            p += 8 + head[1];
        }
        LOG_INFO(shadNet, "DS3 join: invite moved to the host={}", moved);
    }
    s_spot_set = false;
    return s_send_summon(self, b, area, info, data, f);
}

static bool PrepareSign(u8* sign) {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    const u8* maps = *reinterpret_cast<u8**>(s_game_base + MAP_LIST_OFFSET);
    const u8* modules = player ? *reinterpret_cast<u8* const*>(player + 0x18c8) : nullptr;
    const u8* physics = modules ? *reinterpret_cast<u8* const*>(modules + 0x68) : nullptr;
    const s32 index = maps ? *reinterpret_cast<const s32*>(maps + 0x20) : -1;
    const u8* list = maps ? *reinterpret_cast<u8* const*>(maps + 0x10) : nullptr;
    if (physics == nullptr || list == nullptr || index < 0 ||
        index >= *reinterpret_cast<const s32*>(list + 0x18)) {
        return false; // loading; try again on a later frame
    }
    const u8* entries = *reinterpret_cast<u8* const*>(list + 0x20);
    const u32 map = *reinterpret_cast<const u32*>(entries + index * 0x70 + 0x8);
    const u32 area = *reinterpret_cast<const u32*>(player + 0x135c);
    const float* here = reinterpret_cast<const float*>(physics + 0x80);
    float* there = reinterpret_cast<float*>(sign + 0x8);
    const float x = here[0] - there[0], y = here[1] - there[1], z = here[2] - there[2];
    const bool same_map = *reinterpret_cast<u32*>(sign + 0x4) == map;
    const bool near_host = same_map && x * x + y * y + z * z < NEAR_SIGN * NEAR_SIGN;
    LOG_INFO(shadNet, "DS3 join: sign map={:#x} area={} ({:.1f} {:.1f} {:.1f}), host map={:#x} area={} "
             "({:.1f} {:.1f} {:.1f}), near={}", *reinterpret_cast<u32*>(sign + 0x4),
             *reinterpret_cast<u32*>(sign + 0x18), there[0], there[1], there[2], map, area, here[0],
             here[1], here[2], near_host);
    if (s_join_anywhere && !near_host) {
        *reinterpret_cast<u32*>(sign + 0x4) = map;
        *reinterpret_cast<u32*>(sign + 0x18) = area;
        std::memcpy(there, here, 3 * sizeof(float));
    }
    {
        std::scoped_lock lk{s_spot_mutex};
        s_spot_set = s_join_anywhere && !near_host;
        s_spot_map = map;
        std::memcpy(s_spot, here, sizeof(s_spot));
    }
    return true;
}

// Diagnostic: the game's own answer to "is multiplayer allowed here", logged only when it changes.
static constexpr u64 AREA_RULES_OFFSET = 0xfc6a70;  // (result, sign manager, 0, 0, 0)
static constexpr u64 AREA_PARAM_OFFSET = 0x1743460; // (result, area id)
static bool s_log_area = false;

static void LogAreaRules() {
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    if (!s_log_area || now < next) {
        return;
    }
    next = now + 1000000;
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    u8* manager = SignManager();
    if (player == nullptr || manager == nullptr) {
        return;
    }
    alignas(16) u8 rules[0x100]{};
    reinterpret_cast<void (*)(u8*, u8*, u32, u32, u32)>(s_game_base + AREA_RULES_OFFSET)(
        rules, manager, 0, 0, 0);
    // The result owns a string; release it the way the game does.
    if (*reinterpret_cast<u64*>(rules + 0x58) >= 8) {
        u8* allocator = *reinterpret_cast<u8**>(rules + 0x60);
        const u64 release = *reinterpret_cast<u64*>(*reinterpret_cast<u8**>(allocator) + 0x70);
        reinterpret_cast<void (*)(u8*, void*)>(release)(allocator,
                                                        *reinterpret_cast<void**>(rules + 0x40));
    }
    s32 area = *reinterpret_cast<const s32*>(player + 0x135c);
    s32 flag = 0;
    if (area != 0) {
        alignas(16) u8 row[0x40]{};
        reinterpret_cast<void (*)(u8*, s32*)>(s_game_base + AREA_PARAM_OFFSET)(row, &area);
        const u8* data = *reinterpret_cast<u8**>(row + 8);
        flag = data ? *reinterpret_cast<const s32*>(data + 4) : -2;
    }
    std::string text = fmt::format("area={} flag={} signs={} rules=", area, flag,
                                   *reinterpret_cast<const u64*>(manager + 0x18));
    for (u32 i = 0; i < 0x34; i++) {
        text += fmt::format("{:02x}{}", rules[i], i % 4 == 3 ? " " : "");
    }
    static std::string last;
    if (text != last) {
        last = text;
        LOG_INFO(shadNet, "DS3 area: {}", text);
    }
}

// Firelink Shrine and its surroundings are marked "never" (-1) for co-op in PlayRegionParam.
// Changes the loaded table only, never the game's files. The boss area 400100 is left out.
static constexpr u64 PARAM_REPOSITORY_OFFSET = 0x4aed2b8;
static bool s_open_firelink = false;

static void OpenFirelink() {
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    if (!s_open_firelink || now < next) {
        return;
    }
    next = now + 1000000;
    const u8* params = *reinterpret_cast<u8**>(s_game_base + PARAM_REPOSITORY_OFFSET);
    if (params == nullptr || *reinterpret_cast<const s32*>(params + 0xda8) == 0 ||
        *reinterpret_cast<u8* const*>(params + 0xdb0) == nullptr) {
        return;
    }
    // 400100 is the first boss's arena: open once its "defeated" flag 14000800 is set.
    static constexpr s32 AREAS[][2] = {{400000, 0}, {400002, 0}, {400010, 0}, {400101, 0},
                                       {400102, 0}, {400110, 0}, {400100, 14000800}};
    for (const auto& [area_id, rule] : AREAS) {
        s32 area = area_id;
        alignas(16) u8 row[0x40]{};
        reinterpret_cast<void (*)(u8*, s32*)>(s_game_base + AREA_PARAM_OFFSET)(row, &area);
        u8* data = *reinterpret_cast<u8**>(row + 8);
        // Every row in this table has 20.0 at +8; anything else is not the row we expect.
        if (data == nullptr || *reinterpret_cast<const s32*>(data + 4) != -1 ||
            *reinterpret_cast<const float*>(data + 8) != 20.0f) {
            continue;
        }
        const bool ok = Write(reinterpret_cast<u64>(data + 4), &rule, sizeof(rule));
        LOG_INFO(shadNet, "DS3 firelink: area {} opened={}", area, ok);
    }
}

// Summoning across maps crashes the guest, so the guest first warps to a lit bonfire in the host's
// map with the game's script function, then places the sign there.
static constexpr u64 WARP_OFFSET = 0xb01570; // WarpNextStage_Bonfire(unused, bonfire entity, -1)
static constexpr u64 FLAG_MAN_OFFSET = 0x4aa36d0;
static constexpr u64 FIND_FLAG_OFFSET = 0xb62bb0; // (flag manager, flag, 0) -> bits of its group
static constexpr u64 WARP_TIMEOUT = 120000000;
static constexpr u64 SETTLE_TIME = 3000000; // the character gets up at the bonfire first
static constexpr s32 BONFIRES[][3] = { // entity, lit flag, area (BonfireWarpParam)
    {3001950, 13000009, 300001}, {3001951, 13000001, 300022}, {3001952, 13000002, 300004}, {3001954, 13000004, 300004}, {3001955, 13000005, 300001}, {3001958, 13000008, 0}, {3001959, 13000003, 0}, {3001960, 13000000, 0}, {3011950, 13010000, 301000}, {3011951, 13010001, 301001}, {3011952, 13010002, 301000}, {3101950, 13100000, 310000}, {3101951, 13100001, 310001}, {3101952, 13100002, 310002}, {3101953, 13100003, 310001}, {3101954, 13100004, 310000}, {3201950, 13200000, 320001}, {3201951, 13200001, 320013}, {3201952, 13200002, 320013}, {3201953, 13200003, 320010}, {3301950, 13300000, 330001}, {3301951, 13300001, 330013}, {3301952, 13300002, 330001}, {3301953, 13300003, 330011}, {3301954, 13300004, 330011}, {3301955, 13300005, 330015}, {3301956, 13300006, 0}, {3301957, 13300007, 330001}, {3301958, 13300008, 330014}, {3411950, 13410000, 341002}, {3411951, 13410001, 341000}, {3501950, 13500000, 350001}, {3501951, 13500001, 350005}, {3501952, 13500002, 0}, {3501953, 13500003, 0}, {3701950, 13700000, 370001}, {3701951, 13700001, 370005}, {3701952, 13700002, 370012}, {3701953, 13700003, 370012}, {3701954, 13700004, 370001}, {3701955, 13700005, 0}, {3701956, 13700006, 370010}, {3701957, 13700007, 0}, {3701958, 13700008, 0}, {3801950, 13800000, 380002}, {3801951, 13800001, 380012}, {3801952, 13800002, 380015}, {3801953, 13800003, 380015}, {3801954, 13800004, 380012}, {3801956, 13800006, 380002}, {3901950, 13900000, 390000}, {3901951, 13900001, 390004}, {3901952, 13900002, 390003}, {4001950, 14000000, 0}, {4001951, 14000001, 0}, {4001952, 14000002, 0}, {4001953, 14000003, 400001}, {4001954, 14000004, 400001}, {4101950, 14100000, 0}, {4101951, 14100001, 410001}, {4101952, 14100002, 410001}, {4501950, 14500000, 450005}, {4501951, 14500001, 450001}, {4501952, 14500002, 450001}, {4501953, 14500003, 450002}, {4501954, 14500004, 450003}, {4501955, 14500005, 450005}, {4501956, 14500006, 450011}, {4501957, 14500007, 450011}, {5001950, 15000000, 500003}, {5001951, 15000001, 500001}, {5001952, 15000002, 500002}, {5001953, 15000003, 500003}, {5101950, 15100000, 510005}, {5101951, 15100001, 510011}, {5101952, 15100002, 510001}, {5101953, 15100003, 510002}, {5101954, 15100004, 510003}, {5101955, 15100005, 510004}, {5111950, 15110000, 511001}, {5111951, 15110001, 511001}};
static bool s_guest_warp = false;
static std::atomic<u32> s_here_map{0};
static std::atomic<s32> s_here_area{0};
static std::atomic<s32> s_here_version{0};
static std::atomic<u32> s_travel_map{0}; // written before s_travel_requested
static std::atomic<s32> s_travel_area{0};
static std::atomic<s32> s_travel_version{0};
static std::atomic<bool> s_travel_requested{false};
static u64 s_warp_started = 0; // game thread only, 0 when not travelling
static u64 s_arrived = 0;
static s32 s_home_bonfire = -1;
static bool s_following = false; // this warp follows the host without leaving the session

static bool IsFlagSet(s32 flag) {
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    if (manager == nullptr || manager[0x228] == 0) {
        return false;
    }
    u32** group = reinterpret_cast<u32** (*)(u8*, s32, s32)>(s_game_base + FIND_FLAG_OFFSET)(
        manager, flag, 0);
    const u32 bit = flag % 1000;
    return group != nullptr && *group != nullptr && ((*group)[bit / 32] >> (31 - bit % 32) & 1);
}

static bool UpdateHere() {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    const u8* maps = *reinterpret_cast<u8**>(s_game_base + MAP_LIST_OFFSET);
    const s32 index = maps ? *reinterpret_cast<const s32*>(maps + 0x20) : -1;
    const u8* list = maps ? *reinterpret_cast<u8* const*>(maps + 0x10) : nullptr;
    if (player == nullptr || list == nullptr || index < 0 ||
        index >= *reinterpret_cast<const s32*>(list + 0x18)) {
        return false;
    }
    const u8* entries = *reinterpret_cast<u8* const*>(list + 0x20);
    s_here_map = *reinterpret_cast<const u32*>(entries + index * 0x70 + 0x8);
    s_here_area = *reinterpret_cast<const s32*>(player + 0x135c);
    s_here_version = *reinterpret_cast<const s32*>(entries + index * 0x70 + 0x64);
    return true;
}

// Some maps have several versions (Firelink Shrine and the dark one share a map). Selects the host's
// version the way the script command "Set Map Ceremony" does.
static bool SetMapVersion(u32 map, s32 version) {
    static constexpr u64 APPLY_VERSION_OFFSET = 0xcfbdd0; // (map entry)
    static constexpr u8 PROLOGUE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57};
    const s32 base = (map >> 24) * 1000000 + (map >> 16 & 0xff) * 10000;
    const u8* maps = *reinterpret_cast<u8**>(s_game_base + MAP_LIST_OFFSET);
    const u8* list = maps ? *reinterpret_cast<u8* const*>(maps + 0x10) : nullptr;
    if (list == nullptr || version < base || version >= base + 10000 ||
        std::memcmp(reinterpret_cast<void*>(s_game_base + APPLY_VERSION_OFFSET), PROLOGUE,
                    sizeof(PROLOGUE)) != 0) {
        return false;
    }
    u8* entries = *reinterpret_cast<u8* const*>(list + 0x20);
    for (s32 i = 0; i < *reinterpret_cast<const s32*>(list + 0x18); i++) {
        u8* entry = entries + i * 0x70;
        if (*reinterpret_cast<u32*>(entry + 0x8) == map) {
            LOG_INFO(shadNet, "DS3 travel: map version {} -> {}",
                     *reinterpret_cast<s32*>(entry + 0x64), version);
            *reinterpret_cast<s32*>(entry + 0x64) = version;
            reinterpret_cast<void (*)(u8*)>(s_game_base + APPLY_VERSION_OFFSET)(entry);
            return true;
        }
    }
    return false;
}

// The host asks the server for signs every 30 s, the longest wait when joining. The interval is at
// +0x18 of the single NetworkParam row; only the loaded table changes.
static bool s_fast_join = false;

static void SpeedUpSigns() {
    static constexpr float ROW[] = {0.05f, 1.0f, 45.0f, 0.0f, 1.0f, 1.1f, 30.0f, 60.0f};
    static constexpr float INTERVAL = 2.0f;
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    const u8* params = *reinterpret_cast<u8**>(s_game_base + PARAM_REPOSITORY_OFFSET);
    if (!s_fast_join || now < next || params == nullptr) {
        return;
    }
    next = now + 5000000;
    for (u64 slot = 0x70; slot <= 0x1b28; slot += 0x48) {
        const u8* p = *reinterpret_cast<u8* const*>(params + slot + 8);
        if (*reinterpret_cast<const s32*>(params + slot) != 1 || p == nullptr ||
            (p = *reinterpret_cast<u8* const*>(p + 0x70)) == nullptr ||
            (p = *reinterpret_cast<u8* const*>(p + 0x70)) == nullptr ||
            *reinterpret_cast<const u16*>(p + 0xa) != 1) {
            continue;
        }
        for (u64 at = 0x30; at <= 0xa0; at += 4) {
            if (std::memcmp(p + at, ROW, sizeof(ROW)) == 0) {
                const bool ok = Write(reinterpret_cast<u64>(p + at + 0x18), &INTERVAL,
                                      sizeof(INTERVAL));
                LOG_INFO(shadNet, "DS3 signs: asking every {} s, set={}", INTERVAL, ok);
                s_fast_join = false;
                return;
            }
        }
    }
}

static bool HasLitBonfire(u32 wanted) {
    for (const auto& [entity, flag, area] : BONFIRES) {
        const u32 map = (entity / 100000) << 24 | (entity / 10000 % 10) << 16;
        if (map == wanted && IsFlagSet(flag)) {
            return true;
        }
    }
    return false;
}

// A guest may follow into an area their own world has not reached. Once the co-op is over, bring them
// back to their own last bonfire instead of leaving them there.
static u32 s_new_area = 0; // map we only came to for a friend, 0 = none; game thread
static s32 s_own_home = 0;  // our last bonfire before that, 0 = not known

static void ReturnFromNewArea(s32 home) {
    static constexpr u32 FIRELINK_MAP = 0x28000000;
    static constexpr s32 FIRELINK = 4001950, FIRELINK_VERSION = 40000000;
    static constexpr u64 SETTLE = 3000000;
    static u64 since = 0;
    const u64 now = sceKernelGetProcessTime();
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    bool rejoining;
    {
        std::scoped_lock lk{s_world_mutex};
        rejoining = !s_joining.empty() && now < s_joining_until;
    }
    if (s_new_area == 0 || player == nullptr || rejoining || s_invited_style ||
        s_travel_requested || !IsLocalPlayerAlone(player)) {
        since = 0;
        return;
    }
    if (s_here_map != s_new_area || HasLitBonfire(s_new_area)) {
        s_new_area = 0; // left already, or lit a bonfire here
        s_own_home = 0;
        return;
    }
    if (since == 0) {
        since = now;
    }
    if (now - since < (s_home_cover ? 500000 : SETTLE)) {
        return;
    }
    since = 0;
    s_new_area = 0;
    home = s_own_home > 1000 ? s_own_home : home;
    s_own_home = 0;
    const s32 bonfire = home > 1000 ? home - 1000 : FIRELINK;
    if (bonfire / 10000 == 400) { // the map list may still hold the other version
        const bool dark = bonfire == 4001953 || bonfire == 4001954;
        SetMapVersion(FIRELINK_MAP, dark ? FIRELINK_VERSION + 10 : FIRELINK_VERSION);
    }
    LOG_INFO(shadNet, "DS3 travel: leaving a new area, back to bonfire {}", bonfire);
    reinterpret_cast<void (*)(u64, s32, s32)>(s_game_base + WARP_OFFSET)(0, bonfire, -1);
}

// The game's own scripts switch the Firelink map to its dark version whenever the player is elsewhere
// (common event 231, for the way in through the King's Garden). Every way home has to undo that.
static s32 MapVersion(u32 map);
static bool InSession();
static constexpr u32 SHRINE_MAP = 0x28000000, KINGS_GARDEN = 0x1e010000;
static constexpr s32 SHRINE_NORMAL = 40000000, SHRINE_DARK = 40000010;

static s32 OwnBonfire() {
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    return data ? *reinterpret_cast<const s32*>(data + 0xacc) - 1000 : 0;
}

// Before a load that leads home from another map.
static void UseOwnFirelink() {
    const s32 bonfire = OwnBonfire();
    if (s_here_map == SHRINE_MAP || bonfire / 10000 != 400) {
        return;
    }
    const s32 version = bonfire == 4001953 || bonfire == 4001954 ? SHRINE_DARK : SHRINE_NORMAL;
    if (MapVersion(SHRINE_MAP) != version) {
        LOG_INFO(shadNet, "DS3 travel: own Firelink version {} for bonfire {}", version, bonfire);
        SetMapVersion(SHRINE_MAP, version);
    }
}

static void UpdateFirelink() {
    static constexpr u64 INTERVAL = 1000000, SETTLE = 6000000, AGAIN = 60000000;
    static constexpr s32 OCEIROS_BEATEN = 13010800; // nobody gets into the dark one before that
    static u64 next = 0, since = 0;
    const u64 now = sceKernelGetProcessTime();
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    if (!s_guest_warp || now < next || data == nullptr || player == nullptr || s_warp_started != 0 ||
        s_here_map == 0) {
        return;
    }
    next = now + INTERVAL;
    if (IsGuest()) { // the session may end at any time; +0xa98 is the map we go home to
        since = 0;
        if (*reinterpret_cast<const u32*>(data + 0xa98) == SHRINE_MAP && s_here_map != KINGS_GARDEN) {
            UseOwnFirelink();
        }
        return;
    }
    const s32 bonfire = OwnBonfire();
    if (InSession() || !IsLocalPlayerAlone(player) || s_here_map != SHRINE_MAP ||
        s_here_version != SHRINE_DARK || bonfire / 10000 != 400 || bonfire == 4001953 ||
        bonfire == 4001954 || IsFlagSet(OCEIROS_BEATEN)) {
        since = 0;
        return;
    }
    since = since != 0 ? since : now;
    if (now - since < SETTLE) {
        return;
    }
    since = 0;
    next = now + AGAIN;
    LOG_WARNING(shadNet, "DS3 travel: in the dark Firelink by mistake, back to bonfire {}", bonfire);
    if (SetMapVersion(SHRINE_MAP, SHRINE_NORMAL)) {
        reinterpret_cast<void (*)(u64, s32, s32)>(s_game_base + WARP_OFFSET)(0, bonfire, -1);
    }
}

static void UpdateTravel() {
    const bool ready = UpdateHere();
    const u64 now = sceKernelGetProcessTime();
    u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    if (data == nullptr) {
        return;
    }
    s32* home = reinterpret_cast<s32*>(data + 0xacc); // respawn bonfire
    if (s_warp_started != 0) {
        if (now - s_warp_started > WARP_TIMEOUT) {
            s_warp_started = 0;
            LOG_NOTIFICATION(shadNet, "Travelling to your friend took too long");
            return;
        }
        if (!ready || s_here_map != s_travel_map) {
            s_arrived = 0;
            return;
        }
        if (s_arrived == 0) {
            s_arrived = now;
        }
        if (now - s_arrived < SETTLE_TIME) {
            return;
        }
        LOG_INFO(shadNet, "DS3 travel: arrived, home bonfire was {} is {}", s_home_bonfire, *home);
        if (s_new_area != 0 && s_own_home > 1000) {
            s_home_bonfire = s_own_home;
        }
        if (*home != s_home_bonfire) {
            *home = s_home_bonfire;
        }
        if (const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
            IsLocalPlayerAlone(*reinterpret_cast<u8* const*>(world + 0x80)) && !HasLitBonfire(s_here_map)) {
            if (s_new_area == 0) { // not when we go from one new area to the next
                s_own_home = s_home_bonfire;
            }
            s_new_area = s_here_map; // these are our own world's flags
            LOG_INFO(shadNet, "DS3 travel: this area is new to us");
        }
        s_warp_started = 0;
        s_place_requested = !std::exchange(s_following, false); // following: still connected, no sign
        return;
    }
    if (ready) {
        ReturnFromNewArea(*home);
    }
    if (!ready || !s_travel_requested.exchange(false)) {
        return;
    }
    if (s_here_map == s_travel_map) {
        s_cover_wanted = true;
        s_place_requested = true;
        return;
    }
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    s32 target = 0;
    for (const auto& [entity, flag, area] : BONFIRES) {
        const u32 map = (entity / 100000) << 24 | (entity / 10000 % 10) << 16;
        if (map == s_travel_map && (target == 0 || area == s_travel_area) && IsFlagSet(flag)) {
            target = entity;
        }
    }
    bool in_area = false; // no lit bonfire of our own: any in the friend's area, else in the map
    for (u64 i = 0; !HasLitBonfire(s_travel_map) && i < std::size(BONFIRES) && !in_area; i++) {
        const auto& [entity, flag, area] = BONFIRES[i];
        const u32 map = (entity / 100000) << 24 | (entity / 10000 % 10) << 16;
        if (map == s_travel_map && (target == 0 || area == s_travel_area)) {
            target = entity;
            in_area = area == s_travel_area;
        }
    }
    LOG_INFO(shadNet, "DS3 travel: from {:#x} to {:#x} area {} bonfire {}", s_here_map.load(),
             s_travel_map.load(), s_travel_area.load(), target);
    if (!s_guest_warp || !IsLocalPlayerAlone(*reinterpret_cast<u8* const*>(world + 0x80))) {
        LOG_NOTIFICATION(shadNet, "Go to your friend's area first");
        return;
    }
    if (target == 0) {
        LOG_NOTIFICATION(shadNet, "There is no bonfire in your friend's area");
        return;
    }
    static constexpr u8 PROLOGUE[] = {0x55, 0x48, 0x89, 0xe5};
    if (std::memcmp(reinterpret_cast<void*>(s_game_base + WARP_OFFSET), PROLOGUE, 4) != 0) {
        LOG_ERROR(shadNet, "DS3 travel: unexpected game data, not warping");
        return;
    }
    if (!SetMapVersion(s_travel_map, s_travel_version)) {
        LOG_ERROR(shadNet, "DS3 travel: map version {} not usable", s_travel_version.load());
        LOG_NOTIFICATION(shadNet, "Go to your friend's area first");
        return;
    }
    s_home_bonfire = *home;
    s_arrived = 0;
    s_warp_started = now;
    s_cover_wanted = true;
    LOG_NOTIFICATION(shadNet, "Travelling to your friend");
    reinterpret_cast<void (*)(u64, s32, s32)>(s_game_base + WARP_OFFSET)(0, target, -1);
}

// In co-op a player's stats are multiplied by curve(host) / curve(own), using CalcCorrectGraph
// 300-304. Flat curves make that 1. Only the loaded table changes, and only in the world; bosses
// scale through MultiPlayCorrectionParam instead.
static bool s_flat_scaling = false;
static bool s_bonfire_coop = false; // bonfire scripts without the co-op checks

static void FlattenScaling() {
    static constexpr u64 CURVE_OFFSET = 0x17392e0; // (result, curve id)
    static constexpr float LEVELS[] = {1.0f, 76.0f, 220.0f, 350.0f, 999.0f};
    static constexpr float FLAT[] = {1.0f, 1.0f, 1.0f, 1.0f, 1.0f};
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    if (!s_flat_scaling || world == nullptr ||
        *reinterpret_cast<u8* const*>(world + 0x80) == nullptr) {
        return;
    }
    s_flat_scaling = false; // once per start
    for (s32 id = 300; id <= 304; id++) {
        alignas(16) u8 row[0x40]{};
        reinterpret_cast<void (*)(u8*, s32)>(s_game_base + CURVE_OFFSET)(row, id);
        u8* data = *reinterpret_cast<u8**>(row + 8);
        const bool known = data != nullptr && std::memcmp(data, LEVELS, sizeof(LEVELS)) == 0;
        const bool ok = known && Write(reinterpret_cast<u64>(data + 0x14), FLAT, sizeof(FLAT));
        LOG_INFO(shadNet, "DS3 scaling: curve {} known={} flat={}", id, known, ok);
    }
}

// Invited friends are "players": no phantom look and player wording. Someone summoned with a
// soapstone stays a normal phantom. Both are changed in memory and put back after the session.
static bool s_split_join = false;

static bool s_hide_join = false; // setting "hide_join": no visible summon sign and no join messages

static void SetInvitedLook(bool plain) {
    static constexpr u64 ROLE_OFFSET = 0x1745ae0; // (result, role id)
    static constexpr u8 ROLE_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x49,
                                       0x89, 0xfe, 0x48, 0x89, 0xf3, 0x45, 0x31, 0xc9};
    static constexpr s32 ROLES[] = {1,     10001, 20001, 30001, 40001,
                                    50001, 60001, 70001, 80001, 90001};
    static constexpr u64 LOOKS[] = {0x04, 0x4c, 0x50, 0x54, 0x68};
    // 0x68 differs from the host only for guests; row 74 is a grey, half see-through look.
    static constexpr s32 NPC_LOOK = 74;
    static constexpr u64 NPC_LOOK_FIELD = 0x68;
    static constexpr s32 FIRST_LOOK = 80, LAST_LOOK = 92, NONE = -1;
    static s32 saved[std::size(ROLES)][std::size(LOOKS)]{}; // 0: not changed
    static constexpr u64 SIGNS[] = {0x30, 0x34}; // effect of a sign for others and for its owner
    static constexpr s32 NO_EFFECT = 0;
    static s32 saved_signs[std::size(ROLES)][std::size(SIGNS)]{};
    if (std::memcmp(reinterpret_cast<void*>(s_game_base + ROLE_OFFSET), ROLE_CODE,
                    sizeof(ROLE_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 look: unexpected game data, phantom look kept");
        return;
    }
    s32 changed = 0;
    for (u64 r = 0; r < std::size(ROLES); r++) {
        alignas(16) u8 row[0x40]{};
        s32 id = ROLES[r];
        reinterpret_cast<void (*)(u8*, s32*)>(s_game_base + ROLE_OFFSET)(row, &id);
        u8* data = *reinterpret_cast<u8**>(row + 8);
        for (u64 l = 0; data != nullptr && l < std::size(LOOKS); l++) {
            const s32 value = *reinterpret_cast<const s32*>(data + LOOKS[l]);
            const u64 address = reinterpret_cast<u64>(data + LOOKS[l]);
            const bool guest_look = LOOKS[l] == NPC_LOOK_FIELD ? value == NPC_LOOK
                                                              : value >= FIRST_LOOK && value <= LAST_LOOK;
            if (plain && guest_look) {
                saved[r][l] = value;
                changed += Write(address, &NONE, sizeof(NONE));
            } else if (!plain && value == NONE && saved[r][l] != 0) {
                changed += Write(address, &saved[r][l], sizeof(s32));
            }
        }
        for (u64 s = 0; data != nullptr && s < std::size(SIGNS); s++) {
            const s32 value = *reinterpret_cast<const s32*>(data + SIGNS[s]);
            const u64 address = reinterpret_cast<u64>(data + SIGNS[s]);
            if (plain && s_hide_join && value > NO_EFFECT) {
                saved_signs[r][s] = value;
                changed += Write(address, &NO_EFFECT, sizeof(NO_EFFECT));
            } else if (!plain && value == NO_EFFECT && saved_signs[r][s] != 0) {
                changed += Write(address, &saved_signs[r][s], sizeof(s32));
            }
        }
    }
    LOG_INFO(shadNet, "DS3 look: invited={} looks changed={}", plain, changed);
}

static bool s_coop_respawn = false;

// Characters of the host's world look grey and see-through to a guest. The game asks each character
// for a row of PhantomParam (-1: normal look); 74 to 76 are the see-through ones.
static constexpr u64 LOOK_OFFSET = 0x1018630; // (character), everyone except players
static constexpr u64 LOOK_SLOTS[] = {0x47d7a20, 0x47d8760, 0x47d8ff0};

static s32 OnCharacterLook(u8* chr) {
    static constexpr s32 FIRST = 74, LAST = 76, NORMAL = -1;
    const s32 row = reinterpret_cast<s32 (*)(u8*)>(s_game_base + LOOK_OFFSET)(chr);
    const bool guest = s_coop_respawn && IsGuest();
    static std::atomic<bool> seen[256]{};
    if (row >= -1 && row < 127 && !seen[row + 1 + guest * 128].exchange(true)) {
        LOG_INFO(shadNet, "DS3 look: character row={} guest={} type={} own={} effect={}", row, guest,
                 *reinterpret_cast<const s32*>(chr + 0x70), *reinterpret_cast<const s32*>(chr + 0x1870),
                 *reinterpret_cast<const s32*>(chr + 0x12f8));
    }
    return guest && row >= FIRST && row <= LAST ? NORMAL : row;
}

static void HookCharacterLook() {
    const u64 original = s_game_base + LOOK_OFFSET;
    const u64 hook = reinterpret_cast<u64>(&OnCharacterLook);
    bool ok = true;
    for (const u64 slot : LOOK_SLOTS) {
        ok = ok && *reinterpret_cast<const u64*>(s_game_base + slot) == original &&
             Write(s_game_base + slot, &hook, sizeof(hook));
    }
    LOG_INFO(shadNet, "DS3 look: character look hook={}", ok);
}

static void SetInvitedText(bool players) {
    struct Text {
        u32 category;
        s32 id;
    };
    static constexpr Text TEXTS[] = {
        {30, 2300000}, {30, 2300001}, {30, 2300003}, {30, 2301000}, {30, 2301001},
        {30, 2301002}, {30, 2301003}, {30, 2301100}, {30, 2301101}, {30, 2301102},
        {30, 2301105}, {30, 2301304}, {30, 2301308}, {30, 2302000}, {30, 2302001},
        {30, 2302003}, {30, 2311000}, {30, 2311001}, {30, 2311003}, {30, 2311409},
        {30, 2311410}, {30, 2311412}, {30, 2490000}, {30, 2490001}, {30, 2490003},
        {30, 2600000}, {30, 2600001}, {30, 2600003}, {30, 2601000}, {30, 2601001},
        {30, 2601003}, {30, 2601100}, {30, 2601101}, {30, 2601105}, {30, 2602000},
        {30, 2602001}, {30, 2602003}, {30, 2620000}, {30, 2620001}, {30, 2620003},
        {30, 2622000}, {30, 2622001}, {30, 2622003}, {30, 2630000}, {30, 2630001},
        {30, 2630003}, {30, 2632000}, {30, 2632001}, {30, 2632003}, {30, 2640000},
        {30, 2640001}, {30, 2640003}, {30, 2642000}, {30, 2642001}, {30, 2642003},
        {30, 20000425}, {30, 20000435}, {70, 141000}, {78, 18100}, {78, 18101}, {200, 331100},
        {200, 331101}, {200, 331147}, {200, 502000}, {204, 502000}, {204, 502001},
        {271, 2301314},
    };
    // New texts are never longer than the old ones, so they fit in place.
    static constexpr std::u16string_view RULES[][2] = {
        {u"Phantom <?joinName?> summoned",
         u"Player <?joinName?> joined"},
        {u"Phantom <?deadName?> has died",
         u"Player <?deadName?> died"},
        {u"Phantom <?leaveName?> has returned home",
         u"Player <?leaveName?> has returned home"},
        {u"Phantom <?leaveName?> has returned home.",
         u"Player <?leaveName?> has returned home."},
        {u"Phantom <?leaveName?> was sent home",
         u"Player <?leaveName?> was sent home"},
        {u"Phantom <?leaveName?> has been sent home",
         u"Player <?leaveName?> has been sent home"},
        {u"Summoning phantom...",
         u"Player joining..."},
        {u"Summoning another phantom...",
         u"Another player joining..."},
        {u"You are being summoned to another world...",
         u"Joining another player..."},
        {u"Being summoned to another world as phantom...",
         u"Joining another player..."},
        {u"Summoned to the world of Host of Embers <?hostName?>",
         u"Joined the world of <?hostName?>"},
        {u"Send Phantom home",
         u"Send player home"},
        {u"Send phantom home",
         u"Send player home"},
        {u"Send this phantom home?",
         u"Send this player home?"},
        {u"Return this phantom to their world?",
         u"Return this player to their world?"},
        {u"No phantom to send home",
         u"No player to send home"},
        {u"There is no phantom to send home.",
         u"There is no player to send home."},
        {u"Unable to summon phantom",
         u"Player unable to join"},
        {u"Host of Embers",
         u"Host"},
        {u"Summoner",
         u"Host"},
        {u"Phantom",
         u"Player"},
    };
    static std::u16string saved[std::size(TEXTS)];
    void* messages = *reinterpret_cast<void**>(s_game_base + 0x4aec408);
    if (messages == nullptr) {
        return;
    }
    const auto lookup = reinterpret_cast<const char16_t* (*)(void*, u32, u32, s32)>(
        s_game_base + 0x470950);
    s32 changed = 0;
    for (u64 i = 0; i < std::size(TEXTS); i++) {
        const char16_t* text = lookup(messages, 0, TEXTS[i].category, TEXTS[i].id);
        if (text == nullptr) {
            continue;
        }
        const std::u16string now = text;
        for (const auto& [phantom, wording] : RULES) {
            const bool joining = phantom.starts_with(u"Summoning ") || phantom.ends_with(u" summoned") ||
                                 phantom.starts_with(u"You are being summoned") ||
                                 phantom.starts_with(u"Being summoned") ||
                                 phantom.starts_with(u"Summoned to the world");
            const std::u16string_view player = s_hide_join && joining ? u"" : wording;
            if (players && now == phantom) {
                std::u16string fresh(player);
                fresh.resize(phantom.size()); // zero filled
                saved[i] = now;
                changed += Write(reinterpret_cast<u64>(text), fresh.data(), fresh.size() * 2);
                break;
            }
            if (!players && now == player && saved[i] == phantom) {
                changed += Write(reinterpret_cast<u64>(text), phantom.data(), phantom.size() * 2);
                break;
            }
        }
    }
    LOG_INFO(shadNet, "DS3 look: invited={} texts changed={}", players, changed);
}

static void SetCoopRules(bool invited);

// The join texts are emptied above, but the game still shows their box. The last step of its
// message function gets a text pointer at +0x8, or without one a string at +0x18.
static u64 OnEventMessage(const u8* message) {
    static constexpr u64 SHOW_MESSAGE_OFFSET = 0x1447530;
    static constexpr u64 INLINE_CHARS = 8;
    const char16_t* text = *reinterpret_cast<const char16_t* const*>(message + 0x8);
    if (text == nullptr) {
        text = *reinterpret_cast<const u64*>(message + 0x30) < INLINE_CHARS
                   ? reinterpret_cast<const char16_t*>(message + 0x18)
                   : *reinterpret_cast<const char16_t* const*>(message + 0x18);
    }
    if (text == nullptr || *text == u'\0') {
        LOG_INFO(shadNet, "DS3 look: message without text not shown");
        return 0;
    }
    return reinterpret_cast<u64 (*)(const u8*)>(s_game_base + SHOW_MESSAGE_OFFSET)(message);
}

static void HookEventMessage() {
    static constexpr u64 CALL_OFFSET = 0xaef263;
    static constexpr u64 STUB_OFFSET = 0xfcb0f0; // after the mist follow stub
    static constexpr u8 CALL_CODE[] = {0xe8, 0xc8, 0x82, 0x95, 0x00};
    if (std::memcmp(reinterpret_cast<void*>(s_game_base + CALL_OFFSET), CALL_CODE, sizeof(CALL_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 look: unexpected game data, empty message boxes stay");
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnEventMessage);
    std::memcpy(jump + 6, &target, sizeof(target));
    u8 code[5] = {0xe8};
    const s32 distance = static_cast<s32>(STUB_OFFSET - CALL_OFFSET - sizeof(code));
    std::memcpy(code + 1, &distance, sizeof(distance));
    const bool ok = Write(s_game_base + STUB_OFFSET, jump, sizeof(jump)) &&
                    Write(s_game_base + CALL_OFFSET, code, sizeof(code));
    LOG_INFO(shadNet, "DS3 look: message hook={}", ok);
}

// The game asks which sign the player stands on. Signs that only carry an invite answer "none";
// a real soapstone sign clears s_invited_style and still works.
static u64 OnFindTouchedSign(u64 manager) {
    static constexpr u64 FIND_SIGN_OFFSET = 0xfd25d0;
    bool invited = s_invited_style;
    if (!invited) {
        std::scoped_lock lk{s_invited_mutex};
        invited = !s_invited.empty();
    }
    const u64 sign = reinterpret_cast<u64 (*)(u64)>(s_game_base + FIND_SIGN_OFFSET)(manager);
    static bool last_found = false, last_invited = false;
    if ((sign != 0) != last_found || (sign != 0 && invited != last_invited)) {
        last_found = sign != 0;
        last_invited = invited;
        LOG_INFO(shadNet, "DS3 look: sign under the player={} hidden={}", last_found, invited);
    }
    return invited ? 0 : sign;
}

static void HookTouchedSign() {
    static constexpr u64 CALL_OFFSET = 0xae9bb6;
    static constexpr u64 STUB_OFFSET = 0xfcb100; // after the message stub
    static constexpr u8 CALL_CODE[] = {0xe8, 0x15, 0x8a, 0x4e, 0x00};
    if (std::memcmp(reinterpret_cast<void*>(s_game_base + CALL_OFFSET), CALL_CODE, sizeof(CALL_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 look: unexpected game data, hidden signs can be touched");
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnFindTouchedSign);
    std::memcpy(jump + 6, &target, sizeof(target));
    u8 code[5] = {0xe8};
    const s32 distance = static_cast<s32>(STUB_OFFSET - CALL_OFFSET - sizeof(code));
    std::memcpy(code + 1, &distance, sizeof(distance));
    const bool ok = Write(s_game_base + STUB_OFFSET, jump, sizeof(jump)) &&
                    Write(s_game_base + CALL_OFFSET, code, sizeof(code));
    LOG_INFO(shadNet, "DS3 look: touched sign hook={}", ok);
}

// Moves the area of an ActionButtonParam row far below the ground, where nobody reaches it, or back.
static bool MoveButton(s32 button, float normal, bool away) {
    static constexpr u64 HEIGHT = 0x20;
    static constexpr float UNREACHABLE = -1000.0f;
    alignas(16) u8 row[0x40]{};
    reinterpret_cast<void (*)(u8*, s32)>(s_game_base + 0x17371b0)(row, button);
    u8* data = *reinterpret_cast<u8**>(row + 0x10); // this lookup has the row id at +0x8
    const float from = away ? normal : UNREACHABLE, to = away ? UNREACHABLE : normal;
    return data != nullptr && *reinterpret_cast<const float*>(data + HEIGHT) == from &&
           Write(reinterpret_cast<u64>(data + HEIGHT), &to, sizeof(to));
}

// "Check your summon sign", shown to a joining player standing on their own invisible sign.
static void HideOwnSign(bool hide) {
    static constexpr s32 CHECK_OWN_SIGN = 2010;
    if (s_hide_join) {
        const bool ok = MoveButton(CHECK_OWN_SIGN, -1.0f, hide);
        LOG_INFO(shadNet, "DS3 look: own sign prompt hidden={} written={}", hide, ok);
    }
}

static std::atomic<bool> s_new_invite{false};
static std::atomic<u64> s_trip_until{0}; // a trip without leaving the session is under way until then
static std::vector<std::string> s_guests; // game thread: who joined this session

static void UpdateInvitedStyle() {
    static constexpr u64 JOIN_WAIT = 300000000; // an accepted invite that never became a session
    static constexpr u64 LEAVE_WAIT = 10000000; // keeps the wording for "has returned home"
    static bool applied = false, joined = false;
    static u64 since = 0;
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    if (!s_split_join || session == nullptr) {
        return;
    }
    const u64 now = sceKernelGetProcessTime();
    const bool together = *reinterpret_cast<const s32*>(session + 0x1c) > 1;
    if (s_new_invite.exchange(false) && applied) {
        joined = false;
        since = now;
    }
    if (applied && now < s_trip_until) {
        since = now; // loading: nobody counts as present, but we stay together
    }
    if (s_invited_style && !applied) {
        applied = true;
        joined = false;
        since = now;
        SetInvitedLook(true);
        HideOwnSign(true);
        SetInvitedText(true);
        SetCoopRules(true);
    } else if (applied && together) {
        joined = true;
        since = now;
    } else if (applied && (!s_invited_style || now - since > (joined ? LEAVE_WAIT : JOIN_WAIT))) {
        applied = false;
        s_invited_style = false;
        s_guests.clear();
        SetInvitedLook(false);
        HideOwnSign(false);
        SetInvitedText(false);
        SetCoopRules(false);
    }
}

// Full strength as a guest. Password matching sets a flag that makes the game weaken stronger
// players (effect 9600); clearing it gives the behaviour of a session without a password. The
// Ember's +30% HP (effect 490) is given back as 499, the game's own version for guests.
static bool s_full_strength = false;

// DS3 lets a host summon two friends, or three with the Dried Finger (goods 385 gives effect 28).
// With three friends picked the host gets that effect by itself.
static void RoomForThree(u8* player, const u8* effects) {
    static constexpr s32 DRIED_FINGER = 28;
    static constexpr u64 ADD_OFFSET = 0x101b320, AGAIN = 10000000;
    static constexpr u8 CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                  0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    static u64 next = 0;
    static u32 tries = 0;
    const u64 now = sceKernelGetProcessTime();
    bool open;
    {
        std::scoped_lock lk{s_world_mutex};
        open = s_world != World::Closed;
    }
    if (!open || s_players.size() < 4 || now < next || tries >= 20) {
        return;
    }
    next = now + AGAIN;
    const u8* node = *reinterpret_cast<u8* const*>(effects + 0x8);
    for (u32 i = 0; i < 200 && node != nullptr; i++) {
        if (*reinterpret_cast<const s32*>(node + 0x60) == DRIED_FINGER) {
            tries = 0;
            return;
        }
        node = *reinterpret_cast<u8* const*>(node + 0x78);
    }
    const u64 add = s_game_base + ADD_OFFSET;
    if (std::memcmp(reinterpret_cast<void*>(add), CODE, sizeof(CODE)) != 0) {
        return;
    }
    tries++;
    alignas(16) u8 rates[0x20]{}; // same arguments as for the Ember bonus below
    std::memcpy(rates, reinterpret_cast<const void*>(s_game_base + 0x4040a90), 16);
    static constexpr float ONES[] = {1.0f, 1.0f, 1.0f};
    std::memcpy(rates + 16, ONES, sizeof(ONES));
    const __m128 where = _mm_loadu_ps(reinterpret_cast<const float*>(s_game_base + 0x4040aa0));
    const float time = *reinterpret_cast<const float*>(s_game_base + 0x408c5cc);
    using AddEffect = void (*)(u8*, s32, const u8*, u8*, s32, s32, __m128, __m128, float, u64, u64, u64);
    reinterpret_cast<AddEffect>(add)(player, DRIED_FINGER, rates, player, 0, 0, where, where, time, 0, 0, 0);
    LOG_INFO(shadNet, "DS3 co-op: room for a third friend, Dried Finger effect added");
}

static void KeepStrength() {
    static constexpr u64 ADD_EFFECT_OFFSET = 0x101b320;
    static constexpr u64 SESSION_MAN_OFFSET = 0x4aeb3c8;
    static constexpr u8 ADD_EFFECT_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                             0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    static constexpr u64 SETTLE = 3000000;
    static bool embered = false; // in the player's own world
    static u64 missing_since = 0;
    static std::string last;
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* net = *reinterpret_cast<u8**>(s_game_base + SESSION_MAN_OFFSET);
    u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    if (!s_full_strength || player == nullptr || session == nullptr || net == nullptr) {
        missing_since = 0;
        return;
    }
    const u8 weaken = data[0xc61];
    data[0xc61] = 0;
    const bool guest = *reinterpret_cast<const s32*>(net + 0x124) == 6 ||
                       *reinterpret_cast<const s32*>(session + 0xe4) != -1;
    const u8* effects = *reinterpret_cast<u8* const*>(player + 0xa68);
    const u8* modules = *reinterpret_cast<u8* const*>(player + 0x18c8);
    const u8* health = modules ? *reinterpret_cast<u8* const*>(modules + 0x18) : nullptr;
    if (effects == nullptr || health == nullptr) {
        return;
    }
    bool ember = false;
    std::string ids;
    const u8* node = *reinterpret_cast<u8* const*>(effects + 0x8);
    for (u32 i = 0; i < 200 && node != nullptr; i++) {
        const s32 id = *reinterpret_cast<const s32*>(node + 0x60);
        ember |= id == 490 || id == 499;
        ids += fmt::format(" {}", id);
        node = *reinterpret_cast<u8* const*>(node + 0x78);
    }
    const u64 now = sceKernelGetProcessTime();
    static u64 next_log = 0;
    if (now >= next_log) {
        next_log = now + 1000000;
        const std::string text =
            fmt::format("guest={} max_hp={} base_hp={} weaken={} effects={}", guest,
                        *reinterpret_cast<const s32*>(health + 0xdc),
                        *reinterpret_cast<const s32*>(health + 0xe0), weaken, ids);
        // effects come and go every second; only the numbers before them are worth a line
        if (const std::string numbers = text.substr(0, text.find(" effects=")); numbers != last) {
            last = numbers;
            LOG_INFO(shadNet, "DS3 strength: {}", text);
        }
    }
    if (!guest) {
        RoomForThree(player, effects);
        embered = ember;
        missing_since = 0;
        return;
    }
    if (!embered || ember) {
        missing_since = 0;
        return;
    }
    if (missing_since == 0) {
        missing_since = now;
    }
    if (now - missing_since < SETTLE) {
        return;
    }
    embered = false; // one try per join
    const u64 add = s_game_base + ADD_EFFECT_OFFSET;
    if (std::memcmp(reinterpret_cast<void*>(add), ADD_EFFECT_CODE, sizeof(ADD_EFFECT_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 strength: unexpected game data, Ember bonus not added");
        return;
    }
    // Same arguments as the game's own call at 0x1071a43.
    alignas(16) u8 rates[0x20]{};
    std::memcpy(rates, reinterpret_cast<const void*>(s_game_base + 0x4040a90), 16);
    static constexpr float ONES[] = {1.0f, 1.0f, 1.0f};
    std::memcpy(rates + 16, ONES, sizeof(ONES));
    const __m128 where = _mm_loadu_ps(reinterpret_cast<const float*>(s_game_base + 0x4040aa0));
    const float time = *reinterpret_cast<const float*>(s_game_base + 0x408c5cc);
    using AddEffect = void (*)(u8*, s32, const u8*, u8*, s32, s32, __m128, __m128, float, u64, u64,
                               u64);
    reinterpret_cast<AddEffect>(add)(player, 499, rates, player, 0, 0, where, where, time, 0, 0, 0);
    LOG_INFO(shadNet, "DS3 strength: Ember bonus given back");
}

// Solo test: respawn without a loading screen. Every death script ends by making the same reload
// request. Those requests come here: for a dead player who is alone the reload is skipped, the
// rest of the script step finishes, and the revive follows on the next frame.
static constexpr u64 RELOAD_OFFSET = 0xb6fa00;   // () -> 1
static constexpr u64 REVIVE_OFFSET = 0x1071bc0;  // (character)
static constexpr u64 SEND_CHR_OFFSET = 0xbf08c0; // (first, last, entity, message)
static constexpr u64 FULL_REVIVE_OFFSET = 0x1066810; // (character, animate, position, rotation)
static constexpr u64 CHR_LIST_OFFSET = 0x4aa72e0;
static constexpr u64 LUA_EVENT_OFFSET = 0x4a9f3d0;
static constexpr u64 PLAYER_DATA_OFFSET = 0x4aa7e38;
static constexpr u64 MENU_STATE_OFFSET = 0x4ae2c30;
static constexpr u64 MENU_MANAGER_OFFSET = 0x4aa7940;
static constexpr u64 FADE_OFFSET = 0x4ae7020; // SprjFade
static constexpr u64 REVIVE_CHECK = 8000000;
static constexpr u64 REVIVE_WATCH = 10000000;
static constexpr u64 DEAD_TOO_LONG = 25000000;
static u64 s_revived_at = 0; // game thread only, like the rest below
static s32 s_revive_bonfire = 0;
static float s_dead_spot[3];
static std::atomic<bool> s_reload_requested{false};

// What the death scripts change to prepare the reload.
struct DeathFlags {
    u8 events[2]{};  // events +0x63
    u8 request[6]{}; // game data +0xac4
    s32 point = 0;   // game data +0x14
    u8 step[2]{};    // game data +0xb1f and +0xae0
    u8 dead = 0;     // player data +0x80
    s32 role = 0;    // player data +0x9c
    s32 menu = 0;    // menu state +0x180
    u8 no_move = 0;  // character control +0x181, script function DisableMove
    u8 no_input = 0; // menu manager +0xa2a, set by the death script, cleared by the area-clear steps
    s32 phase = 0;   // event manager +0x10 -> +0x8; above 0 the script ignores another death
};
static DeathFlags s_alive_flags;
static DeathFlags s_dead_flags;

static bool CopyDeathFlags(DeathFlags& flags, bool restore) {
    const u8* lua = *reinterpret_cast<u8**>(s_game_base + LUA_EVENT_OFFSET);
    u8* events = lua ? *reinterpret_cast<u8* const*>(lua + 0x8) : nullptr;
    u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    const u8* menus = *reinterpret_cast<u8**>(s_game_base + MENU_STATE_OFFSET);
    u8* menu = menus ? *reinterpret_cast<u8* const*>(menus + 0x18) : nullptr;
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* chr = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
    u8* control = chr ? *reinterpret_cast<u8* const*>(chr + 0x50) : nullptr;
    if (events == nullptr || data == nullptr || own == nullptr || menu == nullptr ||
        control == nullptr) {
        return false;
    }
    const auto copy = [restore](void* game, void* saved, u64 size) {
        std::memcpy(restore ? game : saved, restore ? saved : game, size);
    };
    copy(events + 0x63, flags.events, sizeof(flags.events));
    copy(data + 0xac4, flags.request, sizeof(flags.request));
    copy(data + 0x14, &flags.point, sizeof(flags.point));
    copy(own + 0x80, &flags.dead, sizeof(flags.dead));
    copy(own + 0x9c, &flags.role, sizeof(flags.role));
    copy(data + 0xb1f, &flags.step[0], 1);
    copy(data + 0xae0, &flags.step[1], 1);
    copy(menu + 0x180, &flags.menu, sizeof(flags.menu));
    copy(control + 0x181, &flags.no_move, sizeof(flags.no_move));
    if (u8* manager = *reinterpret_cast<u8**>(s_game_base + MENU_MANAGER_OFFSET)) {
        copy(manager + 0xa2a, &flags.no_input, sizeof(flags.no_input));
    }
    const u8* script = *reinterpret_cast<u8**>(s_game_base + EVENT_MAN_OFFSET);
    if (u8* death = script ? *reinterpret_cast<u8* const*>(script + 0x10) : nullptr) {
        copy(death + 0x8, &flags.phase, sizeof(flags.phase));
    }
    return true;
}

// The death scripts start screen fades that only the reload would end. Colours, target and time of
// each fade are at +0xc..+0x3b. Saved while alive, put back after the revive.
static bool s_respawn_screen = false;

static void CopyFades(bool restore) {
    static constexpr u32 SLOTS[] = {0x10, 0x20, 0x28, 0x38, 0x40};
    static float saved[std::size(SLOTS)][12];
    const u8* fades = *reinterpret_cast<u8**>(s_game_base + FADE_OFFSET);
    if (fades == nullptr) {
        return;
    }
    for (u32 i = 0; i < std::size(SLOTS); i++) {
        u8* fade = *reinterpret_cast<u8* const*>(fades + SLOTS[i]);
        if (fade == nullptr || (restore && s_respawn_screen && SLOTS[i] == 0x10)) {
            continue; // 0x10 belongs to the respawn screen
        }
        float now[12];
        std::memcpy(now, fade + 0xc, sizeof(now));
        if (!restore) {
            std::memcpy(saved[i], now, sizeof(now));
        } else if (std::memcmp(saved[i], now, sizeof(now)) != 0) {
            std::string text;
            for (u32 k = 0; k < 12; k++) {
                text += fmt::format(" {:.2f}>{:.2f}", now[k], saved[i][k]);
            }
            LOG_INFO(shadNet, "DS3 revive: fade {:#x} put back:{}", SLOTS[i], text);
            std::memcpy(fade + 0xc, saved[i], sizeof(now));
        }
    }
}

struct PlayerState {
    u8* chr = nullptr;
    const s32* hp = nullptr; // hp, max hp
    const float* spot = nullptr;
};

static PlayerState StateOf(u8* chr) {
    PlayerState out;
    const u8* modules = chr ? *reinterpret_cast<u8* const*>(chr + 0x18c8) : nullptr;
    const u8* health = modules ? *reinterpret_cast<u8* const*>(modules + 0x18) : nullptr;
    const u8* physics = modules ? *reinterpret_cast<u8* const*>(modules + 0x68) : nullptr;
    if (health != nullptr && physics != nullptr) {
        out.chr = chr;
        out.hp = reinterpret_cast<const s32*>(health + 0xd8);
        out.spot = reinterpret_cast<const float*>(physics + 0x80);
    }
    return out;
}

static PlayerState GetPlayer() {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    return StateOf(world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr);
}

static u64 Reload() {
    return reinterpret_cast<u64 (*)()>(s_game_base + RELOAD_OFFSET)();
}

static void SendToPlayer(const void* message) {
    const u8* list = *reinterpret_cast<u8**>(s_game_base + CHR_LIST_OFFSET);
    if (list != nullptr) {
        reinterpret_cast<void (*)(u64, u64, s32, const void*)>(s_game_base + SEND_CHR_OFFSET)(
            *reinterpret_cast<const u64*>(list + 0x8), *reinterpret_cast<const u64*>(list + 0x10),
            10000, message);
    }
}

static void LogSouls(const char* when) {
    const u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    const u8* stats = own ? *reinterpret_cast<u8* const*>(own + 0x10) : nullptr;
    const u8* stain = own ? *reinterpret_cast<u8* const*>(own + 0x40) : nullptr;
    if (stats != nullptr && stain != nullptr) {
        const float* spot = reinterpret_cast<const float*>(stain);
        LOG_INFO(shadNet, "DS3 revive: {} souls={} bloodstain souls={} map={:#x} spot=({:.1f} {:.1f} {:.1f})",
                 when, *reinterpret_cast<const s32*>(stats + 0x74),
                 *reinterpret_cast<const s32*>(stain + 0x38),
                 *reinterpret_cast<const u32*>(stain + 0x3c), spot[0], spot[1], spot[2]);
    }
}

// Co-op: a player who dies respawns while the other one stays. Needs the setting on both PS4s.
static constexpr u64 NET_SESSION_OFFSET = 0x4aeb3c8;

static bool IsGuest() {
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    return (net != nullptr && *reinterpret_cast<const s32*>(net + 0x124) == 6) ||
           (session != nullptr && *reinterpret_cast<const s32*>(session + 0xe4) != -1);
}

static u32 BonfireMap(s32 bonfire) {
    return bonfire > 0 ? (bonfire / 100000) << 24 | (bonfire / 10000 % 10) << 16 : 0;
}

static s32 s_host_bonfire = 0; // as a guest: where the host rested last, 0 = not told yet

// The last bonfire if it is in this map. In co-op otherwise a lit one here, same area first.
static s32 PickBonfire(s32 last, bool alone) {
    const u32 here = s_here_map;
    if (here != 0 && BonfireMap(last) == here) {
        return last;
    }
    s32 target = 0;
    if (!alone && here != 0) {
        for (const auto& [entity, flag, area] : BONFIRES) {
            if (BonfireMap(entity) == here && (target == 0 || area == s_here_area) &&
                IsFlagSet(flag)) {
                target = entity;
            }
        }
    }
    return target;
}

// Replaces the guest's HostDead script step, which shows the banner and then sends the guest home.
static void OnHostDead(u8*, u8*) {
    LOG_INFO(shadNet, "DS3 co-op: the host died, staying connected (guest={})", IsGuest());
}

static u64 OnReloadRequest() {
    UseOwnFirelink();
    const u64 step = reinterpret_cast<u64>(__builtin_return_address(0)) - s_game_base;
    const PlayerState player = GetPlayer();
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const bool alone = IsLocalPlayerAlone(player.chr);
    const s32 last = data ? *reinterpret_cast<const s32*>(data + 0xacc) - 1000 : 0;
    const s32 bonfire = PickBonfire(IsGuest() && s_host_bonfire > 0 ? s_host_bonfire : last, alone);
    LOG_INFO(shadNet, "DS3 revive: reload asked by {:#x}, alone={} guest={} hp={} last={} bonfire={} here={:#x}",
             step, alone, IsGuest(), player.hp ? *player.hp : -1, last, bonfire, s_here_map.load());
    if ((!alone && !s_coop_respawn) || player.chr == nullptr || *player.hp > 0 || bonfire == 0 ||
        s_revived_at != 0) {
        return Reload();
    }
    s_revive_bonfire = bonfire;
    LogSouls("before");
    return 1;
}

// Same message as "Issue Short Warp Request" to a map point. Every bonfire has a respawn point;
// warping to the bonfire object itself did nothing at the High Wall.
static s32 s_revive_point = 0;

static void MoveToRespawnPoint() {
    struct {
        u64 type;
        s32 point;
        u8 flag;
    } warp{s_game_base + 0x47aee48, s_revive_point, 0};
    SendToPlayer(&warp);
    LOG_INFO(shadNet, "DS3 revive: move to point {} sent", s_revive_point);
}

// The death step records the bloodstain and asks for its effect, but it is not visible after a
// respawn without a reload. Ask again with the call the game makes after loading a map.
static void ShowBloodstain(bool create) {
    static constexpr u64 SHOW_STAIN_OFFSET = 0xfc44b0; // (manager, enable, 0, create now)
    static constexpr u8 SHOW_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    const u8* events = *reinterpret_cast<u8**>(s_game_base + EVENT_MAN_OFFSET);
    const u8* holder = events ? *reinterpret_cast<u8* const*>(events + 0x80) : nullptr;
    u8* manager = holder ? *reinterpret_cast<u8* const*>(holder + 0x8) : nullptr;
    u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    const u8* stain = own ? *reinterpret_cast<u8* const*>(own + 0x40) : nullptr;
    if (manager == nullptr || stain == nullptr) {
        LOG_INFO(shadNet, "DS3 revive: stain manager={} record={}", manager != nullptr,
                 stain != nullptr);
        return;
    }
    const auto log = [&](const char* when) {
        LOG_INFO(shadNet, "DS3 revive: stain {} wanted={} spot={} effect={} area on={} souls={}", when,
                 own[0x38], *reinterpret_cast<u8* const*>(manager + 0x80) != nullptr,
                 *reinterpret_cast<u8* const*>(manager + 0x90) != nullptr, manager[0xc8],
                 *reinterpret_cast<const s32*>(stain + 0x38));
    };
    log("now");
    const u64 show = s_game_base + SHOW_STAIN_OFFSET;
    if (!create || *reinterpret_cast<const s32*>(stain + 0x38) <= 0 ||
        std::memcmp(reinterpret_cast<void*>(show), SHOW_CODE, sizeof(SHOW_CODE)) != 0) {
        return;
    }
    own[0x38] = 1;
    reinterpret_cast<void (*)(u8*, s32, s32, s32)>(show)(manager, 1, 0, 1);
    log("asked");
}

// A fatal fall switches the character's gravity off. The game's own revive (0xb24830) clears the
// bit again; without that the next ledge leaves the player floating.
static void RestoreGravity(u8* chr) {
    static constexpr u64 NO_GRAVITY = 0x40;
    u64& flags = *reinterpret_cast<u64*>(chr + 0x12a8);
    if (flags & NO_GRAVITY) {
        flags &= ~NO_GRAVITY;
        LOG_INFO(shadNet, "DS3 revive: gravity was off, switched on");
    }
}

// The death script only makes a bloodstain for the host. Run the same step for a dead guest, so the
// souls are dropped and have to be picked up. The record is saved with the guest's own character.
static bool s_guest_souls = false;

// Where the player last was on solid ground: the spot a few steps ago, frozen while falling fast.
static float s_ground[3];

static void TrackGround(const float* spot, u64 now) {
    static constexpr u64 STEP = 200000;
    static constexpr float FALLING = 0.9f; // height change per step; running down stairs stays below
    static constexpr float JUMPED = 5.0f;  // sideways per step: moved by a warp, not by walking
    static constexpr u32 STEPS = 3;        // a fall needs this long to reach FALLING
    static float past[STEPS][3];           // newest first
    static u64 next = 0;
    if (now < next) {
        return;
    }
    next = now + STEP;
    const float x = spot[0] - past[0][0], z = spot[2] - past[0][2];
    if (x * x + z * z > JUMPED * JUMPED) {
        for (auto& old : past) {
            std::memcpy(old, spot, sizeof(old));
        }
        std::memcpy(s_ground, spot, sizeof(s_ground));
        return;
    }
    if (std::abs(spot[1] - past[0][1]) < FALLING) {
        std::memcpy(s_ground, past[STEPS - 1], sizeof(s_ground));
    }
    std::memmove(past[1], past[0], sizeof(past) - sizeof(past[0]));
    std::memcpy(past[0], spot, sizeof(past[0]));
}

// Died on the ground: exactly there. Died in the air or in a pit: the last solid ground.
static const float* StainSpot(const float* died) {
    static constexpr float SAME_LEVEL = 1.5f;
    return std::abs(died[1] - s_ground[1]) < SAME_LEVEL ? died : s_ground;
}

static void DropGuestSouls(u8* chr) {
    static constexpr u64 MAKE_STAIN_OFFSET = 0xb6fc40; // (event manager +0x80, character, enable)
    static constexpr u8 MAKE_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    const u8* events = *reinterpret_cast<u8**>(s_game_base + EVENT_MAN_OFFSET);
    u8* holder = events ? *reinterpret_cast<u8* const*>(events + 0x80) : nullptr;
    const u64 make = s_game_base + MAKE_STAIN_OFFSET;
    if (!s_guest_souls || !IsGuest() || holder == nullptr) {
        return;
    }
    if (std::memcmp(reinterpret_cast<void*>(make), MAKE_CODE, sizeof(MAKE_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 co-op: unexpected game data, guest souls kept");
        return;
    }
    reinterpret_cast<void (*)(u8*, u8*, s32)>(make)(holder, chr, 1);
    // For a guest the step stores the spot where they arrived; use the last solid ground instead.
    const u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    u8* stain = own ? *reinterpret_cast<u8* const*>(own + 0x40) : nullptr;
    const float* died = StateOf(chr).spot;
    if (stain != nullptr && died != nullptr) {
        const u32 here = s_here_map;
        std::memcpy(stain, StainSpot(died), sizeof(s_ground));
        std::memcpy(stain + 0x3c, &here, sizeof(here));
        LOG_INFO(shadNet, "DS3 co-op: stain died=({:.1f} {:.1f} {:.1f}) ground=({:.1f} {:.1f} {:.1f})",
                 died[0], died[1], died[2], s_ground[0], s_ground[1], s_ground[2]);
    }
    LogSouls("guest dropped");
}

static void Revive(const PlayerState& player) {
    const s32 bonfire = s_revive_bonfire;
    s_revive_bonfire = 0;
    if (player.chr == nullptr || !CopyDeathFlags(s_dead_flags, false)) {
        Reload();
        return;
    }
    DropGuestSouls(player.chr); // before the saved flags go back: this step changes one of them
    if (!IsGuest()) {
        const u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
        float* stain = own ? *reinterpret_cast<float* const*>(own + 0x40) : nullptr;
        if (stain != nullptr) {
            const float* spot = StainSpot(player.spot);
            LOG_INFO(shadNet, "DS3 co-op: stain game=({:.1f} {:.1f} {:.1f}) died=({:.1f} {:.1f} {:.1f}) used=({:.1f} {:.1f} {:.1f})",
                     stain[0], stain[1], stain[2], player.spot[0], player.spot[1], player.spot[2],
                     spot[0], spot[1], spot[2]);
            std::memcpy(stain, spot, 3 * sizeof(float));
        }
    }
    std::memcpy(s_dead_spot, player.spot, sizeof(s_dead_spot));
    s_revived_at = sceKernelGetProcessTime();
    CopyDeathFlags(s_alive_flags, true);
    reinterpret_cast<void (*)(u8*)>(s_game_base + REVIVE_OFFSET)(player.chr);
    LOG_INFO(shadNet, "DS3 revive: revived, hp={}", *player.hp);
    // The player's complete revive (vtable +0x4c0): removes effects, clears the dead flags that
    // 0x1071bc0 leaves set and restarts the animation. Same position and rotation it has now.
    const __m128 spot = _mm_loadu_ps(player.spot);
    const __m128 turn = _mm_loadu_ps(player.spot - 4);
    reinterpret_cast<void (*)(u8*, s32, __m128, __m128)>(s_game_base + FULL_REVIVE_OFFSET)(
        player.chr, 1, spot, turn);
    LOG_INFO(shadNet, "DS3 revive: complete revive done, hp={}", *player.hp);
    CopyFades(true);
    RestoreGravity(player.chr);
    s_revive_point = bonfire + 1000;
    MoveToRespawnPoint();
    LogSouls("after");
}

// Setting "respawn_screen": black while the area around the bonfire is drawn, then the player gets
// up. Nothing is reloaded, so the session goes on. The game's own loading menu cannot be used: it
// only runs during a real reload.
static std::atomic<bool> s_loading_ours{false};
static constexpr u64 RESPAWN_LOADING = 3000000;

static void SetBlackFade(float alpha) {
    static constexpr u64 LOADING_FADE = 0x10; // the fade the game clears with its loading menu
    const u8* fades = *reinterpret_cast<u8**>(s_game_base + FADE_OFFSET);
    u8* fade = fades ? *reinterpret_cast<u8* const*>(fades + LOADING_FADE) : nullptr;
    if (fade != nullptr) {
        const float colour[8] = {0.0f, 0.0f, 0.0f, alpha, 0.0f, 0.0f, 0.0f, alpha}; // now, target
        const float time_left = 0.0f;
        std::memcpy(fade + 0xc, colour, sizeof(colour));
        std::memcpy(fade + 0x38, &time_left, sizeof(time_left));
    }
}

static void UpdateRespawnScreen(u64 now) {
    // shortcut: fixed time, the game's own "area is drawn" state is not known yet
    static constexpr u64 LOADING = RESPAWN_LOADING, CLEARING = 800000;
    static constexpr u32 SAFETY = 8000000;
    static constexpr u64 ANIMATION_MESSAGE = 0x47aec38;
    static constexpr s32 GET_UP = 63000;
    static u64 shown_for = 0; // the respawn this screen belongs to
    if (s_respawn_screen && s_revived_at != 0 && s_revived_at != shown_for && !s_loading_ours) {
        shown_for = s_revived_at;
        s_loading_ours = true;
        std::thread([] { // never leave the player behind a loading screen
            sceKernelUsleep(SAFETY);
            if (s_loading_ours.exchange(false)) {
                LOG_WARNING(shadNet, "DS3 revive: loading screen closed by the safety timer");
                SetBlackFade(0.0f);
            }
        }).detach();
    }
    if (shown_for == 0) {
        return;
    }
    if (s_revived_at != shown_for) { // a real reload took over and has its own screen
        s_loading_ours = false;
        shown_for = 0;
        return;
    }
    const u64 age = now - shown_for;
    if (age < LOADING) {
        SetBlackFade(1.0f);
        return;
    }
    if (s_loading_ours.exchange(false)) {
        struct {
            u64 type;
            s32 animation;
            u16 flags;
        } get_up{s_game_base + ANIMATION_MESSAGE, GET_UP, 0};
        SendToPlayer(&get_up);
        LOG_INFO(shadNet, "DS3 revive: get-up animation sent, screen clears");
    }
    if (age < LOADING + CLEARING) {
        SetBlackFade(1.0f - static_cast<float>(age - LOADING) / static_cast<float>(CLEARING));
    } else if (age < LOADING + 2 * CLEARING) {
        SetBlackFade(0.0f);
    }
}

static u8* DeathScriptFlags() {
    const u8* lua = *reinterpret_cast<u8**>(s_game_base + LUA_EVENT_OFFSET);
    u8* events = lua ? *reinterpret_cast<u8* const*>(lua + 0x8) : nullptr;
    return events ? events + 0x63 : nullptr;
}

static void LogScriptFlags() {
    static u32 last = 0;
    const u8* flags = DeathScriptFlags();
    if (const u32 now = flags ? flags[0] << 8 | flags[1] : 0; now != last) {
        LOG_INFO(shadNet, "DS3 co-op: script flags {:04x} -> {:04x}, guest={}", last, now, IsGuest());
        last = now;
    }
}

static void LogEnemyReset();

// Enemies that sit or sleep are put in that pose by event scripts, which a reset restarts. In co-op
// some stand up again. Remember the poses forced after a reset and put back any that stopped.
static constexpr u64 FORCE_ANIMATION_OFFSET = 0xbec660; // (receiver, animation, loop, flag)
static constexpr u64 IS_FORCED_OFFSET = 0x1264870;      // (character module +0x58) -> still playing
struct Pose {
    u8* receiver;
    s32 animation;
    u64 flag;
    u64 since;
    u32 tries;
};
static Pose s_poses[128];
static u32 s_pose_count = 0, s_poses_woken = 0, s_poses_restored = 0;
static u64 s_poses_until = 0; // 0: not after a reset

static u64 ForceAnimation(u8* receiver, s32 animation, u64 loop, u64 flag) {
    return reinterpret_cast<u64 (*)(u8*, s32, u64, u64)>(s_game_base + FORCE_ANIMATION_OFFSET)(
        receiver, animation, loop, flag);
}

static u64 OnForceAnimation(u8* self, s32 animation, u64 loop, u64 flag) {
    if (s_poses_until != 0) {
        Pose* const end = s_poses + s_pose_count;
        Pose* pose = std::find_if(s_poses, end, [&](const Pose& p) { return p.receiver == self; });
        if ((loop & 0xff) != 0) {
            if (pose != end || s_pose_count < std::size(s_poses)) {
                s_pose_count += pose == end;
                *pose = {self, animation, flag, sceKernelGetProcessTime(), 0};
            }
        } else if (pose != end) { // the script wakes this enemy up
            *pose = s_poses[--s_pose_count];
            s_poses_woken++;
        }
    }
    return ForceAnimation(self, animation, loop, flag);
}

static void HookPoses() {
    const u64 slot = s_game_base + 0x47ae918;
    const u64 hook = reinterpret_cast<u64>(&OnForceAnimation);
    const bool ok = *reinterpret_cast<const u64*>(slot) == s_game_base + FORCE_ANIMATION_OFFSET &&
                    Write(slot, &hook, sizeof(hook));
    LOG_INFO(shadNet, "DS3 poses: hook={}", ok);
}

static void KeepPoses(const PlayerState& player, u64 now) {
    static constexpr u64 WATCH_TIME = 8000000, SETTLE = 700000;
    static constexpr u32 MAX_TRIES = 4;
    static s32 last = 0;
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const s32 state = world ? *reinterpret_cast<const s32*>(world + 0x654) : 0;
    if (state == 1 && last != 1) {
        s_pose_count = s_poses_woken = s_poses_restored = 0;
        s_poses_until = now + WATCH_TIME;
    }
    last = state;
    if (s_poses_until == 0) {
        return;
    }
    if (player.chr == nullptr) { // loading: the characters are going away
        s_poses_until = 0;
        s_pose_count = 0;
        return;
    }
    if (now > s_poses_until) {
        LOG_INFO(shadNet, "DS3 poses: after reset forced={} woken={} put back={} co-op={} guest={}",
                 s_pose_count, s_poses_woken, s_poses_restored, s_coop_respawn, IsGuest());
        s_poses_until = 0;
        s_pose_count = 0;
        return;
    }
    if (!s_coop_respawn || state != 0) {
        return;
    }
    for (u32 i = 0; i < s_pose_count; i++) {
        Pose& pose = s_poses[i];
        if (now - pose.since < SETTLE || pose.tries >= MAX_TRIES) {
            continue;
        }
        const PlayerState enemy = StateOf(*reinterpret_cast<u8* const*>(pose.receiver + 0x10));
        if (enemy.chr == nullptr || enemy.chr == player.chr || enemy.hp[0] < enemy.hp[1]) {
            continue; // hurt or dead: it is fighting, leave it alone
        }
        u8* modules = *reinterpret_cast<u8* const*>(enemy.chr + 0x18c8);
        u8* module = modules ? *reinterpret_cast<u8* const*>(modules + 0x58) : nullptr;
        if (module == nullptr ||
            reinterpret_cast<bool (*)(u8*)>(s_game_base + IS_FORCED_OFFSET)(module)) {
            continue;
        }
        pose.since = now;
        pose.tries++;
        s_poses_restored++;
        ForceAnimation(pose.receiver, pose.animation, 1, pose.flag);
    }
}

static void UpdateRevive() {
    const PlayerState player = GetPlayer();
    const u64 now = sceKernelGetProcessTime();
    if (s_coop_respawn) {
        LogScriptFlags();
        LogEnemyReset();
    }
    KeepPoses(player, now);
    if (player.chr != nullptr && *player.hp > 0) {
        TrackGround(player.spot, now);
    }
    if (s_revived_at == 0) {
        s_reload_requested = false;
        if (s_revive_bonfire != 0) {
            Revive(player);
        } else if (player.chr != nullptr && *player.hp > 0) {
            CopyDeathFlags(s_alive_flags, false);
            CopyFades(false);
        }
        // Safety net: dead and alone, but no death script ever asked for the reload.
        static u64 dead_since = 0;
        if (player.chr == nullptr || *player.hp > 0 ||
            (!s_coop_respawn && !IsLocalPlayerAlone(player.chr))) {
            dead_since = 0;
        } else if (dead_since == 0) {
            dead_since = now;
        } else if (now - dead_since > DEAD_TOO_LONG) {
            dead_since = 0;
            LOG_NOTIFICATION(shadNet, "Respawn test: stuck, using the normal reload");
            Reload();
        }
        return;
    }
    if (player.chr == nullptr) { // a reload has started
        s_revived_at = 0;
        return;
    }
    const float x = player.spot[0] - s_dead_spot[0], y = player.spot[1] - s_dead_spot[1],
                z = player.spot[2] - s_dead_spot[2];
    const float moved = x * x + y * y + z * z;
    static u64 next_log = 0;
    if (now >= next_log) {
        next_log = now + 1000000;
        LOG_INFO(shadNet, "DS3 revive: {} s, hp={}/{} spot=({:.1f} {:.1f} {:.1f}) moved2={:.1f}",
                 (now - s_revived_at) / 1000000, player.hp[0], player.hp[1], player.spot[0],
                 player.spot[1], player.spot[2], moved);
        if (now - s_revived_at < 5000000) {
            CopyFades(true); // later script steps may start another fade
            RestoreGravity(player.chr);
        }
        if (const u64 s = (now - s_revived_at) / 1000000;
            (s == 2 || s == 6) && (s_guest_souls || !IsGuest())) {
            ShowBloodstain(s == 2);
        }
        if (moved < 1.0f && now - s_revived_at < REVIVE_CHECK) {
            MoveToRespawnPoint();
        }
    }
    static bool checked = false;
    const bool check = !checked && now - s_revived_at > REVIVE_CHECK;
    checked = now - s_revived_at > REVIVE_CHECK;
    if (s_reload_requested.exchange(false) || (check && (*player.hp <= 0 || moved < 1.0f))) {
        LOG_NOTIFICATION(shadNet, "Respawn test: using the normal reload");
        s_revived_at = 0;
        CopyDeathFlags(s_dead_flags, true);
        Reload();
    } else if (now - s_revived_at > REVIVE_WATCH) {
        s_revived_at = 0;
    }
}

static void HookRevive() {
    struct Site {
        u64 offset;
        u8 opcode; // call or jmp
    };
    static constexpr Site SITES[] = {
        {0xb25a37, 0xe8}, {0xb26f26, 0xe8}, {0xb27e17, 0xe8}, {0xb2d824, 0xe8}, {0xb2e51a, 0xe9}};
    static constexpr u64 STUB_OFFSET = 0xfcb0c0; // same unused debug function as the crystal hooks
    static constexpr u8 REVIVE_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x49,
                                         0x89, 0xfe, 0xe8, 0x21, 0x9e, 0xfe, 0xff, 0x49};
    static constexpr u8 SEND_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x10, 0x4c};
    static constexpr u8 FULL_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x53, 0x48, 0x83, 0xec, 0x28, 0xc5, 0xf8, 0x29};
    u8 code[5];
    const auto encode = [&code](const Site& site, u64 target) {
        const s32 distance = static_cast<s32>(target - site.offset - 5);
        code[0] = site.opcode;
        std::memcpy(code + 1, &distance, sizeof(distance));
    };
    bool known = std::memcmp(reinterpret_cast<void*>(s_game_base + REVIVE_OFFSET), REVIVE_CODE,
                             sizeof(REVIVE_CODE)) == 0 &&
                 std::memcmp(reinterpret_cast<void*>(s_game_base + SEND_CHR_OFFSET), SEND_CODE,
                             sizeof(SEND_CODE)) == 0 &&
                 std::memcmp(reinterpret_cast<void*>(s_game_base + FULL_REVIVE_OFFSET), FULL_CODE,
                             sizeof(FULL_CODE)) == 0;
    for (const Site& site : SITES) {
        encode(site, RELOAD_OFFSET);
        known &= std::memcmp(reinterpret_cast<void*>(s_game_base + site.offset), code,
                             sizeof(code)) == 0;
    }
    if (!known) {
        LOG_ERROR(shadNet, "DS3 revive: unexpected game data, nothing changed");
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnReloadRequest);
    std::memcpy(jump + 6, &target, sizeof(target));
    if (!Write(s_game_base + STUB_OFFSET, jump, sizeof(jump))) {
        LOG_ERROR(shadNet, "DS3 revive: could not be installed");
        return;
    }
    u32 hooked = 0;
    for (const Site& site : SITES) {
        encode(site, STUB_OFFSET);
        hooked += Write(s_game_base + site.offset, code, sizeof(code));
    }
    LOG_INFO(shadNet, "DS3 revive: {} of {} reload calls hooked", hooked, std::size(SITES));
}

// Enemies come back only when a player rests at a bonfire. The game resets just the resting player's
// world, so tell the other PS4s to run the same reset (WorldChrMan +0x654, 0 = idle, 1 = start).
static bool s_bonfire_sync = false;
static bool s_bonfire_mist = false; // pass on the whole rest request, so the other player sees the mist

static bool s_fight_active = false; // a boss fight is running and the boss is alive
static bool s_bonfire_heal = false; // refill the other player too (HP, FP, Estus)
static u64 s_other_rest_at = 0;     // running the other player's rest since then

// The mist is a box at the bonfire. For the other player's rest, put it around our own player.
static u64 OnMistPosition(float* out, float* matrix) {
    const PlayerState player = GetPlayer();
    if (s_other_rest_at != 0 && player.chr != nullptr) {
        std::memcpy(matrix + 12, player.spot, 3 * sizeof(float));
        LOG_INFO(shadNet, "DS3 co-op: mist moved to the player");
    }
    return reinterpret_cast<u64 (*)(float*, float*)>(s_game_base + 0xad4240)(out, matrix);
}

// Mist that is already in the air does not move with its effect. For the other player's rest, play
// new clouds along the path of our player, end the old ones early, and end all with the first one.
struct Mist {
    static constexpr s32 LIVE = 2;     // clouds kept besides the first one
    alignas(16) u8 handles[LIVE + 1][0x20]; // weak references to running effects, [0] is the first
    float position[8];                 // position and rotation of the newest cloud
    s32 next;
    bool used;
};
static Mist s_mist[2]{};
static s32 s_mist_bonfire = 0; // entity id
static u64 s_mist_until = 0;
static bool s_mist_reset_seen = false; // the enemy reset has started since the mist appeared
static constexpr s32 FIRST_MIST = 0x3fc;

static void PlayMist(u8* effect, u8* object, s32 id, float* position) {
    reinterpret_cast<void (*)(u8*, u8*, s32, float*)>(s_game_base + 0xf21820)(effect, object, id,
                                                                              position);
}

static void HoldMist(u8* handle, u8* effect) {
    reinterpret_cast<u8* (*)(u8*, u8*)>(s_game_base + 0x41ef70)(handle, effect + 0x10);
}

static bool IsMistRunning(const u8* handle) {
    return *reinterpret_cast<u8* const*>(handle + 8) != nullptr;
}

static void EndMist(u8* handle) { // does nothing if the effect is already gone
    reinterpret_cast<void (*)(u8*)>(s_game_base + 0x41f9d0)(handle);
}

static void ReleaseMist(Mist& mist) {
    for (s32 i = 0; i <= Mist::LIVE; i++) {
        if (i > 0) { // the first one always plays to its own end, like for the player who sits
            EndMist(mist.handles[i]);
        }
        reinterpret_cast<void (*)(u8*)>(s_game_base + 0x41f040)(mist.handles[i]);
    }
    mist.used = false;
}

static void OnMistCreate(u8* effect, u8* object, s32 id, float* position) {
    static constexpr u64 LONGEST = 6000000;
    PlayMist(effect, object, id, position);
    const s32 index = id - FIRST_MIST;
    if (s_other_rest_at == 0 || index < 0 || index > 1) {
        return;
    }
    Mist& mist = s_mist[index];
    if (mist.used) {
        ReleaseMist(mist);
    }
    for (u8* handle : mist.handles) {
        reinterpret_cast<void (*)(u8*)>(s_game_base + 0x41ee90)(handle);
    }
    HoldMist(mist.handles[0], effect);
    std::memcpy(mist.position, position, sizeof(mist.position));
    mist.next = 0;
    mist.used = true;
    s_mist_bonfire = *reinterpret_cast<const s32*>(s_game_base + 0x4a1a834);
    s_mist_until = sceKernelGetProcessTime() + LONGEST;
    s_mist_reset_seen = false;
}

static void FollowMist(s32 reset_state) {
    static constexpr float STEP = 2.0f;
    const PlayerState player = GetPlayer();
    s_mist_reset_seen |= reset_state != 0;
    const bool enemies_back = s_mist_reset_seen && reset_state == 0;
    const bool stop = player.chr == nullptr || sceKernelGetProcessTime() > s_mist_until;
    for (s32 i = 0; i < 2; i++) {
        Mist& mist = s_mist[i];
        if (!mist.used) {
            continue;
        }
        if (stop || enemies_back || !IsMistRunning(mist.handles[0])) {
            LOG_INFO(shadNet, "DS3 co-op: mist {} ended, clouds={} timeout={} enemies back={}",
                     FIRST_MIST + i, mist.next, stop, enemies_back);
            ReleaseMist(mist);
            continue;
        }
        const float x = player.spot[0] - mist.position[0], y = player.spot[1] - mist.position[1],
                    z = player.spot[2] - mist.position[2];
        if (x * x + y * y + z * z < STEP * STEP) {
            continue;
        }
        s32 any_block = -1; // look the bonfire up again, the reset may replace objects
        u8* object = reinterpret_cast<u8* (*)(s32, s32*)>(s_game_base + 0xae4ea0)(s_mist_bonfire,
                                                                                 &any_block);
        if (object == nullptr) {
            continue;
        }
        std::memcpy(mist.position, player.spot, 3 * sizeof(float));
        alignas(32) u8 effect[0x480]{};
        PlayMist(effect, object, FIRST_MIST + i, mist.position);
        u8* oldest = mist.handles[1 + mist.next++ % Mist::LIVE];
        EndMist(oldest);
        HoldMist(oldest, effect);
        reinterpret_cast<void (*)(u8*)>(s_game_base + 0x41f040)(effect + 0x10); // drop the extra handle
    }
}

static void HookMistFollow() {
    static constexpr u64 STUB_OFFSET = 0xfcb0e0; // after the mist position stub
    static constexpr u64 CALLS[] = {0xade965, 0xade9a0};
    static constexpr u64 CREATE_OFFSET = 0xf21820;
    u8 code[5] = {0xe8};
    const auto encode = [&code](u64 from, u64 to) {
        const s32 distance = static_cast<s32>(to - from - sizeof(code));
        std::memcpy(code + 1, &distance, sizeof(distance));
    };
    for (const u64 call : CALLS) {
        encode(call, CREATE_OFFSET);
        if (std::memcmp(reinterpret_cast<void*>(s_game_base + call), code, sizeof(code)) != 0) {
            LOG_ERROR(shadNet, "DS3 co-op: unexpected game data, mist will not follow");
            return;
        }
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnMistCreate);
    std::memcpy(jump + 6, &target, sizeof(target));
    bool ok = Write(s_game_base + STUB_OFFSET, jump, sizeof(jump));
    for (const u64 call : CALLS) {
        encode(call, STUB_OFFSET);
        ok = ok && Write(s_game_base + call, code, sizeof(code));
    }
    LOG_INFO(shadNet, "DS3 co-op: mist follow hook={}", ok);
}

static void HookMist() {
    static constexpr u64 CALL_OFFSET = 0xade94e;
    static constexpr u64 STUB_OFFSET = 0xfcb0d0; // right after the reload stub
    static constexpr u8 CALL_CODE[] = {0xe8, 0xed, 0x58, 0xff, 0xff};
    const u64 call = s_game_base + CALL_OFFSET;
    if (std::memcmp(reinterpret_cast<void*>(call), CALL_CODE, sizeof(CALL_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 co-op: unexpected game data, mist stays at the bonfire");
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnMistPosition);
    std::memcpy(jump + 6, &target, sizeof(target));
    u8 code[5] = {0xe8};
    const s32 distance = static_cast<s32>(STUB_OFFSET - CALL_OFFSET - sizeof(code));
    std::memcpy(code + 1, &distance, sizeof(distance));
    const bool ok = Write(s_game_base + STUB_OFFSET, jump, sizeof(jump)) &&
                    Write(call, code, sizeof(code));
    LOG_INFO(shadNet, "DS3 co-op: mist hook={}", ok);
}

// The refill gives a guest fewer flasks: allotment * multiplier + bonus. Invited players get their
// normal amount; soapstone phantoms keep the game's rule.
static float* EstusRates() { // HP multiplier, HP bonus (s32), FP multiplier, FP bonus (s32)
    const u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    u8* data = own ? *reinterpret_cast<u8* const*>(own + 0x10) : nullptr;
    return data ? reinterpret_cast<float*>(data + 0x7fc) : nullptr;
}

static void FullGuestEstus() {
    float* rates = s_bonfire_heal && s_coop_respawn && IsGuest() ? EstusRates() : nullptr;
    if (rates == nullptr || (rates[0] >= 1.0f && rates[2] >= 1.0f)) {
        return;
    }
    LOG_INFO(shadNet, "DS3 estus: guest multipliers {:.2f} {:.2f} set to 1", rates[0], rates[2]);
    rates[0] = std::max(rates[0], 1.0f);
    rates[2] = std::max(rates[2], 1.0f);
}

static s32 CountEstus(s32 kind) { // 1 = HP, 2 = FP
    s32 count = 0;
    u8* inventory = reinterpret_cast<u8*>(EstusRates()) - 0x7fc + 0x228;
    reinterpret_cast<bool (*)(u8*, s32, s32*)>(s_game_base + 0xc48b40)(inventory, kind, &count);
    return count;
}

static void RefillGuestEstus(u8* player) {
    static constexpr u64 REFILL_OFFSET = 0x1070b00; // (player)
    static constexpr u8 REFILL_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                         0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x10};
    const u64 refill = s_game_base + REFILL_OFFSET;
    const float* rates = EstusRates();
    if (player == nullptr || rates == nullptr ||
        std::memcmp(reinterpret_cast<void*>(refill), REFILL_CODE, sizeof(REFILL_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 estus: not refilled, unexpected game data");
        return;
    }
    FullGuestEstus();
    const u8* data = reinterpret_cast<const u8*>(rates) - 0x7fc;
    const s32 hp = CountEstus(1), fp = CountEstus(2);
    reinterpret_cast<bool (*)(u8*)>(refill)(player);
    LOG_INFO(shadNet, "DS3 estus: refilled {}+{} -> {}+{}, allotted {}+{}, rates {:.2f} {:.2f}", hp,
             fp, CountEstus(1), CountEstus(2), data[0x102], data[0x103], rates[0], rates[2]);
}

static void ShareBonfire(s32 bonfire); // with the shared progress further down

static void LogEnemyReset() {
    FullGuestEstus();
    static constexpr u64 NET_MAN_OFFSET = 0x4ab5a48;
    static constexpr u64 SEND_OFFSET = 0xee2650;    // (manager, peer, type, data, size)
    static constexpr u64 RECEIVE_OFFSET = 0xee2230; // same arguments, returns the size read
    static constexpr u64 IS_SELF_OFFSET = 0x1534c0; // (peer)
    static constexpr u64 PEER_SIZE = 0x20;
    static constexpr s32 RESET_PACKET = 0x43; // no use of this type found in the game
    static constexpr u32 RESET_MAGIC = 0x52335344;
    static constexpr u32 HOST_BONFIRE_MAGIC = 0x42335344; // same packet: the host's last bonfire
    static constexpr u64 TELL_EVERY = 3000000;
    static u64 next_tell = 0;
    static constexpr u8 SEND_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    static constexpr u8 SELF_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                       0x53, 0x50, 0x48, 0x89, 0xfb, 0xbe, 0xff, 0xff};
    static const bool known =
        std::memcmp(reinterpret_cast<void*>(s_game_base + SEND_OFFSET), SEND_CODE, sizeof(SEND_CODE)) == 0 &&
        std::memcmp(reinterpret_cast<void*>(s_game_base + RECEIVE_OFFSET), SEND_CODE, sizeof(SEND_CODE)) == 0 &&
        std::memcmp(reinterpret_cast<void*>(s_game_base + IS_SELF_OFFSET), SELF_CODE, sizeof(SELF_CODE)) == 0;
    static s32 last = 0;
    u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    if (world == nullptr) {
        last = 0;
        return;
    }
    s32& state = *reinterpret_cast<s32*>(world + 0x654);
    if (s_fight_active) { // resting must not reset the boss or heal the player who fights
        *reinterpret_cast<s32*>(s_game_base + 0x4a1a830) = -1;
        *reinterpret_cast<s32*>(s_game_base + 0x4a1a834) = -1;
        if (state == 1) {
            state = 0;
        }
    }
    FollowMist(state);
    // The game copies a rest request (bonfire id) from the first to the second value for one frame,
    // plays the mist at that bonfire and starts the reset 1.3 s later.
    static constexpr u64 REQUEST_OFFSET = 0x4a1a830, CURRENT_REQUEST_OFFSET = 0x4a1a834;
    static constexpr u64 REQUEST_TIME = 4000000;
    static u64 sent_at = 0;     // our own rest was passed on
    const u64 now = sceKernelGetProcessTime();
    if (sent_at != 0 && now - sent_at > REQUEST_TIME) {
        sent_at = 0;
    }
    const s32 request = *reinterpret_cast<const s32*>(s_game_base + CURRENT_REQUEST_OFFSET);
    const bool resting = s_bonfire_mist && request > 0 && sent_at == 0 && s_other_rest_at == 0;
    const bool started = last == 0 && state != 0 && sent_at == 0 && s_other_rest_at == 0;
    if (state != 0) {
        s_other_rest_at = 0;
    } else if (s_other_rest_at != 0 && now - s_other_rest_at > REQUEST_TIME) {
        LOG_INFO(shadNet, "DS3 co-op: bonfire not here, reset without mist");
        s_other_rest_at = 0;
        state = 1;
        last = 1;
    }
    if (state != last) {
        LOG_INFO(shadNet, "DS3 co-op: bonfire enemy reset {} -> {}, guest={}", last, state, IsGuest());
        last = state;
    }
    u8* manager = *reinterpret_cast<u8**>(s_game_base + NET_MAN_OFFSET);
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    if (!s_bonfire_sync || !known || manager == nullptr || net == nullptr) {
        return;
    }
    using Transfer = s32 (*)(u8*, u8*, s32, void*, s32);
    const auto send = reinterpret_cast<Transfer>(s_game_base + SEND_OFFSET);
    const auto receive = reinterpret_cast<Transfer>(s_game_base + RECEIVE_OFFSET);
    const auto is_self = reinterpret_cast<bool (*)(u8*)>(s_game_base + IS_SELF_OFFSET);
    const bool guest = IsGuest();
    if (!guest) {
        s_host_bonfire = 0;
    }
    const u8* session_data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const s32 own_bonfire = session_data ? *reinterpret_cast<const s32*>(session_data + 0xacc) - 1000 : 0;
    const bool tell = !guest && own_bonfire > 0 && now >= next_tell;
    if (tell) {
        next_tell = now + TELL_EVERY;
    }
    u8* const end = *reinterpret_cast<u8* const*>(net + 0x100);
    for (u8* peer = *reinterpret_cast<u8* const*>(net + 0xf8); peer != end; peer += PEER_SIZE) {
        if (is_self(peer)) {
            continue;
        }
        if (tell) {
            struct {
                u32 magic;
                s32 bonfire;
            } home = {HOST_BONFIRE_MAGIC, own_bonfire};
            send(manager, peer, RESET_PACKET, &home, sizeof(home));
        }
        struct {
            u32 magic;
            s32 bonfire; // 0: reset only
        } data = {RESET_MAGIC, resting ? request : 0};
        if (resting || started) {
            const bool sent = send(manager, peer, RESET_PACKET, &data, sizeof(data)) & 0xff;
            LOG_INFO(shadNet, "DS3 co-op: bonfire reset sent={} bonfire={}", sent, data.bonfire);
            if (resting && guest) {
                ShareBonfire(request);
            }
            if (resting && sent) {
                sent_at = now;
                if (s_bonfire_heal && IsGuest()) {
                    // A guest's own rest does not refill Estus; ask like for the other player.
                    *reinterpret_cast<s32*>(s_game_base + 0x4a1a828) = request;
                    LOG_INFO(shadNet, "DS3 co-op: own refill asked as guest");
                    RefillGuestEstus(GetPlayer().chr);
                }
            }
        }
        data = {};
        const bool received = receive(manager, peer, RESET_PACKET, &data, sizeof(data)) > 0;
        if (received && data.magic == HOST_BONFIRE_MAGIC && guest) {
            if (s_host_bonfire != data.bonfire) {
                LOG_INFO(shadNet, "DS3 co-op: the host's last bonfire is {}", data.bonfire);
                s_host_bonfire = data.bonfire;
            }
        } else if (received && data.magic == RESET_MAGIC) {
            LOG_INFO(shadNet, "DS3 co-op: bonfire reset received, state={} bonfire={}", state,
                     data.bonfire);
            if (guest) {
                ShareBonfire(data.bonfire); // the host rested while we are here
            }
            if (state != 0 || sent_at != 0 || s_other_rest_at != 0) {
                continue; // a reset is already on its way here
            }
            if (s_bonfire_mist && data.bonfire > 0) {
                *reinterpret_cast<s32*>(s_game_base + REQUEST_OFFSET) = data.bonfire;
                const PlayerState player = GetPlayer();
                if (s_bonfire_heal && player.chr != nullptr && *player.hp > 0) {
                    // The refill request of a normal rest, handled by the same bonfire code.
                    *reinterpret_cast<s32*>(s_game_base + 0x4a1a828) = data.bonfire;
                    LOG_INFO(shadNet, "DS3 co-op: refill asked, hp={}/{}", player.hp[0], player.hp[1]);
                }
                s_other_rest_at = now;
            } else {
                state = 1;
                last = 1; // started for the other player: do not send it back
            }
        }
    }
}

// When another player respawns, the game only refills the health of its local copy, which then has
// no walk or run animation. Give the copy the same complete revive the player got at home.
// Same bit as the game's script function SetDrawEnable.
static void ShowCharacter(u8* chr, bool show) {
    static constexpr u64 DRAWN = u64{1} << 13;
    u64& flags = *reinterpret_cast<u64*>(chr + 0x12a8);
    flags = show ? flags | DRAWN : flags & ~DRAWN;
}

static void ReviveRemotePlayers() {
    static constexpr u64 SETTLE = 500000; // let the new position arrive first
    static constexpr s32 MAX_PLAYERS = 8;
    static struct {
        u8* chr;
        bool dead;
        u64 alive_since;
        u64 hidden_since; // behind its own loading screen, 0 = visible
    } seen[MAX_PLAYERS];
    static constexpr u64 HIDDEN = RESPAWN_LOADING + 100000; // the get-up animation needs a moment to arrive
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    if (!s_coop_respawn || world == nullptr) {
        return;
    }
    const s32 count = std::min(*reinterpret_cast<const s32*>(world + 0x38), MAX_PLAYERS);
    const u8* list = *reinterpret_cast<u8* const*>(world + 0x40);
    const u8* local = *reinterpret_cast<u8* const*>(world + 0x80);
    const u64 now = sceKernelGetProcessTime();
    for (s32 i = 0; i < count && list != nullptr; i++) {
        auto& slot = seen[i];
        const PlayerState other = StateOf(*reinterpret_cast<u8* const*>(list + i * 0x38));
        if (other.chr == nullptr || other.chr == local || other.chr != slot.chr) {
            slot = {other.chr == local ? nullptr : other.chr, false, 0, 0};
            continue;
        }
        if (slot.hidden_since != 0 && (*other.hp <= 0 || now - slot.hidden_since > HIDDEN)) {
            slot.hidden_since = 0;
            ShowCharacter(other.chr, true);
            LOG_INFO(shadNet, "DS3 co-op: copy of player {} shown", i);
        }
        if (*other.hp <= 0) {
            slot.dead = true;
            slot.alive_since = 0;
        } else if (slot.dead && slot.alive_since == 0) {
            slot.alive_since = now;
            if (s_respawn_screen) {
                slot.hidden_since = now;
                ShowCharacter(other.chr, false);
            }
        } else if (slot.dead && now - slot.alive_since > SETTLE) {
            slot.dead = false;
            const __m128 spot = _mm_loadu_ps(other.spot);
            const __m128 turn = _mm_loadu_ps(other.spot - 4);
            LOG_INFO(shadNet, "DS3 co-op: reviving the copy of player {}, hp={}", i, *other.hp);
            reinterpret_cast<void (*)(u8*, s32, __m128, __m128)>(s_game_base + FULL_REVIVE_OFFSET)(
                other.chr, 1, spot, turn);
            LOG_INFO(shadNet, "DS3 co-op: copy of player {} revived, hp={}", i, *other.hp);
        }
    }
}

// Invited players stay together when someone dies. Soapstone sessions keep the game's own rules, so
// these changes are only in place during an invited session.
struct RuleChange {
    u64 offset;
    u8 size;
    u8 original[16];
    void (*hook)(u8*, u8*) = nullptr; // for 14 byte entries
    u8 change[5] = {0x0f, 0x1f, 0x44, 0x00, 0x00}; // for 5 byte entries, does nothing by default
};

// Last step after a boss win (BlockClear2_3). The game sends the guest home here; only do the
// cleanup it does for the host, so both stay in this world. Souls were given one step earlier.
static void OnBossWon(u8*, u8* events) {
    LOG_INFO(shadNet, "DS3 boss: won, staying together guest={} flags={:02x}{:02x}", IsGuest(),
             events[0x64], events[0x63]);
    if (u8* menu = *reinterpret_cast<u8**>(s_game_base + 0x4ab4c80)) {
        *reinterpret_cast<s32*>(menu + 0x2f0) = 0;
    }
    if (u8* world = *reinterpret_cast<u8**>(s_game_base + 0x4aa7940)) {
        world[0xa2a] = 0;
    }
    events[0x64] &= ~3;
    if (IsGuest()) {
        events[0x63] = 0; // normally cleared by the loading screen on the way home
    }
}

static constexpr RuleChange RULE_CHANGES[] = {
    // guest side script step HostDead -> OnHostDead
    {0xb2cc00, 14, {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48}, &OnHostDead},
    {0xb25fd5, 5, {0xe8, 0x16, 0xea, 0xfd, 0xff}}, // dying guest tells the others it leaves
    {0xb250b2, 5, {0xe8, 0xb9, 0x9d, 0xfc, 0xff}}, // "Returning to your world"
    {0xb26e05, 5, {0xe8, 0x16, 0xc0, 0x3b, 0x00}}, // packet 0x1b, "leaving"
    // after a boss win
    {0xb30670, 14, {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x10, 0x4c, 0x8b, 0x35}, &OnBossWon},
    {0xb30106, 5, {0xe8, 0xe5, 0x48, 0xfd, 0xff}}, // winning guest tells the others it leaves
    {0xb30840, 5, {0x48, 0x89, 0xf0, 0xbe, 0xd2}, nullptr, {0xc3, 0x90, 0x90, 0x90, 0x90}}, // guest fades out
    {0xb2fca4, 5, {0xe8, 0x57, 0xbe, 0x3e, 0x00}}, // "Returning to your world" for the guest
    {0xb30312, 5, {0xe8, 0x59, 0xeb, 0xfb, 0xff}}, // "Critical battle over. Returning to your world"
    {0xb30640, 5, {0x55, 0x48, 0x89, 0xe5, 0x53}, nullptr, {0xc3, 0x90, 0x90, 0x90, 0x90}}, // leave session
    {0xb307f1, 5, {0xe8, 0x7a, 0x19, 0x3b, 0x00}}, // the same, when nobody else counts as present
    {0xb307ff, 5, {0xe9, 0xbc, 0xce, 0x23, 0x00}, nullptr, {0xc3, 0x90, 0x90, 0x90, 0x90}},
    // Guests get their own enemy drops and floor items: "not for a guest" and "not for this role"
    // still test, but jump to the next instruction.
    {0x1013faf, 5, {0x0f, 0x84, 0x76, 0x06, 0x00}, nullptr, {0x0f, 0x84, 0x00, 0x00, 0x00}},
    {0x1013fec, 5, {0x0f, 0x84, 0x39, 0x06, 0x00}, nullptr, {0x0f, 0x84, 0x00, 0x00, 0x00}},
    {0xf1b0e3, 5, {0x0f, 0x84, 0xf4, 0x09, 0x00}, nullptr, {0x0f, 0x84, 0x00, 0x00, 0x00}},
    {0xf1b13e, 5, {0x0f, 0x84, 0x99, 0x09, 0x00}, nullptr, {0x0f, 0x84, 0x00, 0x00, 0x00}},
    // Picking up: a guest only asks the host for the item; take it here like the host does. The host
    // no longer tells guests to remove "the same" item, everybody has their own.
    {0xf1a13f, 5, {0x48, 0x89, 0xcb, 0x75, 0x3b}, nullptr, {0x48, 0x89, 0xcb, 0xeb, 0x3b}},
    {0xf1a200, 5, {0x0f, 0x85, 0x04, 0xff, 0xff}, nullptr, {0xe9, 0x05, 0xff, 0xff, 0xff}},
    {0xf17759, 5, {0x75, 0x63, 0xc7, 0x45, 0xb8}, nullptr, {0xeb, 0x63, 0xc7, 0x45, 0xb8}},
    // After loading, a guest asks the host for shared items. The answer first empties every item list
    // of the guest; floor items are the guest's own and never shared, so that list stays.
    {0x10c53fc, 4, {0xc5, 0xf8, 0x11, 0x00}, nullptr, {0x0f, 0x1f, 0x40, 0x00}},
    // Floor items of a guest get their own number too; without it all of them count as the same item.
    {0xf1746d, 5, {0x74, 0x29, 0x41, 0x83, 0xbf}, nullptr, {0x74, 0x00, 0x41, 0x83, 0xbf}},
};
static bool s_rules_ready = false;

static void SetCoopRules(bool invited) {
    if (!s_rules_ready || invited == s_coop_respawn) {
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    bool ok = true;
    for (const RuleChange& rule : RULE_CHANGES) {
        const u64 target = reinterpret_cast<u64>(rule.hook);
        std::memcpy(jump + 6, &target, sizeof(target));
        const u8* change = rule.hook != nullptr ? jump : rule.change;
        ok &= Write(s_game_base + rule.offset, invited ? change : rule.original, rule.size);
    }
    s_coop_respawn = invited;
    LOG_INFO(shadNet, "DS3 co-op: invited rules={} written={}", invited, ok);
}

static void HookCoopRespawn() {
    for (const RuleChange& rule : RULE_CHANGES) {
        if (std::memcmp(reinterpret_cast<void*>(s_game_base + rule.offset), rule.original,
                        rule.size) != 0) {
            LOG_ERROR(shadNet, "DS3 co-op: unexpected game data, nothing changed");
            return;
        }
    }
    s_rules_ready = true;
    if (!s_split_join) {
        SetCoopRules(true);
    }
}

// Our bonfire scripts ask functions 40 and 41 instead of "is this a guest" and "is co-op running".
// The game answers 0 to those; give the real answer unless the session started with an invite.
static constexpr u64 TALK_SLOT_OFFSET = 0x48354c8;
static constexpr u64 TALK_FUNCTION_OFFSET = 0x182eb10; // (result, talk, call)
using TalkFunction = u8* (*)(u8*, u8*, u8*);

static u8* OnTalkFunction(u8* result, u8* talk, u8* call) {
    static constexpr s32 ASK_GUEST = 40, ASK_COOP = 41, ASK_KNEEL = 42, ASK_KNELT = 43, HAS_EFFECT = 60;
    const s32 id = (*reinterpret_cast<s32 (***)(u8*)>(call))[2](call);
    u8* out = reinterpret_cast<TalkFunction>(s_game_base + TALK_FUNCTION_OFFSET)(result, talk, call);
    // Level up at the Fire Keeper: her script waits until the player kneels, which the game only does
    // in one's own world. An invited guest gets "yes" to all three questions of that wait.
    if (id == ASK_KNEEL || id == ASK_KNELT || id == HAS_EFFECT) {
        static u64 kneel_until = 0; // her script asked just now; other scripts also use HAS_EFFECT
        const bool guest = s_coop_respawn && IsGuest();
        const u64 now = sceKernelGetProcessTime();
        if (id == ASK_KNEEL) {
            kneel_until = now + 1000000;
            *reinterpret_cast<s32*>(result) = guest || IsFlagSet(74000135);
        } else if (id == ASK_KNELT) {
            *reinterpret_cast<s32*>(result) = guest || (IsFlagSet(74000137) && IsFlagSet(74000138));
        } else if (guest && now < kneel_until) {
            *reinterpret_cast<s32*>(result) = 1;
            *reinterpret_cast<s32*>(result + 0x8) = 2; // whole number, like the game's default answer
        }
        return out;
    }
    if (s_coop_respawn || (id != ASK_GUEST && id != ASK_COOP)) {
        return out;
    }
    s32 answer = talk[0x25];
    if (id == ASK_COOP) {
        const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
        const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
        const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
        answer = (net && *reinterpret_cast<const u64*>(net + 0x100) !=
                             *reinterpret_cast<const u64*>(net + 0xf8)) ||
                 (session && *reinterpret_cast<const s32*>(session + 0x18) > 1);
    }
    *reinterpret_cast<s32*>(result) = answer;
    return out;
}

// Diagnostic for guests at the Fire Keeper: which talk commands run and the flags her script reads.
static constexpr u64 TALK_COMMAND_SLOT_OFFSET = 0x48354f0;
static constexpr u64 TALK_COMMAND_OFFSET = 0x1834e90; // (talk, call)

static u64 OnTalkCommand(u8* talk, u8* call) {
    static s32 last = -1;
    const s32 id = (*reinterpret_cast<s32 (***)(u8*)>(call))[3](call);
    if (id != last && s_here_map == 0x28000000) { // Firelink Shrine
        last = id;
        LOG_INFO(shadNet, "DS3 talk: command {} talk={:#x}", id, reinterpret_cast<u64>(talk) & 0xffffff);
    }
    return reinterpret_cast<u64 (*)(u8*, u8*)>(s_game_base + TALK_COMMAND_OFFSET)(talk, call);
}

static void LogTalkFlags() {
    static constexpr s32 FLAGS[] = {131,  1000, 1001, 1002,     1015,     1016,     1017,     1018,
                                    1019, 2051, 6000, 74000100, 74000121, 74000136, 74000137, 74000138,
                                    50006020};
    static u32 last = ~0u;
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    if (now < next || s_here_map != 0x28000000) {
        return;
    }
    next = now + 500000;
    u32 set = 0;
    std::string text;
    for (u32 i = 0; i < std::size(FLAGS); i++) {
        if (IsFlagSet(FLAGS[i])) {
            set |= 1u << i;
            text += fmt::format(" {}", FLAGS[i]);
        }
    }
    if (set != last) {
        last = set;
        LOG_INFO(shadNet, "DS3 talk: guest={} flags set:{}", IsGuest(), text);
    }
}

static void HookTalk() {
    const u64 command = s_game_base + TALK_COMMAND_OFFSET;
    const u64 command_hook = reinterpret_cast<u64>(&OnTalkCommand);
    const u64 command_slot = s_game_base + TALK_COMMAND_SLOT_OFFSET;
    LOG_INFO(shadNet, "DS3 talk: command log={}",
             *reinterpret_cast<const u64*>(command_slot) == command &&
                 Write(command_slot, &command_hook, sizeof(command_hook)));
    const u64 original = s_game_base + TALK_FUNCTION_OFFSET;
    const u64 hook = reinterpret_cast<u64>(&OnTalkFunction);
    const u64 slot = s_game_base + TALK_SLOT_OFFSET;
    const bool ok = *reinterpret_cast<const u64*>(slot) == original && Write(slot, &hook, sizeof(hook));
    LOG_INFO(shadNet, "DS3 bonfire: rules per session={}", ok);
}

struct CustomItem {
    s32 id;
    const char16_t *name, *brief, *text;
};
static constexpr CustomItem ITEMS[] = {
    {HOST_ITEM_ID, u"Host Crystal", u"Open your world to friends",
     u"Co-op item.\nOpen your world to friends,\nwith or without a password.\n\nUse it again to close your world."},
    {JOIN_ITEM_ID, u"Join Crystal", u"Join a friend's open world",
     u"Co-op item.\nLook for friends with an open world\nand join them."},
    {LEAVE_ITEM_ID, u"Leave Crystal", u"Leave, or send everyone home",
     u"Co-op item.\nLeave your friend's world.\nAs the host, send everyone home."}};

// Item texts: ours for the co-op items, otherwise the same four categories the game tries.
static const char16_t* ItemText(void* messages, s32 id, const u32 (&categories)[4],
                                const char16_t* CustomItem::*ours, u64 missing) {
    for (const CustomItem& item : ITEMS) {
        if (item.id == id) {
            return item.*ours;
        }
    }
    const auto lookup = reinterpret_cast<const char16_t* (*)(void*, u32, u32, s32)>(
        s_game_base + TEXT_LOOKUP_OFFSET);
    for (const u32 category : categories) {
        if (const char16_t* text = messages ? lookup(messages, 0, category, id) : nullptr) {
            return text;
        }
    }
    return reinterpret_cast<const char16_t*>(s_game_base + missing);
}

static void* Messages() {
    return *reinterpret_cast<void**>(s_game_base + 0x4aec408);
}

static const char16_t* OnItemName(void* messages, s32 id) {
    return ItemText(messages, id, {0x6f, 0x0a, 0xd2, 0xfa}, &CustomItem::name, 0x412db34);
}

static const char16_t* OnItemShortText(const s32* id) {
    return ItemText(Messages(), *id, {0x6e, 0x14, 0xd9, 0x101}, &CustomItem::brief,
                    0x412db4c);
}

static const char16_t* OnItemLongText(const s32* id) {
    return ItemText(Messages(), *id, {0x64, 0x18, 0xdd, 0x105},
                    &CustomItem::text, 0x412db64);
}

static bool HookItemTexts() {
    static constexpr u8 NAME[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x41,
                                  0x89, 0xf6, 0x31, 0xf6, 0xba, 0x6f, 0x00, 0x00};
    static constexpr u8 SHORT[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x48,
                                   0x8b, 0x1d, 0xaa, 0xc5, 0x3a, 0x03, 0x49, 0x89};
    static constexpr u8 LONG[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x48,
                                  0x8b, 0x1d, 0xea, 0xc4, 0x3a, 0x03, 0x49, 0x89};
    const struct {
        u64 offset;
        const u8* code;
        const void* hook;
    } hooks[] = {{0x172c0a0, NAME, reinterpret_cast<const void*>(&OnItemName)},
                 {0x173fe50, SHORT, reinterpret_cast<const void*>(&OnItemShortText)},
                 {0x173ff10, LONG, reinterpret_cast<const void*>(&OnItemLongText)}};
    for (const auto& h : hooks) {
        if (std::memcmp(reinterpret_cast<void*>(s_game_base + h.offset), h.code, 16) != 0) {
            LOG_ERROR(shadNet, "DS3 item: unexpected game data, no host item");
            return false;
        }
    }
    bool ok = true;
    for (const auto& h : hooks) {
        u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
        std::memcpy(jump + 6, &h.hook, sizeof(h.hook));
        ok &= Write(s_game_base + h.offset, jump, sizeof(jump));
    }
    LOG_INFO(shadNet, "DS3 item: texts={}", ok);
    return ok;
}

static u8* GoodsRow(s32 id) {
    alignas(16) u8 row[0x40]{};
    reinterpret_cast<void (*)(u8*, s32)>(s_game_base + 0x173fb60)(row, id);
    return *reinterpret_cast<u8**>(row + 8);
}

static bool HasGoods(const u8* inventory, s32 id) {
    const u32 count = *reinterpret_cast<const u32*>(inventory + 0x230) + 1;
    const u32 first = *reinterpret_cast<const u32*>(inventory + 0x1cc);
    const u8* a = *reinterpret_cast<u8* const*>(inventory + 0x200);
    const u8* b = *reinterpret_cast<u8* const*>(inventory + 0x1f0);
    for (u32 i = 0; i < count && i < 8192; i++) {
        const u8* entry = i < first ? a + i * 16 : b + (i - first) * 16;
        if (*reinterpret_cast<const u32*>(entry) != 0 &&
            *reinterpret_cast<const u32*>(entry + 4) == (0x40000000u | id)) {
            return true;
        }
    }
    return false;
}

// Fills the unused item slots as soon as the game's item data is loaded, before a character is.
static bool PrepareItems() {
    static constexpr u64 ROW_SIZE = 0x80;
    static constexpr u64 NO_MENU = 0x3f; // opmeMenuType: the crystal's own yes/no box
    const u8* params = *reinterpret_cast<u8**>(s_game_base + PARAM_REPOSITORY_OFFSET);
    if (!s_host_item || params == nullptr || *reinterpret_cast<const s32*>(params + 0x148) == 0 ||
        *reinterpret_cast<u8* const*>(params + 0x150) == nullptr) {
        return false;
    }
    const u8* crystal = GoodsRow(CRYSTAL_ID);
    if (crystal == nullptr) {
        return false;
    }
    s32 sort = *reinterpret_cast<const s32*>(crystal + 0x1c);
    bool ok = true;
    for (const CustomItem& item : ITEMS) {
        u8* ours = GoodsRow(item.id);
        sort++;
        if (ours != nullptr && *reinterpret_cast<const s32*>(ours + 0x1c) == sort) {
            continue; // done already; checked again in case the game reloads its data
        }
        u8 row[ROW_SIZE];
        std::memcpy(row, crystal, sizeof(row));
        const s32 no_question = 0;
        row[NO_MENU] = 0;
        std::memcpy(row + 0x24, &no_question, sizeof(no_question));
        std::memcpy(row + 0x1c, &sort, sizeof(sort));
        const bool written = ours != nullptr && Write(reinterpret_cast<u64>(ours), row, sizeof(row));
        LOG_INFO(shadNet, "DS3 item: {} prepared={} character loaded={}", item.id, written,
                 GetPlayer().chr != nullptr);
        ok &= written;
    }
    return ok;
}

// Test setting "boss_again": forget that Vordt was beaten, and nothing else in the world. His
// scripts read this while the area loads, so he is there after the next load.
static bool s_boss_again = false;

static void BringVordtBack() {
    static constexpr s32 DEFEATED = 13000800, STARTED = 13000801;
    static constexpr u64 SET_FLAG_OFFSET = 0xb645f0; // (manager, flag, state, 0)
    static constexpr u8 SET_FLAG_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                           0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec};
    const u64 set_flag = s_game_base + SET_FLAG_OFFSET;
    if (!s_boss_again || !IsFlagSet(DEFEATED)) {
        return;
    }
    if (std::memcmp(reinterpret_cast<void*>(set_flag), SET_FLAG_CODE, sizeof(SET_FLAG_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 boss: unexpected game data, Vordt stays dead");
        return;
    }
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    for (const s32 flag : {DEFEATED, STARTED}) {
        reinterpret_cast<void (*)(u8*, s32, s32, s32)>(set_flag)(manager, flag, 0, 0);
    }
    const bool back = !IsFlagSet(DEFEATED) && !IsFlagSet(STARTED);
    LOG_INFO(shadNet, "DS3 boss: Vordt flags cleared={}", back);
    if (back) {
        LOG_NOTIFICATION(shadNet, "Vordt is back. Quit to the title screen and load again");
    }
}

// Gives the co-op items once the character has been in the world for a while.
static void GiveHostItem() {
    static constexpr u64 SETTLE = 8000000;
    static constexpr u64 ADD_OFFSET = 0xc44b40; // (inventory, type, id, amount, 1, 0) -> slot or -1
    static u8* last = nullptr;
    static u64 since = 0;
    const bool prepared = PrepareItems();
    const PlayerState player = GetPlayer();
    const u64 now = sceKernelGetProcessTime();
    if (!prepared || player.chr != last) {
        last = player.chr;
        since = now;
        return;
    }
    if (since == 0 || player.chr == nullptr || *player.hp <= 0 || now - since < SETTLE ||
        !IsLocalPlayerAlone(player.chr)) {
        return;
    }
    since = 0; // once per loaded character
    LOG_INFO(shadNet, "DS3 boss: defeated flags 13000800={} 13000890={}", IsFlagSet(13000800),
             IsFlagSet(13000890));
    BringVordtBack();
    const u8* own = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    u8* data = own ? *reinterpret_cast<u8* const*>(own + 0x10) : nullptr;
    if (data == nullptr) {
        LOG_ERROR(shadNet, "DS3 item: inventory not found");
        return;
    }
    u8* inventory = data + 0x228;
    for (const CustomItem& item : ITEMS) {
        if (HasGoods(inventory, item.id)) {
            LOG_INFO(shadNet, "DS3 item: {} already there", item.id);
            continue;
        }
        const s32 slot = reinterpret_cast<s32 (*)(u8*, s32, s32, s32, s32, s32)>(
            s_game_base + ADD_OFFSET)(inventory, 0x40000000, item.id, 1, 1, 0);
        LOG_INFO(shadNet, "DS3 item: {} added, slot={} found={}", item.id, slot,
                 HasGoods(inventory, item.id));
    }
}

// Boss fights: a player who dies waits outside (the fog cannot be used) while somebody else still
// fights. When nobody fights any more, the boss gets its full health back and the fog opens.
struct Boss {
    s32 defeated, entered, guest_entered; // flags
    s32 button;                           // ActionButtonParam row of the fog
    s32 entity;
};
static constexpr Boss BOSSES[] = {
    {13000800, 13005805, 13005806, 3001800, 3000800},
    {13000830, 13005855, 13005856, 3001830, 3000830},
    {13010800, 13015805, 13015806, 3011800, 0},
    {13100800, 13105805, 13105806, 3101800, 3100800},
    {13200800, 13205805, 13205806, 3201800, 3200800},
    {13200850, 13205855, 13205856, 3201850, 3205850},
    {13300800, 13305805, 13305806, 3301800, 3305800},
    {13300850, 13305855, 13305856, 3301850, 3305850},
    {13410830, 13415835, 13415836, 3411830, 0},
    {13500800, 13505805, 13505806, 3501800, 3505800},
    {13700800, 13705805, 13705806, 3701800, 3700800},
    {13700850, 13705855, 13705856, 3701850, 3705850},
    {13800830, 13805835, 13805836, 3801830, 0},
    {13900800, 13905805, 13905806, 3901800, 3900800},
    {14000800, 14005805, 14005822, 4001800, 4000800},
    {14000830, 14005835, 14005836, 4001830, 4000830},
    {14100800, 14105805, 14105806, 4101800, 4100800},
    {14500800, 14505805, 14505806, 4501800, 4505800},
    {14500860, 14505865, 14505866, 4501860, 4505860},
    {15000800, 15005805, 15005806, 5001800, 5005800},
    {15100800, 15105805, 15105806, 5101800, 5105800},
    {15100850, 15105855, 15105856, 5101850, 5105850},
    {15110800, 15115805, 0, 5111800, 5115800},
};
static bool s_boss_rules = false;
static bool s_fighting = false;     // our player is in the fight and alive
static u64 s_other_fighting_at = 0; // last message from a player who fights

static void ClearFlag(s32 flag) {
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    if (flag != 0 && IsFlagSet(flag)) {
        reinterpret_cast<void (*)(u8*, s32, s32, s32)>(s_game_base + 0xb645f0)(manager, flag, 0, 0);
    }
}

static void LockFog(const Boss& boss, bool lock) {
    const bool ok = MoveButton(boss.button, -0.25f, lock);
    LOG_INFO(shadNet, "DS3 boss: fog {} locked={} written={}", boss.button, lock, ok);
}

static void RestoreBoss(const Boss& boss) {
    static constexpr s32 FLAG_TO_ENTITY = 10000000;
    for (const s32 entity : {boss.entity, boss.defeated - FLAG_TO_ENTITY}) {
        s32 id = entity;
        u8* chr = id > 0 ? reinterpret_cast<u8* (*)(s32*)>(s_game_base + 0xb60db0)(&id) : nullptr;
        const PlayerState enemy = StateOf(chr);
        if (enemy.chr != nullptr && enemy.hp[0] > 0) {
            LOG_INFO(shadNet, "DS3 boss: {} hp {} -> {}", entity, enemy.hp[0], enemy.hp[1]);
            const_cast<s32*>(reinterpret_cast<const s32*>(enemy.hp))[0] = enemy.hp[1];
        }
    }
}

// What the game's script command "display boss health bar, off" does: empty the three bar slots.
// The boss script shows the bar only once per load, so keep it for the next try.
static constexpr u64 BAR_SLOTS = 0x1b78, BAR_SLOT_SIZE = 0x98;
static u8 s_hidden_bars[3 * BAR_SLOT_SIZE];
static bool s_bars_hidden = false;

static void ShowBossBarAgain() {
    u8* menu = *reinterpret_cast<u8**>(s_game_base + MENU_MAN_OFFSET);
    if (!std::exchange(s_bars_hidden, false) || menu == nullptr) {
        return;
    }
    const bool empty = *reinterpret_cast<const s32*>(menu + BAR_SLOTS) == -1;
    if (empty) {
        std::memcpy(menu + BAR_SLOTS, s_hidden_bars, sizeof(s_hidden_bars));
    }
    LOG_INFO(shadNet, "DS3 boss: health bar shown again={}", empty);
}

static void HideBossBar() {
    static constexpr u64 SLOTS = BAR_SLOTS, SLOT_SIZE = BAR_SLOT_SIZE;
    static constexpr s32 EMPTY[] = {-1, -1, 0, 0};
    u8* menu = *reinterpret_cast<u8**>(s_game_base + MENU_MAN_OFFSET);
    if (menu == nullptr) {
        return;
    }
    std::memcpy(s_hidden_bars, menu + SLOTS, sizeof(s_hidden_bars));
    s_bars_hidden = *reinterpret_cast<const s32*>(menu + SLOTS) != -1;
    for (u64 i = 0; i < 3; i++) {
        u8* slot = menu + SLOTS + i * SLOT_SIZE;
        std::memset(slot + 0x10, 0, SLOT_SIZE - 0x10);
        std::memcpy(slot, EMPTY, sizeof(EMPTY));
    }
}

static void UpdateBossFight() {
    static constexpr u64 OTHER_TIMEOUT = 3000000, EMPTY_TIME = 4000000;
    static const Boss* fight = nullptr;
    static bool waiting = false;
    static u64 empty_since = 0;
    const PlayerState player = GetPlayer();
    const u64 now = sceKernelGetProcessTime();
    const bool phantoms = !s_coop_respawn && !IsLocalPlayerAlone(player.chr); // original rules
    if (player.chr == nullptr) {
        s_bars_hidden = false; // loading: the script shows the bar itself, and the boss is a new one
    }
    if (!s_boss_rules || player.chr == nullptr || phantoms) {
        if (waiting && fight != nullptr) {
            LockFog(*fight, false);
        }
        fight = nullptr;
        waiting = s_fighting = s_fight_active = false;
        return;
    }
    const auto running = [](const Boss& b) {
        return BonfireMap(b.defeated - 10000000) == s_here_map && IsFlagSet(b.entered) &&
               !IsFlagSet(b.defeated);
    };
    if (fight == nullptr) {
        const Boss* found = std::find_if(std::begin(BOSSES), std::end(BOSSES), running);
        if (found == std::end(BOSSES)) {
            return;
        }
        fight = found;
        empty_since = 0;
        s_fight_active = true;
        ShowBossBarAgain();
        LOG_INFO(shadNet, "DS3 boss: fight {} running, guest={}", fight->defeated, IsGuest());
    }
    const auto finish = [&](const char* why) {
        LOG_INFO(shadNet, "DS3 boss: fight {} over, {}", fight->defeated, why);
        if (waiting) {
            LockFog(*fight, false);
        }
        ClearFlag(fight->guest_entered);
        fight = nullptr;
        waiting = s_fighting = s_fight_active = false;
    };
    if (!running(*fight)) {
        finish(IsFlagSet(fight->defeated) ? "boss dead" : "left");
        return;
    }
    const bool dead = *player.hp <= 0;
    if (s_fighting && dead) {
        s_fighting = false;
        waiting = true;
        LockFog(*fight, true);
        if (now - s_other_fighting_at < OTHER_TIMEOUT) {
            LOG_NOTIFICATION(shadNet, "Waiting until the boss fight is over");
        }
    } else if (!waiting && !dead) {
        s_fighting = !IsGuest() || IsFlagSet(fight->guest_entered);
    }
    if (s_fighting || now - s_other_fighting_at < OTHER_TIMEOUT) {
        empty_since = 0;
    } else if (empty_since == 0) {
        empty_since = now;
    } else if (now - empty_since > EMPTY_TIME && !dead) {
        RestoreBoss(*fight);
        HideBossBar();
        ClearFlag(fight->entered);
        LOG_INFO(shadNet, "DS3 boss: health bar hidden");
        LOG_NOTIFICATION(shadNet, "The boss is back to full health");
        finish("everybody died");
    }
}

// Leave Crystal. A guest runs the game's own "sent home" step (OnBeThxKickOut). The host asks every
// guest to do that with our own packet, because the game's menu fails once a guest has respawned.
static void GoHome(bool by_host) {
    UseOwnFirelink();
    static constexpr u64 SENT_HOME_OFFSET = 0xb33a60; // (unused, script events)
    static constexpr u8 SENT_HOME_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x53, 0x50, 0x48, 0x89,
                                            0xf3, 0xf6, 0x43, 0x64, 0x01, 0x75, 0x5a, 0x31};
    const u64 step = s_game_base + SENT_HOME_OFFSET;
    const u8* lua = *reinterpret_cast<u8**>(s_game_base + LUA_EVENT_OFFSET);
    u8* events = lua ? *reinterpret_cast<u8* const*>(lua + 0x8) : nullptr;
    if (events == nullptr ||
        std::memcmp(reinterpret_cast<void*>(step), SENT_HOME_CODE, sizeof(SENT_HOME_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 leave: unexpected game data, nothing done");
        return;
    }
    LOG_INFO(shadNet, "DS3 leave: going home, flags={:02x} by host={}", events[0x64], by_host);
    if (!by_host) { // the same step without its message and 5 second wait
        if ((events[0x64] & 1) == 0) {
            reinterpret_cast<void (*)(u8*, s32, u64, s32, s32, s32, float)>(
                s_game_base + 0xafb580)(events, 0xfce, s_game_base + 0x41688b3, 0, 1, 1, 0.1f);
            events[0x63] = 1;
            events[0x64] |= 1;
        }
        return;
    }
    reinterpret_cast<void (*)(void*, u8*)>(step)(nullptr, events);
}

// Setting "travel_together": the host picks a bonfire while friends are here. They are sent home, the
// host travels as usual when alone, then invites them again; their PS4 accepts that by itself.
static bool s_travel_together = false;
static bool s_travel_direct = false; // "travel_direct": guests load the new area at once, not their own first
// "travel_stay", unfinished: also keep the session while loading. It survives, but the players do not
// see each other afterwards (their characters are probably only created when somebody joins).
static bool s_travel_stay = false;
static constexpr u64 REJOIN_WAIT = 180000000;
static constexpr u64 TRIP_TIME = 60000000;
static struct {
    s32 bonfire = 0, point = -1;
    u64 asked = 0, alone_since = 0, left = 0, arrived = 0, last_tick = 0;
    bool loaded = false; // the loading screen has been seen
    s32 version = 0;     // of the map we go to
    std::vector<std::string> guests;
} s_trip; // game thread

// "travel_stay": the game sets a remote player up only when somebody joins, and a load undoes that.
// Remember everybody before the load and repeat the same steps after it, on each console by itself.
struct Member {
    s32 handle, role, first, second;
    u8 kind;
};
static std::vector<Member> s_members; // game thread
static u64 s_members_at = 0, s_members_tick = 0, s_members_ready = 0;
static bool s_members_loaded = false;
static std::atomic<bool> s_players_back{false}; // everybody is set up again after a load
static std::vector<std::string> s_invite_again; // host: the load went wrong, use the normal way
static void GoHome(bool by_host);
static bool InSession();

static u8* PlayerOf(s32 handle) {
    const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
    const u8* list = world ? *reinterpret_cast<u8* const*>(world + 0x40) : nullptr;
    for (s32 i = 0; list != nullptr && i < *reinterpret_cast<const s32*>(world + 0x38); i++) {
        u8* chr = *reinterpret_cast<u8* const*>(list + i * 0x38);
        if (chr != nullptr && *reinterpret_cast<const s32*>(chr + 0x8) == handle) {
            return chr;
        }
    }
    return nullptr;
}

static void RememberPlayers() {
    s_members.clear();
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    const u8* local = GetPlayer().chr;
    for (s32 i = 0; session != nullptr && i < 6; i++) {
        const s32* entry = reinterpret_cast<const s32*>(session + 0x20 + i * 0x1c);
        u8* chr = entry[0] != -1 ? PlayerOf(entry[0]) : nullptr;
        if (chr == nullptr || chr == local) {
            continue;
        }
        const u8* own = (*reinterpret_cast<u8* (***)(u8*)>(chr))[0x1c0 / 8](chr);
        s_members.push_back({entry[0], *reinterpret_cast<const s32*>(chr + 0x70), entry[3], entry[4],
                             own ? own[0xfc] : u8{0}});
        LOG_INFO(shadNet, "DS3 trip: remember player {:#x} role={} kind={}", entry[0],
                 s_members.back().role, s_members.back().kind);
    }
    s_members_at = s_members_tick = sceKernelGetProcessTime();
    s_members_ready = 0;
    s_members_loaded = false;
}

static void RestorePlayers() {
    static constexpr u64 SETUP_OFFSET = 0x1094fc0;    // (handle, &role, kind) -> character
    static constexpr u64 ENABLE_OFFSET = 0x1071330;   // (character)
    static constexpr u64 REGISTER_OFFSET = 0xd6b3f0;  // (session, handle, &role, 2, a, b, 0)
    static constexpr u64 LOAD_TIME = 90000000, SETTLE = 1500000, GIVE_UP = 12000000;
    const u64 now = sceKernelGetProcessTime();
    if (!s_invite_again.empty() && !InSession() && UpdateHere()) {
        for (const std::string& name : s_invite_again) {
            std::thread(SendInvite, s_pad_user.load(), name).detach();
        }
        s_invite_again.clear();
    }
    if (s_members.empty()) {
        return;
    }
    s_members_loaded |= now - std::exchange(s_members_tick, now) > 1000000; // loading stops us
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    const s32 state = net ? *reinterpret_cast<const s32*>(net + 0x124) : 0;
    if (now - s_members_at > LOAD_TIME || (s_members_loaded && state != 3 && state != 6)) {
        LOG_INFO(shadNet, "DS3 trip: players not set up again, state={}", state);
        s_members.clear();
        return;
    }
    const PlayerState player = GetPlayer();
    if (!s_members_loaded || !UpdateHere() || player.chr == nullptr) {
        s_members_ready = 0;
        return;
    }
    if (s_members_ready == 0) {
        s_members_ready = now;
    }
    if (now - s_members_ready < SETTLE) {
        return;
    }
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    static u64 next_try = 0;
    if (now < next_try) {
        return;
    }
    next_try = now + 500000;
    std::erase_if(s_members, [&](const Member& member) {
        u8* there = PlayerOf(member.handle);
        const bool ready = there != nullptr &&
                           (*reinterpret_cast<bool (***)(u8*)>(there))[0x1b0 / 8](there);
        static std::string last;
        const std::string text = fmt::format("{:#x} exists={} ready={}", member.handle, there != nullptr, ready);
        if (text != last) {
            last = text;
            LOG_INFO(shadNet, "DS3 trip: player {}", text);
        }
        s32 role = member.role;
        u8* chr = ready ? reinterpret_cast<u8* (*)(s32, s32*, s32)>(s_game_base + SETUP_OFFSET)(
                              member.handle, &role, static_cast<s8>(member.kind)) : nullptr;
        if (chr == nullptr || session == nullptr) {
            return false; // try again
        }
        LOG_INFO(shadNet, "DS3 trip: player {:#x} set up again", member.handle);
        reinterpret_cast<void (*)(u8*)>(s_game_base + ENABLE_OFFSET)(chr);
        const __m128 spot = _mm_set_ps(1.0f, player.spot[2], player.spot[1], player.spot[0]);
        const __m128 turn = _mm_set_ps(1.0f, 0.0f, 0.0f, 0.0f);
        (*reinterpret_cast<void (***)(u8*, s32, __m128, __m128)>(chr))[0x4c0 / 8](chr, 1, spot, turn);
        *reinterpret_cast<u16*>(chr + 0x137d) = 1;
        reinterpret_cast<void (*)(u8*, s32, s32*, s32, s32, s32, s32)>(s_game_base + REGISTER_OFFSET)(
            session, *reinterpret_cast<const s32*>(chr + 0x8), &role, 2, member.first, member.second, 0);
        return true;
    });
    if (s_members.empty()) {
        s_players_back = true;
        return;
    }
    if (now - s_members_ready < GIVE_UP) {
        return;
    }
    LOG_INFO(shadNet, "DS3 trip: player did not come back, joining again instead");
    s_trip_until = 0;
    if (IsGuest()) {
        {
            std::scoped_lock lk{s_world_mutex};
            s_joining = s_last_host;
            s_joining_until = now + REJOIN_WAIT;
        }
        GoHome(false);
    } else {
        s_invite_again = s_guests;
    }
    s_members.clear();
}

struct TripPacket {
    u32 magic;
    s32 bonfire; // 0: go home and follow later
    s32 version;
};

static s32 MapVersion(u32 map) {
    const u8* maps = *reinterpret_cast<u8**>(s_game_base + MAP_LIST_OFFSET);
    const u8* list = maps ? *reinterpret_cast<u8* const*>(maps + 0x10) : nullptr;
    const s32 count = list ? *reinterpret_cast<const s32*>(list + 0x18) : 0;
    const u8* entries = list ? *reinterpret_cast<u8* const*>(list + 0x20) : nullptr;
    for (s32 i = 0; i < count; i++) {
        if (*reinterpret_cast<const u32*>(entries + i * 0x70 + 0x8) == map) {
            return *reinterpret_cast<const s32*>(entries + i * 0x70 + 0x64);
        }
    }
    return 0;
}

// Version of the map a trip goes to. The travel menu picks it with "point"; the map list still holds
// the version of an earlier visit. 0: unknown, the guest then follows after the host has arrived.
static s32 TripVersion(s32 bonfire, s32 point) {
    const u32 map = BonfireMap(bonfire);
    const s32 base = (map >> 24) * 1000000 + (map >> 16 & 0xff) * 10000;
    const s32 listed = MapVersion(map);
    const s32 version = point >= 0 && point < 10000 ? base + point : listed == base ? base : 0;
    LOG_INFO(shadNet, "DS3 trip: point {} listed version {} using {}", point, listed, version);
    return version;
}

static void Warp(s32 bonfire, s32 point) {
    reinterpret_cast<void (*)(u64, s32, s32)>(s_game_base + WARP_OFFSET)(0, bonfire, point);
}

// Guest: load the host's new area right away. UpdateTravel puts our own home bonfire back on arrival.
static bool FollowDirectly(const TripPacket& trip) {
    static u64 last = 0;
    const u64 now = sceKernelGetProcessTime();
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    const u32 map = BonfireMap(trip.bonfire);
    if (last != 0 && now - last < 15000000) {
        return true; // a repeat of the message we already follow
    }
    if (data == nullptr || map == 0 || !SetMapVersion(map, trip.version)) {
        return false;
    }
    last = now;
    LOG_INFO(shadNet, "DS3 trip: following to {}", trip.bonfire);
    s_home_bonfire = *reinterpret_cast<const s32*>(data + 0xacc);
    s_travel_map = map;
    s_arrived = 0;
    s_warp_started = now;
    s_following = true;
    s_trip_until = s_travel_stay ? now + TRIP_TIME : 0;
    if (s_travel_stay) {
        RememberPlayers();
    }
    Warp(trip.bonfire, -1);
    return true;
}

static void OnBonfireTravel(u64, s32 bonfire, s32 point) {
    const PlayerState player = GetPlayer();
    if (!s_coop_respawn || player.chr == nullptr || IsLocalPlayerAlone(player.chr)) {
        Warp(bonfire, point);
        return;
    }
    LOG_INFO(shadNet, "DS3 trip: bonfire {} picked, guest={} friends={}", bonfire, IsGuest(), s_guests.size());
    if (IsGuest()) { // only the host can take everybody along
        LOG_NOTIFICATION(shadNet, "Only the host can travel. Going back to your world");
        s_left_by_choice = true;
        s_home_wanted = true;
        GoHome(false);
        return;
    }
    s_trip = {};
    s_trip.bonfire = bonfire;
    s_trip.point = point;
    s_trip.asked = sceKernelGetProcessTime();
    s_trip.guests = s_guests;
    s_trip.version = s_travel_direct ? TripVersion(bonfire, point) : 0;
    LOG_NOTIFICATION(shadNet, "Travelling together");
}

static bool InSession() {
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    const s32 state = net ? *reinterpret_cast<const s32*>(net + 0x124) : 0;
    return state == 3 || state == 6; // host or guest
}

static void UpdateTrip() {
    static constexpr u64 ALONE = 500000, GIVE_UP = 40000000, LOADING = 120000000, SETTLE = 1000000;
    if (s_trip.asked == 0) {
        return;
    }
    const u64 now = sceKernelGetProcessTime();
    const bool paused = s_trip.last_tick != 0 && now - s_trip.last_tick > 1000000; // loading stops us
    s_trip.last_tick = now;
    const bool ready = UpdateHere();
    if (s_trip.left == 0 && s_trip.version != 0) {
        if (now - s_trip.asked > 1200000) { // the guests have been told by now
            LOG_INFO(shadNet, "DS3 trip: travelling to {} together", s_trip.bonfire);
            s_trip.left = now;
            s_trip_until = s_travel_stay ? now + TRIP_TIME : 0;
            if (s_travel_stay) {
                RememberPlayers();
            }
            Warp(s_trip.bonfire, s_trip.point);
        }
        return;
    }
    if (s_trip.left == 0) {
        const PlayerState player = GetPlayer();
        if (player.chr == nullptr || !IsLocalPlayerAlone(player.chr)) {
            s_trip.alone_since = 0;
            if (now - s_trip.asked > GIVE_UP) {
                LOG_NOTIFICATION(shadNet, "Could not travel together, a friend is still here");
                s_trip = {};
            }
        } else if (s_trip.alone_since == 0) {
            s_trip.alone_since = now;
        } else if (now - s_trip.alone_since > ALONE) {
            LOG_INFO(shadNet, "DS3 trip: alone, travelling to {}", s_trip.bonfire);
            s_trip.left = now;
            Warp(s_trip.bonfire, s_trip.point);
        }
        return;
    }
    s_trip.loaded |= paused || !ready;
    if (now - s_trip.left > LOADING) {
        LOG_NOTIFICATION(shadNet, "Your friends could not be invited again");
        s_trip = {};
    } else if (!s_trip.loaded || !ready || s_here_map != static_cast<u32>(BonfireMap(s_trip.bonfire))) {
        s_trip.arrived = 0;
    } else if (s_trip.arrived == 0) {
        s_trip.arrived = now;
    } else if (const PlayerState player = GetPlayer();
               s_trip.version != 0 && player.chr != nullptr && !IsLocalPlayerAlone(player.chr)) {
        LOG_INFO(shadNet, "DS3 trip: still together after {} s", (now - s_trip.left) / 1000000);
        s_trip = {};
    } else if (now - s_trip.arrived > (s_trip.version != 0 && InSession() ? 25000000 : SETTLE)) {
        s_trip_until = 0;
        for (const std::string& name : s_trip.guests) {
            LOG_INFO(shadNet, "DS3 trip: arrived, inviting {}", name);
            std::thread(SendInvite, s_pad_user.load(), name).detach();
        }
        s_trip = {};
    }
}

// Setting "shared_drops": enemy drops match. The host rolls them and marks them as shared, so the game
// sends each one to the guests itself (packet 0x2c); a guest makes no drops of its own.
static u64 OnEnemyDrop(u8* items, u8* entry, u64 c, u64 d, u64 e, u64 f) {
    static constexpr u64 CREATE_ITEM_OFFSET = 0xf19800; // (item manager, entry)
    static constexpr u64 FLAGS = 0x28;
    static constexpr u8 SHARED = 0x80;
    if (s_coop_respawn) {
        const bool guest = IsGuest();
        LOG_INFO(shadNet, "DS3 items: enemy drop type={} flags={:02x} guest={}",
                 *reinterpret_cast<const u32*>(entry) & 0xf, entry[FLAGS], guest);
        if (guest) {
            return 0;
        }
        const u8* player = GetPlayer().chr;
        if (player != nullptr && !IsLocalPlayerAlone(player)) {
            entry[FLAGS] |= SHARED;
        }
    }
    return reinterpret_cast<u64 (*)(u8*, u8*, u64, u64, u64, u64)>(s_game_base + CREATE_ITEM_OFFSET)(
        items, entry, c, d, e, f);
}

static u64 OnTakeItem(u8* items, const u32* id) {
    static constexpr u64 TAKE_ITEM_OFFSET = 0xf1a050;
    LOG_INFO(shadNet, "DS3 items: taking {:#x} guest={}", *id, IsGuest());
    return reinterpret_cast<u64 (*)(u8*, const u32*)>(s_game_base + TAKE_ITEM_OFFSET)(items, id);
}

// The glow of an enemy drop is an effect on the body, started once when the item is made. It can get
// lost when the body dies or changes later. Starting it again only refreshes a glow that is there.
static void RefreshDropGlow() {
    static constexpr u64 START_GLOW_OFFSET = 0xf15020; // (item)
    static constexpr u64 INTERVAL = 1000000;
    static constexpr u32 MAX_ITEMS = 256;
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    u8* items = *reinterpret_cast<u8**>(s_game_base + 0x4abae10);
    if (!s_coop_respawn || items == nullptr || now < next) {
        return;
    }
    next = now + INTERVAL;
    u8* item = *reinterpret_cast<u8**>(items + 0x38); // enemy drops
    for (u32 i = 0; item != nullptr && i < MAX_ITEMS; i++, item = *reinterpret_cast<u8**>(item)) {
        const bool on_body = (item[0x48] >> 4 & 3) == 0; // others have an effect of their own
        const bool first = *reinterpret_cast<u8* const*>(item + 0x18) == nullptr;
        if (on_body && first && (item[0x48] & 0x40) != 0) {
            reinterpret_cast<void (*)(u8*)>(s_game_base + START_GLOW_OFFSET)(item);
        }
    }
}

// Read-only: does the game look for items to pick up while we are a guest?
static u64 OnTakeItemStep(u8* step, u8* events, u8* time) {
    static constexpr u64 TAKE_STEP_OFFSET = 0xae2930;
    static s32 last = -1;
    if (const s32 guest = IsGuest(); guest != last) {
        last = guest;
        LOG_INFO(shadNet, "DS3 items: pick-up step runs, guest={}", guest);
    }
    RefreshDropGlow();
    static u64 next = 0;
    if (const u64 now = sceKernelGetProcessTime(); s_coop_respawn && now >= next) {
        next = now + 5000000;
        const u8* items = *reinterpret_cast<u8**>(s_game_base + 0x4abae10);
        std::string text;
        for (const u64 list : {0x18, 0x28, 0x38}) { // dropped by players, floor, enemies
            u32 count = 0, usable = 0, shared = 0;
            const u8* item = items ? *reinterpret_cast<u8* const*>(items + list) : nullptr;
            for (; item != nullptr && count < 512; item = *reinterpret_cast<u8* const*>(item)) {
                count++;
                usable += (item[0x48] & 0x40) != 0;
                shared += (item[0x48] & 0x80) != 0;
            }
            text += fmt::format(" {}/{}/{}", count, usable, shared);
        }
        static std::string last_text;
        if (text != last_text) {
            last_text = text;
            LOG_INFO(shadNet, "DS3 items: guest={} all/usable/shared: players, floor, enemies ={}", IsGuest(), text);
        }
    }
    return reinterpret_cast<u64 (*)(u8*, u8*, u8*)>(s_game_base + TAKE_STEP_OFFSET)(step, events, time);
}

// Floor items are made while an area loads. A guest gets none: besides the checks in RULE_CHANGES the
// game wants session data +0xe4 to be -1. Only lifted during this one call.
static u64 OnFloorItem(u8* items, u64 id, u8* event, u64 spot, u64 e, u64 f) {
    static constexpr u64 FLOOR_ITEM_OFFSET = 0xf1b070;
    static u32 calls = 0, made = 0;
    if (const u8* now_net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
        now_net != nullptr && *reinterpret_cast<const s32*>(now_net + 0x124) == 6) {
        s_guest_loads++;
    }
    static u64 next = 0;
    const u8* data = *reinterpret_cast<u8**>(s_game_base + SESSION_OFFSET);
    u8* session = data ? *reinterpret_cast<u8* const*>(data + 0xc68) : nullptr;
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    const s32 state = net ? *reinterpret_cast<const s32*>(net + 0x124) : -1;
    s32* block = session ? reinterpret_cast<s32*>(session + 0xe4) : nullptr;
    const s32 was = block ? *block : -1;
    const bool lift = s_coop_respawn && block != nullptr && was != -1;
    if (lift) {
        *block = -1;
    }
    const u8* before = *reinterpret_cast<u8**>(items + 0x28);
    const u64 result = reinterpret_cast<u64 (*)(u8*, u64, u8*, u64, u64, u64)>(
        s_game_base + FLOOR_ITEM_OFFSET)(items, id, event, spot, e, f);
    if (lift) {
        *block = was;
    }
    calls++;
    made += *reinterpret_cast<u8**>(items + 0x28) != before;
    if (const u64 now = sceKernelGetProcessTime(); calls <= 3 || now >= next) {
        next = now + 1000000;
        LOG_INFO(shadNet, "DS3 items: floor calls={} made={} state={} block={} invited={}", calls, made,
                 state, was, s_coop_respawn);
    }
    return result;
}

// The host answers a guest who finished loading. The game only sends items dropped by players after
// this; add the enemy drops that already lie here.
static u64 OnItemAnswer(u8* manager, u8* peer, s32 type, void* data, s32 size) {
    static constexpr u64 SEND_OFFSET = 0xee2650;
    static constexpr u64 LAST_ENEMY_DROP = 0x40; // of the item manager; +0x8 of an item is the newer one
    static constexpr u32 MAX_ITEMS = 256;
    const auto send = reinterpret_cast<u64 (*)(u8*, u8*, s32, void*, s32)>(s_game_base + SEND_OFFSET);
    const u64 result = send(manager, peer, type, data, size);
    const u8* items = *reinterpret_cast<u8**>(s_game_base + 0x4abae10);
    if (!s_coop_respawn || items == nullptr) {
        return result;
    }
    u32 sent = 0;
    for (u8* item = *reinterpret_cast<u8* const*>(items + LAST_ENEMY_DROP);
         item != nullptr && sent < MAX_ITEMS; item = *reinterpret_cast<u8**>(item + 0x8)) {
        struct {
            u32 kind = 0x40001; // "create this shared item"
            u32 unused = 0;
            u8 entry[0x98];
        } packet;
        static_assert(sizeof(packet) == 0xa0);
        item[0x48] |= 0x80; // shared
        std::memcpy(packet.entry, item + 0x20, sizeof(packet.entry));
        send(manager, peer, type, &packet, sizeof(packet));
        sent++;
    }
    LOG_INFO(shadNet, "DS3 items: sent {} earlier drops to a joining player", sent);
    return result;
}

static void HookItems() {
    static constexpr u64 TAKE_STEP_SLOT = 0x47a53e0;
    const struct {
        u64 call, original, stub, hook;
    } CALLS[] = {{0x1014581, 0xf19800, 0xfcb120, reinterpret_cast<u64>(&OnEnemyDrop)},
                 {0xd5f5e2, 0xf1b070, 0xfcb140, reinterpret_cast<u64>(&OnFloorItem)},
                 {0x10c51c6, 0xee2650, 0xfcb150, reinterpret_cast<u64>(&OnItemAnswer)},
                 {0xae2b81, 0xf1a050, 0xfcb130, reinterpret_cast<u64>(&OnTakeItem)},
                 {0xae2c1a, 0xf1a050, 0xfcb130, reinterpret_cast<u64>(&OnTakeItem)},
                 {0xae3058, 0xf1a050, 0xfcb130, reinterpret_cast<u64>(&OnTakeItem)}};
    u8 code[5] = {0xe8};
    const auto encode = [&code](u64 call, u64 target) {
        const s32 distance = static_cast<s32>(target - call - sizeof(code));
        std::memcpy(code + 1, &distance, sizeof(distance));
    };
    const u64 step = s_game_base + 0xae2930;
    bool known = *reinterpret_cast<const u64*>(s_game_base + TAKE_STEP_SLOT) == step;
    for (const auto& c : CALLS) {
        encode(c.call, c.original);
        known = known && std::memcmp(reinterpret_cast<void*>(s_game_base + c.call), code, sizeof(code)) == 0;
    }
    if (!known) {
        LOG_ERROR(shadNet, "DS3 items: unexpected game data, drops will not match");
        return;
    }
    bool ok = true;
    for (const auto& c : CALLS) {
        u8 stub[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
        std::memcpy(stub + 6, &c.hook, sizeof(c.hook));
        encode(c.call, c.stub);
        ok = ok && Write(s_game_base + c.stub, stub, sizeof(stub)) &&
             Write(s_game_base + c.call, code, sizeof(code));
    }
    const u64 hook = reinterpret_cast<u64>(&OnTakeItemStep);
    ok = ok && Write(s_game_base + TAKE_STEP_SLOT, &hook, sizeof(hook));
    LOG_INFO(shadNet, "DS3 items: hooks={}", ok);
}

// Loading another area makes the game leave the session first. Not during a trip together.
static bool OnTrip() {
    return sceKernelGetProcessTime() < s_trip_until;
}

static u64 OnSessionLeave(u8* manager) {
    static constexpr u64 LEAVE_OFFSET = 0xee2170, NOBODY_LEFT = 0x10bf6ae;
    static constexpr u64 NEW_MAP = 0x10cccf3; // the host walked into another map
    const u64 from = reinterpret_cast<u64>(__builtin_return_address(0)) - s_game_base;
    const bool stay = from == NEW_MAP ? s_coop_respawn : OnTrip() && from != NOBODY_LEFT;
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    LOG_INFO(shadNet, "DS3 trip: leave asked by {:#x} state={} staying={}", from,
             net ? *reinterpret_cast<const s32*>(net + 0x124) : -1, stay);
    return stay ? 0 : reinterpret_cast<u64 (*)(u8*)>(s_game_base + LEAVE_OFFSET)(manager);
}

static u64 OnSessionCleanup(u8* session) {
    static constexpr u64 CLEANUP_OFFSET = 0xd6d6c0;
    static constexpr u64 NEW_MAP = 0x10ccd06; // we walked into another map, host or guest
    const u64 from = reinterpret_cast<u64>(__builtin_return_address(0)) - s_game_base;
    const bool stay = from == NEW_MAP ? s_coop_respawn && InSession() : OnTrip();
    LOG_INFO(shadNet, "DS3 trip: cleanup asked by {:#x} staying={}", from, stay);
    return stay ? 0 : reinterpret_cast<u64 (*)(u8*)>(s_game_base + CLEANUP_OFFSET)(session);
}

static bool HookSessionLeave() {
    const struct {
        u64 call, original, stub, hook;
    } CALLS[] = {{0xb6fad2, 0xee2170, 0xfcb160, reinterpret_cast<u64>(&OnSessionLeave)},
                 {0x10cccee, 0xee2170, 0xfcb160, reinterpret_cast<u64>(&OnSessionLeave)},
                 {0x10e081c, 0xee2170, 0xfcb160, reinterpret_cast<u64>(&OnSessionLeave)},
                 {0x10bf6a9, 0xee2170, 0xfcb160, reinterpret_cast<u64>(&OnSessionLeave)},
                 {0x10ccd01, 0xd6d6c0, 0xfcb170, reinterpret_cast<u64>(&OnSessionCleanup)},
                 {0xb6fada, 0xd6d6c0, 0xfcb170, reinterpret_cast<u64>(&OnSessionCleanup)}};
    u8 code[5] = {0xe8};
    const auto encode = [&code](u64 call, u64 target) {
        const s32 distance = static_cast<s32>(target - call - sizeof(code));
        std::memcpy(code + 1, &distance, sizeof(distance));
    };
    for (const auto& c : CALLS) {
        encode(c.call, c.original);
        if (std::memcmp(reinterpret_cast<void*>(s_game_base + c.call), code, sizeof(code)) != 0) {
            return false;
        }
    }
    bool ok = true;
    for (const auto& c : CALLS) {
        u8 stub[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
        std::memcpy(stub + 6, &c.hook, sizeof(c.hook));
        encode(c.call, c.stub);
        ok = ok && Write(s_game_base + c.stub, stub, sizeof(stub)) &&
             Write(s_game_base + c.call, code, sizeof(code));
    }
    return ok;
}

// The story can load another map for the host alone (raising the banner, for example). Whoever was here
// is invited again on the other side, and a guest answers its last host by itself for a while.
static void UpdateStory() {
    static constexpr u64 LOADING = 180000000, STAYED = 5000000, SETTLE = 1000000;
    static std::vector<std::string> guests;
    static u32 map = 0;
    static u64 together_at = 0, alone_ticks = 0, last_tick = 0, arrived = 0, next_window = 0;
    if (!s_travel_together || !UpdateHere()) {
        arrived = 0;
        return;
    }
    const u64 now = sceKernelGetProcessTime();
    const u64 step = std::min<u64>(now - std::exchange(last_tick, now), 100000); // loading does not count
    const PlayerState player = GetPlayer();
    if (player.chr == nullptr) {
        return;
    }
    const bool alone = IsLocalPlayerAlone(player.chr);
    if (!InSession()) {
        s_left_by_choice = false;
    } else if (IsGuest() && !alone && !s_left_by_choice && s_coop_respawn && now >= next_window) {
        next_window = now + 1000000;
        std::scoped_lock lk{s_world_mutex};
        s_joining = s_last_host;
        s_joining_until = now + REJOIN_WAIT;
    }
    if (s_trip.asked != 0 || s_left_by_choice || IsGuest()) {
        guests.clear(); // a trip invites by itself
        return;
    }
    if (InSession() && !alone && !s_guests.empty()) {
        guests = s_guests;
        map = s_here_map;
        together_at = now;
        alone_ticks = arrived = 0;
        return;
    }
    if (guests.empty()) {
        return;
    }
    if (s_here_map == map) {
        alone_ticks += step;
        if (alone_ticks > STAYED) {
            guests.clear(); // they left while we stayed
        }
        return;
    }
    if (now - together_at > LOADING) {
        guests.clear();
    } else if (arrived == 0) {
        arrived = now;
    } else if (now - arrived > SETTLE && !InSession()) {
        for (const std::string& name : guests) {
            LOG_INFO(shadNet, "DS3 story: new map {:#x}, inviting {} again", s_here_map.load(), name);
            std::thread(SendInvite, s_pad_user.load(), name).detach();
        }
        guests.clear();
    }
}

// A guest who follows the host passes through their own world. Keep the screen black until they are
// with the host again. Never for long: the host may be gone.
static std::atomic<bool> s_covered{false};
static std::atomic<u32> s_cover_count{0}; // which trip a safety timer belongs to

// False only when the friend list says so.
static bool IsHostOnline() {
    std::string host;
    {
        std::scoped_lock lk{s_world_mutex};
        host = s_last_host;
    }
    for (const auto& f : Libraries::Np::NpHandler::Instance().GetFriendList(s_pad_user.load()).friends) {
        if (f.npid == host) {
            return f.online;
        }
    }
    return true;
}

// Sometimes the session is up but the game never loads the host's world. Leave and ask again.
static bool s_guest_loaded = false; // game thread: this session has loaded the host's world

static void UpdateStuckJoin() {
    static constexpr u64 STUCK = 15000000, SETTLE = 3000000;
    static constexpr u32 TRIES = 2;
    static u64 since = 0, home_since = 0;
    static u32 loads = 0, tries = 0;
    static bool ask_again = false;
    const u64 now = sceKernelGetProcessTime();
    if (!InSession()) {
        since = 0;
        loads = s_guest_loads;
        s_guest_loaded = false;
        const PlayerState player = GetPlayer();
        if (!ask_again || !UpdateHere() || player.chr == nullptr || !IsLocalPlayerAlone(player.chr)) {
            home_since = 0;
            return;
        }
        home_since = home_since != 0 ? home_since : now;
        if (now - home_since < SETTLE) {
            return;
        }
        ask_again = false;
        std::string host, key;
        {
            std::scoped_lock lk{s_world_mutex};
            host = s_last_host;
            key = s_last_key;
            s_joining = host;
            s_joining_until = now + REJOIN_WAIT;
        }
        LOG_INFO(shadNet, "DS3 join: asking {} again", host);
        std::thread([user = s_pad_user.load(), host, key] {
            SendText(user, {host}, "ds3?join:" + key);
        }).detach();
        return;
    }
    s_guest_loaded |= s_guest_loads != loads;
    if (!IsGuest() || !s_coop_respawn || s_guest_loaded) {
        since = 0;
        tries = s_guest_loaded ? 0 : tries;
        return;
    }
    since = since != 0 ? since : now;
    if (now - since < STUCK || ask_again || tries >= TRIES || s_left_by_choice) {
        return;
    }
    tries++;
    ask_again = true;
    LOG_WARNING(shadNet, "DS3 join: the host's world did not load, try {}", tries);
    GoHome(false);
}

// Leaving can load twice: the place we joined from, then our own bonfire. Black until that is over.

static void UpdateHomeCover() {
    static constexpr u64 SETTLE = 1500000, LONGEST = 60000000;
    static u64 started = 0, home_since = 0;
    static std::atomic<u32> count{0};
    const u64 now = sceKernelGetProcessTime();
    if (s_home_wanted.exchange(false) && s_travel_together && !s_home_cover) {
        started = now;
        home_since = 0;
        s_covered = false; // this one takes over
        s_home_cover = true;
        LOG_INFO(shadNet, "DS3 cover: screen black on the way home");
        std::thread([mine = ++count] { // also when the game goes to the title screen meanwhile
            sceKernelUsleep(static_cast<u32>(LONGEST));
            if (mine == count && s_home_cover.exchange(false)) {
                LOG_WARNING(shadNet, "DS3 cover: way home cleared by the safety timer");
                SetBlackFade(0.0f);
            }
        }).detach();
    }
    if (!s_home_cover) {
        return;
    }
    const PlayerState player = GetPlayer();
    const bool home = !InSession() && UpdateHere() && player.chr != nullptr &&
                      IsLocalPlayerAlone(player.chr) && s_new_area == 0 && s_warp_started == 0;
    home_since = home ? (home_since != 0 ? home_since : now) : 0;
    const bool arrived = home_since != 0 && now - home_since > SETTLE && now - started > 4000000;
    if (arrived || now - started > LONGEST) {
        s_home_cover = false;
        SetBlackFade(0.0f);
        LOG_INFO(shadNet, "DS3 cover: home after {} s, arrived={}", (now - started) / 1000000, arrived);
        return;
    }
    SetBlackFade(1.0f);
}

static void UpdateTripCover() {
    static constexpr u64 SETTLE = 1500000, NO_INVITE = 40000000, LONGEST = 120000000;
    static u64 started = 0, together_since = 0;
    static bool left = false, was_guest = false;
    const u64 now = sceKernelGetProcessTime();
    const bool in_session = InSession();
    bool expected; // our last host may call us back, and has not yet
    {
        std::scoped_lock lk{s_world_mutex};
        expected = !s_joining.empty() && now < s_joining_until;
    }
    const PlayerState player = GetPlayer();
    const bool together = in_session && IsGuest() && player.chr != nullptr &&
                          !IsLocalPlayerAlone(player.chr) && UpdateHere() &&
                          (s_guest_loaded || s_players_back);
    if (s_covered) {
        s_cover_wanted = false;
    }
    if (!s_covered) {
        const bool dropped = was_guest && !in_session && expected;
        if (s_travel_together && (s_following || dropped || s_cover_wanted.exchange(false))) {
            started = now;
            together_since = 0;
            left = false;
            s_players_back = false;
            s_covered = true;
            LOG_INFO(shadNet, "DS3 cover: screen black, following={}", s_following);
            std::thread([mine = ++s_cover_count] { // also when the game goes to the title screen
                sceKernelUsleep(static_cast<u32>(LONGEST));
                if (mine == s_cover_count && s_covered.exchange(false)) {
                    LOG_WARNING(shadNet, "DS3 cover: cleared by the safety timer");
                    SetBlackFade(0.0f);
                }
            }).detach();
        }
    }
    was_guest = together || (was_guest && in_session);
    if (!s_covered) {
        return;
    }
    left |= !in_session || s_players_back;
    together_since = left && together ? (together_since != 0 ? together_since : now) : 0;
    const bool arrived = together_since != 0 && now - together_since > SETTLE;
    static u64 next_look = 0;
    bool host_gone = false;
    if (!in_session && now - started > 3000000 && now >= next_look) {
        next_look = now + 1000000;
        host_gone = !IsHostOnline();
    }
    const bool forgotten = host_gone || (expected && !in_session && now - started > NO_INVITE) ||
                           (!in_session && now - started > 75000000); // a first join nobody accepted
    if (arrived || forgotten || s_left_by_choice || now - started > LONGEST) {
        s_covered = false;
        SetBlackFade(0.0f);
        LOG_INFO(shadNet, "DS3 cover: cleared after {} s, together={}", (now - started) / 1000000, arrived);
        return;
    }
    SetBlackFade(1.0f);
}

// Setting "shared_progress": what the host's world reaches while friends are here (bosses, doors, levers,
// bonfires) also counts in their own worlds. Only newly set flags travel, nothing is ever cleared.
static bool s_shared_progress = false;
struct ProgressPacket {
    u32 magic;
    s32 count;
    s32 flags[16];
};
static std::vector<s32> s_progress; // game thread; host: reached together, guest: received

// std::find missed the last entry on the PS4 (seen in the logs), so compare one by one.
static bool AddProgress(s32 flag) {
    for (const s32 known : s_progress) {
        if (known == flag) {
            return false;
        }
    }
    s_progress.push_back(flag);
    return true;
}

// Doors keep "opened" in flags of their own: those of the map + 50000000.
static constexpr s32 DOORS = 50000000;
static bool IsDoorFlag(s32 flag) {
    return flag >= 13000000 + DOORS && flag < 15120000 + DOORS && flag / 1000 % 10 == 0;
}

static bool IsSharedFlag(s32 base, u32 offset) {
    if (base >= 13000000 + DOORS) {
        return offset < 1000;
    }
    if (offset >= 1000 || (offset >= 600 && offset < 800)) {
        return false; // NPC stories depend on more than these flags
    }
    if (base == 14000000) {
        return offset < 100 || (offset >= 800 && offset < 900); // Firelink: bonfires and bosses
    }
    return base != 14100000 || offset < 100 || offset >= 200; // not the endings
}

// A bonfire somebody rested at together also burns in the guest's own world, new or not.
static void ShareBonfire(s32 bonfire) {
    if (!s_shared_progress || bonfire <= 0) {
        return;
    }
    for (const auto& [entity, flag, area] : BONFIRES) {
        if (entity == bonfire && AddProgress(flag)) {
            LOG_INFO(shadNet, "DS3 progress: rested at {}, flag {} kept for our world", bonfire, flag);
        }
    }
}

static bool s_was_guest = false; // game thread: s_progress was received and belongs in our own world

// The name of the loaded character as hex, empty when there is none. 16 UTF-16 characters at most.
static std::string CharacterKey() {
    static constexpr u64 PLAYER_DATA_OFFSET = 0x4aa7e38, NAME = 0x88;
    const u8* holder = *reinterpret_cast<u8**>(s_game_base + PLAYER_DATA_OFFSET);
    const u8* data = holder ? *reinterpret_cast<u8* const*>(holder + 0x10) : nullptr;
    std::string key;
    for (u64 i = 0; data != nullptr && i < 17; i++) {
        const u16 c = *reinterpret_cast<const u16*>(data + NAME + i * 2);
        if (c == 0) {
            return key;
        }
        if (c < 0x20) {
            break;
        }
        key += fmt::format("{:04x}", c);
    }
    return {}; // no end where a name must end: not a name
}

// What a guest received, and the new area they stand in, also survive a crash or a closed game.
static void KeepProgress() {
    static constexpr u64 INTERVAL = 1000000;
    static u64 next = 0;
    static std::string key, saved;
    const u64 now = sceKernelGetProcessTime();
    if (!s_shared_progress || now < next || !UpdateHere() || GetPlayer().chr == nullptr) {
        return;
    }
    next = now + INTERVAL;
    const std::string current = CharacterKey();
    if (current.empty()) {
        return;
    }
    const std::string file = "/data/ds3coop/progress_" + current + ".txt";
    if (current != key) {
        if (!key.empty()) { // another character: nothing in memory is theirs
            s_progress.clear();
            s_was_guest = false;
            s_new_area = 0;
            s_own_home = 0;
        }
        key = current;
        saved.clear();
        std::ifstream in{file};
        std::string owner;
        u32 area = 0;
        s32 own_home = 0;
        if (in >> owner >> area >> own_home && owner == key) {
            s_own_home = own_home;
            for (s32 flag; in >> flag;) {
                const bool known = (flag >= 13000000 && flag < 15120000 && flag / 1000 % 10 == 0) ||
                                   IsDoorFlag(flag);
                if (known && IsSharedFlag(flag / 1000 * 1000, flag % 1000)) {
                    AddProgress(flag);
                }
            }
            s_new_area = area;
            s_was_guest = true;
            saved = "restored";
        }
        LOG_INFO(shadNet, "DS3 progress: character found, name length={} restored={} new area={:#x}",
                 key.size() / 4, s_progress.size(), s_new_area);
    }
    std::string text;
    if ((s_was_guest && !s_progress.empty()) || s_new_area != 0) {
        text = fmt::format("{} {} {}", key, s_new_area, s_own_home);
        for (const s32 flag : s_progress) {
            text += fmt::format(" {}", flag);
        }
    }
    if (text != saved) {
        std::ofstream out{file, std::ios::trunc};
        out << text;
        out.flush();
        LOG_INFO(shadNet, "DS3 progress: kept in a file={} flags={}", out.good(), s_progress.size());
        saved = text;
    }
}

static void UpdateProgress() {
    static constexpr s32 MAPS[] = {13000000, 13010000, 13100000, 13200000, 13300000, 13410000,
                                   13500000, 13700000, 13800000, 13900000, 14000000, 14100000,
                                   14500000, 15000000, 15100000, 15110000,
                                   63000000, 63010000, 63100000, 63200000, 63300000, 63410000,
                                   63500000, 63700000, 63800000, 63900000, 64000000, 64100000,
                                   64500000, 65000000, 65100000, 65110000};
    static constexpr u64 INTERVAL = 1000000, SAME_VISIT = 180000000, HOME = 120000000, SETTLE = 1000000;
    static constexpr size_t OTHER_CHARACTER = 40; // so many new flags at once are not progress
    static u32 before[std::size(MAPS)][32];
    static bool known[std::size(MAPS)];
    static u64 next = 0, together_at = 0, home_since = 0;
    const u64 now = sceKernelGetProcessTime();
    if (!s_shared_progress || now < next) {
        return;
    }
    next = now + INTERVAL;
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    const PlayerState player = GetPlayer();
    if (!UpdateHere() || player.chr == nullptr || manager == nullptr || manager[0x228] == 0) {
        home_since = 0;
        return;
    }
    const bool in_session = InSession();
    const bool alone = IsLocalPlayerAlone(player.chr);
    if (in_session && IsGuest()) {
        s_was_guest = true;
        home_since = 0;
        return;
    }
    if (s_was_guest && in_session) { // we are the host now
        s_was_guest = false;
        s_progress.clear();
        together_at = 0;
    }
    if (s_was_guest) { // in our own world again
        if (in_session || !alone) {
            home_since = 0;
            return;
        }
        home_since = home_since != 0 ? home_since : now;
        if (now - home_since < SETTLE) {
            return;
        }
        u32 written = 0;
        for (const s32 flag : s_progress) {
            if (!IsFlagSet(flag)) {
                reinterpret_cast<void (*)(u8*, s32, s32, s32)>(s_game_base + 0xb645f0)(manager, flag, 1, 0);
                written += IsFlagSet(flag);
                LOG_INFO(shadNet, "DS3 progress: {} counts in our world too={}", flag, IsFlagSet(flag));
            }
        }
        if (written != 0) {
            LOG_NOTIFICATION(shadNet, "Progress made together was added to your world");
        }
        bool rejoining;
        {
            std::scoped_lock lk{s_world_mutex};
            rejoining = !s_joining.empty() && now < s_joining_until;
        }
        if (!rejoining && now - home_since > HOME) {
            s_progress.clear();
            s_was_guest = false;
            together_at = 0;
        }
        return;
    }
    const bool together = in_session && !alone;
    const bool first = together && (together_at == 0 || now - together_at > SAME_VISIT);
    if (!together && (together_at == 0 || now - together_at > SAME_VISIT)) {
        s_progress.clear();
        return;
    }
    if (together) {
        together_at = now;
    }
    std::vector<s32> reached;
    for (size_t m = 0; m < std::size(MAPS); m++) {
        u32** group = reinterpret_cast<u32** (*)(u8*, s32, s32)>(s_game_base + FIND_FLAG_OFFSET)(
            manager, MAPS[m], 0);
        if (group == nullptr || *group == nullptr) {
            continue;
        }
        if (first || !known[m]) {
            std::memcpy(before[m], *group, sizeof(before[m]));
            known[m] = true;
        }
        for (u32 offset = 0; offset < 1000; offset++) {
            const u32 bit = 1u << (31 - offset % 32);
            if (((*group)[offset / 32] & ~before[m][offset / 32] & bit) != 0 && IsSharedFlag(MAPS[m], offset)) {
                reached.push_back(MAPS[m] + static_cast<s32>(offset));
            }
        }
    }
    if (reached.size() > s_progress.size() + OTHER_CHARACTER) {
        LOG_WARNING(shadNet, "DS3 progress: {} new flags at once, starting over", reached.size());
        std::fill(std::begin(known), std::end(known), false);
        s_progress.clear();
        return;
    }
    if (first) {
        s_progress.clear();
    }
    for (const s32 flag : reached) { // some flags blink while a door moves; once reached is enough
        if (AddProgress(flag)) {
            LOG_INFO(shadNet, "DS3 progress: reached {}", flag);
        }
    }
}

// The game closes an area to co-op once its boss is dead (PlayRegionParam +0x10), so nobody could join
// there again. Skip only that part of the check: test ebx, ebx; je -> jmp.
static void OpenBeatenAreas() {
    static constexpr u64 CHECK_OFFSET = 0x1575e60;
    static constexpr u8 CODE[] = {0x85, 0xdb, 0x74, 0x74}, OPEN[] = {0x85, 0xdb, 0xeb, 0x74};
    const bool known = std::memcmp(reinterpret_cast<void*>(s_game_base + CHECK_OFFSET), CODE, sizeof(CODE)) == 0;
    LOG_INFO(shadNet, "DS3 area: beaten areas stay open={}",
             known && Write(s_game_base + CHECK_OFFSET, OPEN, sizeof(OPEN)));
}

// Diagnosis only: which part of the game ends a session. The result and the behaviour stay the same.
static u64 OnAnyLeave(u8* manager) {
    static constexpr u64 LEAVE_OFFSET = 0xee2170;
    const u64 from = reinterpret_cast<u64>(__builtin_return_address(0)) - s_game_base;
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    const u8* player = GetPlayer().chr;
    LOG_INFO(shadNet, "DS3 session: leave asked by {:#x} state={} map={:#x} area={}", from,
             net ? *reinterpret_cast<const s32*>(net + 0x124) : -1, s_here_map.load(),
             player ? *reinterpret_cast<const s32*>(player + 0x135c) : -1);
    return reinterpret_cast<u64 (*)(u8*)>(s_game_base + LEAVE_OFFSET)(manager);
}

static void LogSessionLeaves() {
    static constexpr u64 LEAVE_OFFSET = 0xee2170, STUB_OFFSET = 0xfcb180;
    static constexpr u32 SITES[] = {
        0xae417e, 0xb0c31b, 0xb2bb0d, 0xb2bb85, 0xb2f735, 0xb3065b, 0xb348bb,
        0xb34db6, 0xb35e47, 0xb36037, 0xb36227, 0xb36417, 0xb36607, 0xb367f7, 0xb369e7,
        0xb36bd7, 0xb36dc7, 0xb36f5c, 0xb3708c, 0xb37217, 0xb37407, 0xb375f7, 0xb377e7,
        0xb379d7, 0xb37c5a, 0xb37e7a, 0xb37ffe, 0xb381a5, 0xb38302, 0xb38b35, 0xb3b173,
        0xb3bb49, 0xb6fad2, 0x10bf6a9, 0x10cccee, 0x10e081c, 0x15408ea, 0x15413cb, 0x1551e94,
        0x155651d, 0x1556599, 0x1556856, 0x1556a59, 0x155811c, 0x156d058, 0x16ee732,
    };
    u8 stub[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnAnyLeave);
    std::memcpy(stub + 6, &target, sizeof(target));
    if (!Write(s_game_base + STUB_OFFSET, stub, sizeof(stub))) {
        return;
    }
    u32 hooked = 0;
    for (const u32 site : SITES) {
        u8 code[5];
        std::memcpy(code, reinterpret_cast<void*>(s_game_base + site), sizeof(code));
        s32 distance;
        std::memcpy(&distance, code + 1, sizeof(distance));
        if ((code[0] != 0xe8 && code[0] != 0xe9) || site + 5 + static_cast<s64>(distance) != LEAVE_OFFSET) {
            continue; // changed by one of our own rules
        }
        distance = static_cast<s32>(STUB_OFFSET - site - sizeof(code));
        std::memcpy(code + 1, &distance, sizeof(distance));
        hooked += Write(s_game_base + site, code, sizeof(code));
    }
    LOG_INFO(shadNet, "DS3 session: watching {} of {} leave calls", hooked, std::size(SITES));
}

// Host: every door that stands open in this world.
static std::vector<s32> OpenDoors() {
    static constexpr s32 MAPS[] = {13000000, 13010000, 13100000, 13200000, 13300000, 13410000,
                                   13500000, 13700000, 13800000, 13900000, 14000000, 14100000,
                                   14500000, 15000000, 15100000, 15110000};
    std::vector<s32> open;
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    if (manager == nullptr || manager[0x228] == 0) {
        return open;
    }
    for (const s32 map : MAPS) {
        u32** group = reinterpret_cast<u32** (*)(u8*, s32, s32)>(s_game_base + FIND_FLAG_OFFSET)(
            manager, map + DOORS, 0);
        for (s32 i = 0; group != nullptr && *group != nullptr && i < 1000; i++) {
            if (((*group)[i / 32] >> (31 - i % 32) & 1) != 0) {
                open.push_back(map + DOORS + i);
            }
        }
    }
    return open;
}

// Guest: this only changes the visited world; our own one is loaded again when we go home.
static void OpenDoorHere(s32 flag) {
    u8* manager = *reinterpret_cast<u8**>(s_game_base + FLAG_MAN_OFFSET);
    if (!IsDoorFlag(flag) || manager == nullptr || manager[0x228] == 0 || IsFlagSet(flag)) {
        return;
    }
    reinterpret_cast<void (*)(u8*, s32, s32, s32)>(s_game_base + 0xb645f0)(manager, flag, 1, 0);
    static u32 lines = 0;
    if (lines++ < 60) {
        LOG_INFO(shadNet, "DS3 doors: {} is open for the host, was shut here, now={}", flag, IsFlagSet(flag));
    }
}

static void HookBonfireTravel() {
    static constexpr u64 STUB_OFFSET = 0xfcb110; // after the touched sign stub
    static constexpr struct {
        u64 offset;
        u8 code[5];
    } JUMPS[] = {{0xaf02c9, {0xe9, 0xa2, 0x12, 0x01, 0x00}}, {0xb27bb7, {0xe9, 0xb4, 0x99, 0xfd, 0xff}}};
    for (const auto& jump : JUMPS) {
        if (std::memcmp(reinterpret_cast<void*>(s_game_base + jump.offset), jump.code, 5) != 0) {
            LOG_ERROR(shadNet, "DS3 trip: unexpected game data, not travelling together");
            s_travel_together = false;
            return;
        }
    }
    u8 stub[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnBonfireTravel);
    std::memcpy(stub + 6, &target, sizeof(target));
    bool ok = Write(s_game_base + STUB_OFFSET, stub, sizeof(stub));
    for (const auto& jump : JUMPS) {
        u8 code[5] = {0xe9};
        const s32 distance = static_cast<s32>(STUB_OFFSET - jump.offset - sizeof(code));
        std::memcpy(code + 1, &distance, sizeof(distance));
        ok = ok && Write(s_game_base + jump.offset, code, sizeof(code));
    }
    const bool kept_at_borders = HookSessionLeave(); // also needed to walk from map to map
    s_travel_stay = s_travel_stay && kept_at_borders;
    LOG_INFO(shadNet, "DS3 trip: hook={} direct={} staying={}", ok, s_travel_direct, s_travel_stay);
}

static void UpdateLeave() {
    static constexpr s32 LEAVE_PACKET = 0x42; // no use of this type found in the game
    static constexpr u32 LEAVE_MAGIC = 0x4c335344, FIGHT_MAGIC = 0x46335344, TRIP_MAGIC = 0x54335344,
                         PROGRESS_MAGIC = 0x50335344, DOOR_MAGIC = 0x44335344;
    static constexpr u64 PEER_SIZE = 0x20;
    using Transfer = s32 (*)(u8*, u8*, s32, void*, s32); // (manager, peer, type, data, size)
    const bool leave = std::exchange(s_leave_requested, false);
    u8* manager = *reinterpret_cast<u8**>(s_game_base + 0x4ab5a48);
    const u8* net = *reinterpret_cast<u8**>(s_game_base + NET_SESSION_OFFSET);
    if (!s_host_item || manager == nullptr || net == nullptr) {
        return;
    }
    static u64 next_report = 0;
    const u64 now = sceKernelGetProcessTime();
    const bool report = now >= next_report;
    if (report) {
        next_report = now + 500000;
    }
    const bool guest = IsGuest();
    const auto choose = [] { // no automatic rejoin after this
        s_left_by_choice = true;
        std::scoped_lock lk{s_world_mutex};
        s_joining.clear();
    };
    if (leave) {
        choose();
    }
    if (leave && guest) {
        s_home_wanted = true;
        GoHome(false);
        return;
    }
    if (leave) {
        std::scoped_lock lk{s_world_mutex};
        s_world = World::Closed;
    }
    // Made once: every guest gets the same part of the list.
    ProgressPacket door_part{DOOR_MAGIC, 0, {}}, progress_part{PROGRESS_MAGIC, 0, {}};
    if (s_shared_progress && report && !guest && InSession()) {
        const auto fill = [](ProgressPacket& part, const std::vector<s32>& flags, size_t& at) {
            for (at = at < flags.size() ? at : 0;
                 at < flags.size() && part.count < static_cast<s32>(std::size(part.flags)); at++) {
                part.flags[part.count++] = flags[at];
            }
        };
        static std::vector<s32> doors;
        static size_t door_at = 0, progress_at = 0;
        if (door_at >= doors.size()) {
            doors = OpenDoors();
        }
        fill(door_part, doors, door_at);
        fill(progress_part, s_progress, progress_at);
    }
    u8* const end = *reinterpret_cast<u8* const*>(net + 0x100);
    for (u8* peer = *reinterpret_cast<u8* const*>(net + 0xf8); peer != end; peer += PEER_SIZE) {
        if (reinterpret_cast<bool (*)(u8*)>(s_game_base + 0x1534c0)(peer)) {
            continue; // ourselves
        }
        u32 data = LEAVE_MAGIC;
        if (s_trip.asked != 0 && s_trip.left == 0 && report) {
            TripPacket trip{TRIP_MAGIC, s_trip.version != 0 ? s_trip.bonfire : 0, s_trip.version};
            reinterpret_cast<Transfer>(s_game_base + 0xee2650)(manager, peer, LEAVE_PACKET, &trip,
                                                               sizeof(trip));
        }
        for (ProgressPacket* part : {&door_part, &progress_part}) {
            if (part->count != 0) {
                reinterpret_cast<Transfer>(s_game_base + 0xee2650)(manager, peer, LEAVE_PACKET, part,
                                                                   sizeof(*part));
            }
        }
        if (s_fighting && report) {
            u32 fighting = FIGHT_MAGIC;
            reinterpret_cast<Transfer>(s_game_base + 0xee2650)(manager, peer, LEAVE_PACKET,
                                                               &fighting, sizeof(fighting));
        }
        if (leave) {
            const bool sent = reinterpret_cast<Transfer>(s_game_base + 0xee2650)(
                                  manager, peer, LEAVE_PACKET, &data, sizeof(data)) & 0xff;
            LOG_INFO(shadNet, "DS3 leave: asked a guest to go home, sent={}", sent);
            continue;
        }
        ProgressPacket buffer{};
        const bool got = reinterpret_cast<Transfer>(s_game_base + 0xee2230)(
                             manager, peer, LEAVE_PACKET, &buffer, sizeof(buffer)) > 0;
        TripPacket packet;
        std::memcpy(&packet, &buffer, sizeof(packet)); // the shorter messages start the same way
        data = packet.magic;
        if (got && data == DOOR_MAGIC && guest && s_shared_progress) {
            for (s32 i = 0; i < std::clamp<s32>(buffer.count, 0, std::size(buffer.flags)); i++) {
                OpenDoorHere(buffer.flags[i]);
            }
        }
        if (got && data == PROGRESS_MAGIC && guest && s_shared_progress) {
            const s32 count = std::clamp<s32>(buffer.count, 0, std::size(buffer.flags));
            for (s32 i = 0; i < count; i++) {
                const s32 flag = buffer.flags[i];
                if (((flag >= 13000000 && flag < 15120000 && flag / 1000 % 10 == 0) || IsDoorFlag(flag)) &&
                    IsSharedFlag(flag / 1000 * 1000, flag % 1000) && AddProgress(flag)) {
                    LOG_INFO(shadNet, "DS3 progress: received {}", flag);
                }
            }
        }
        if (got && data == FIGHT_MAGIC) {
            s_other_fighting_at = now;
        }
        if (got && data == TRIP_MAGIC && guest) {
            {
                std::scoped_lock lk{s_world_mutex};
                s_joining = s_last_host;
                s_joining_until = now + REJOIN_WAIT;
            }
            if (packet.bonfire != 0 && FollowDirectly(packet)) {
                return;
            }
            LOG_INFO(shadNet, "DS3 trip: the host travels, going home to follow");
            GoHome(false);
            return;
        }
        if (got && data == LEAVE_MAGIC && guest) {
            choose();
            s_home_wanted = true;
            GoHome(false); // without the message and the 5 seconds in between
            return;
        }
    }
}

// The way to a boss is marked "never" (-1) for co-op, so nobody could join a host standing there.
// Open the area we stand in while no fight runs; a running fight stays closed to new players.
static void OpenBossApproach() {
    static constexpr s32 NEVER = -1, ALWAYS = 0;
    static s32 opened = 0; // area id
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    const PlayerState player = GetPlayer();
    if (!s_boss_rules || player.chr == nullptr || (now < next && !(s_fight_active && opened != 0))) {
        return;
    }
    next = now + 500000;
    const auto set = [](s32 area, s32 from, s32 to) {
        alignas(16) u8 row[0x40]{};
        reinterpret_cast<void (*)(u8*, s32*)>(s_game_base + AREA_PARAM_OFFSET)(row, &area);
        u8* data = *reinterpret_cast<u8**>(row + 8);
        const bool ok = data != nullptr && *reinterpret_cast<const s32*>(data + 4) == from &&
                        Write(reinterpret_cast<u64>(data + 4), &to, sizeof(to));
        if (ok) {
            LOG_INFO(shadNet, "DS3 area: {} joinable={}", area, to == ALWAYS);
        }
        return ok;
    };
    const s32 area = *reinterpret_cast<const s32*>(player.chr + 0x135c);
    if (opened != 0 && (s_fight_active || area != opened)) {
        set(opened, ALWAYS, NEVER);
        opened = 0;
    }
    if (!s_fight_active && opened == 0 && area > 0 && set(area, NEVER, ALWAYS)) {
        opened = area;
    }
}

// Read-only check for running the servers on the console: memory the game leaves free. Logs the
// lowest value seen, once a minute.
static void LogFreeMemory() {
    static constexpr u64 INTERVAL = 60000000;
    static u64 next = 0, next_log = 0;
    static size_t lowest = ~size_t{0};
    const u64 now = sceKernelGetProcessTime();
    if (now < next) {
        return;
    }
    next = now + 1000000;
    size_t free_now = 0;
    const s32 result = sceKernelAvailableFlexibleMemorySize(&free_now);
    if (result == 0) {
        lowest = std::min(lowest, free_now);
    }
    if (now >= next_log) {
        next_log = now + INTERVAL;
        LOG_INFO(shadNet, "DS3 memory: result={:#x} free={} KB lowest={} KB", static_cast<u32>(result),
                 free_now / 1024, result == 0 ? lowest / 1024 : 0);
    }
}

// Test setting "test_control": the PC that runs the servers may press buttons and read a few values.
// One text command per line on TCP 31399, only from the "host" address, one connection at a time.
// The real controller keeps working, and a press ends by itself after at most five seconds.
namespace TestControl {
static constexpr u16 PORT = 31399;
static constexpr u64 LONGEST_PRESS = 5000000;
static std::string s_pc;
static std::mutex s_mutex; // guards the next three
static OrbisPadData s_press{};
static u64 s_press_until = 0;
static std::string s_state = "no character";
static constexpr u64 PAD_READ_SLOT = 0x49bdc98; // DS3's own import slot of scePadReadState

static void AddPress(OrbisPadData& data) {
    std::scoped_lock lk{s_mutex};
    if (sceKernelGetProcessTime() >= s_press_until) {
        return;
    }
    data.buttons |= s_press.buttons;
    data.analogButtons.l2 = std::max(data.analogButtons.l2, s_press.analogButtons.l2);
    data.analogButtons.r2 = std::max(data.analogButtons.r2, s_press.analogButtons.r2);
    static constexpr u8 CENTER = 128;
    if (s_press.leftStick.x != CENTER || s_press.leftStick.y != CENTER) {
        data.leftStick = s_press.leftStick;
    }
    if (s_press.rightStick.x != CENTER || s_press.rightStick.y != CENTER) {
        data.rightStick = s_press.rightStick;
    }
}

static s32 OnPadReadState(s32 handle, OrbisPadData* data) {
    const s32 result = ::scePadReadState(handle, data);
    if (result == ORBIS_OK && data != nullptr) {
        AddPress(*data);
    }
    return result;
}

// Game thread, ten times a second.
static void Update() {
    static u64 next = 0;
    const u64 now = sceKernelGetProcessTime();
    if (s_pc.empty() || now < next) {
        return;
    }
    next = now + 100000;
    const PlayerState player = GetPlayer();
    std::string text = "no character";
    if (player.chr != nullptr) {
        const s32* box = BoxState();
        text = fmt::format("hp={}/{} spot={:.2f},{:.2f},{:.2f} map={:#x} guest={} alone={} fight={} "
                           "box={} invited={}",
                           player.hp[0], player.hp[1], player.spot[0], player.spot[1],
                           player.spot[2], s_here_map.load(), IsGuest(),
                           IsLocalPlayerAlone(player.chr), s_fight_active,
                           s_box_open && box != nullptr && box[6] == BOX_WAITING,
                           s_invited_style.load());
    }
    std::scoped_lock lk{s_mutex};
    s_state = text;
}

static std::string Answer(const std::string& line) {
    u32 buttons = 0, lx = 128, ly = 128, rx = 128, ry = 128, ms = 0;
    if (std::sscanf(line.c_str(), "press %x %u %u %u %u %u", &buttons, &lx, &ly, &rx, &ry, &ms) == 6) {
        std::scoped_lock lk{s_mutex};
        s_press = {};
        s_press.buttons = buttons;
        s_press.leftStick = {static_cast<u8>(lx), static_cast<u8>(ly)};
        s_press.rightStick = {static_cast<u8>(rx), static_cast<u8>(ry)};
        s_press.analogButtons.l2 = buttons & ORBIS_PAD_BUTTON_L2 ? 255 : 0;
        s_press.analogButtons.r2 = buttons & ORBIS_PAD_BUTTON_R2 ? 255 : 0;
        s_press_until = sceKernelGetProcessTime() + std::min<u64>(ms * 1000ull, LONGEST_PRESS);
        return "ok";
    }
    if (line == "state") {
        std::scoped_lock lk{s_mutex};
        return s_state;
    }
    if (!s_host_item || !s_box_ready) {
        return "crystals are off";
    }
    if (line == "host") {
        s_menu_requested = Menu::Host;
    } else if (line == "leave") {
        s_menu_requested = Menu::Leave;
    } else if (line == "join") {
        if (!s_searching.exchange(true)) {
            std::thread(FindWorlds, s_pad_user.load()).detach();
        }
    } else if (line == "public") { // the same as the Host Crystal without its questions
        std::thread(OpenWorldTo, s_pad_user.load(), World::Public).detach();
    } else {
        return "unknown command";
    }
    return "ok";
}

static void Serve(s32 client) {
    std::string in;
    char data[256];
    for (;;) {
        const auto got = ::recv(client, data, sizeof(data), 0);
        if (got <= 0 || in.size() > 1024) {
            return;
        }
        in.append(data, static_cast<size_t>(got));
        for (size_t end; (end = in.find('\n')) != std::string::npos; in.erase(0, end + 1)) {
            const std::string line = in.substr(0, end);
            const std::string out = Answer(line) + "\n";
            if (line != "state") {
                LOG_INFO(shadNet, "DS3 test control: {} -> {}", line, out.substr(0, out.size() - 1));
            }
            if (::send(client, out.data(), out.size(), 0) <= 0) {
                return;
            }
        }
    }
}

static void Listen() {
    const s32 listener = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_len = sizeof(address);
    address.sin_family = AF_INET;
    address.sin_port = htons(PORT);
    s32 on = 1;
    ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (listener < 0 || ::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        ::listen(listener, 1) != 0) {
        LOG_ERROR(shadNet, "DS3 test control: port not available");
        return;
    }
    LOG_INFO(shadNet, "DS3 test control: ready for {}", s_pc);
    for (;;) {
        sockaddr_in from{};
        socklen_t size = sizeof(from);
        const s32 client = ::accept(listener, reinterpret_cast<sockaddr*>(&from), &size);
        if (client < 0) {
            sceKernelUsleep(1000000);
            continue;
        }
        const u32 ip = ntohl(from.sin_addr.s_addr);
        if (fmt::format("{}.{}.{}.{}", ip >> 24, ip >> 16 & 255, ip >> 8 & 255, ip & 255) == s_pc) {
            // An abandoned connection must not block the next one.
            const timeval idle{600, 0};
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &idle, sizeof(idle));
            Serve(client);
        }
        ::close(client);
        std::scoped_lock lk{s_mutex};
        s_press_until = 0;
    }
}

static void Start(const std::string& pc) {
    s_pc = pc;
    // Only the game's own slot changes. Detouring the system function crashed DS3 while starting.
    const u64 hook = reinterpret_cast<u64>(&OnPadReadState);
    const bool ok = Write(s_game_base + PAD_READ_SLOT, &hook, sizeof(hook));
    LOG_INFO(shadNet, "DS3 test control: controller slot={}", ok);
    if (ok) {
        std::thread(Listen).detach();
    }
}
} // namespace TestControl

static void UpdateSummon() {
    LogFreeMemory();
    LogTalkFlags();
    TestControl::Update();
    GiveHostItem();
    UpdateLeave();
    UpdateBossFight();
    OpenBossApproach();
    OpenFirelink();
    FlattenScaling();
    UpdateInvitedStyle();
    KeepStrength();
    UpdateRevive();
    UpdateRespawnScreen(sceKernelGetProcessTime());
    ReviveRemotePlayers();
    LogAreaRules();
    SpeedUpSigns();
    UpdateTravel();
    UpdateFirelink();
    RestorePlayers();
    UpdateTrip();
    UpdateStory();
    UpdateStuckJoin();
    UpdateHomeCover();
    if (!s_home_cover) {
        UpdateTripCover();
    }
    KeepProgress();
    UpdateProgress();
    if (s_box_ready) {
        UpdateBox();
    }
    if (s_place_requested.exchange(false)) {
        const u8* world = *reinterpret_cast<u8**>(s_game_base + WORLD_CHR_MAN_OFFSET);
        u8* player = world ? *reinterpret_cast<u8* const*>(world + 0x80) : nullptr;
        if (player != nullptr) {
            reinterpret_cast<void (*)(u8*, s32)>(s_game_base + CREATE_SIGN_OFFSET)(player, 0);
            LOG_INFO(shadNet, "Placing a summon sign");
        }
    }
    std::scoped_lock lk{s_invited_mutex};
    if (s_invited.empty()) {
        return;
    }
    const u64 now = sceKernelGetProcessTime();
    std::erase_if(s_invited, [&](const Invited& player) {
        if (now > player.until) {
            LOG_NOTIFICATION(shadNet, "The invite to {} ran out", player.name);
            return true;
        }
        return false;
    });
    u8* manager = SignManager();
    u8* sign = manager ? FindInvitedSign(manager, s_invited) : nullptr;
    if (sign != nullptr && PrepareSign(sign)) {
        const std::string owner = SignOwner(sign);
        std::erase_if(s_invited, [&](const Invited& player) { return player.name == owner; });
        LOG_INFO(shadNet, "{} is joining", owner);
        s_invited_style = true;
        s_new_invite = true;
        std::erase(s_guests, owner);
        s_guests.push_back(owner);
        UpdateInvitedStyle(); // before the game shows its first message
        reinterpret_cast<void (*)(u8*, u8*)>(s_game_base + ACCEPT_SIGN_OFFSET)(manager, sign);
    }
}

static u64 OnSignPrompt(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    const u64 result = s_sign_prompt(a, b, c, d, e, f);
    static bool logged = false;
    if (!logged) {
        logged = true;
        LOG_INFO(shadNet, "DS3 summon: game loop reached");
    }
    UpdateSummon();
    return result;
}

bool OnInviteAccepted(int user_id, const char* session_id) {
    if (!s_auto_summon) {
        return false;
    }
    std::thread([user_id, id = std::string(session_id)] {
        const std::string name =
            Libraries::Np::NpHandler::Instance().GetSessionName(user_id, id);
        u32 map = 0;
        s32 area = 0;
        s32 version = 0;
        LOG_INFO(shadNet, "DS3 travel: host is at '{}'", name);
        if (std::sscanf(name.c_str(), "ds3:%x:%d:%d", &map, &area, &version) != 3 || map == 0) {
            LOG_NOTIFICATION(shadNet, "Could not find out where your friend is");
            return;
        }
        s_travel_map = map;
        s_travel_area = area;
        s_travel_version = version;
        s_invited_style = true;
        s_new_invite = true;
        s_travel_requested = true;
    }).detach();
    return true;
}

static void SendInvite(s32 user_id, std::string name) {
    {
        std::scoped_lock lk{s_invited_mutex};
        std::erase_if(s_invited, [&](const Invited& player) { return player.name == name; });
        s_invited.push_back({name, sceKernelGetProcessTime() + ACCEPT_WAIT});
    }
    if (!Libraries::Np::NpHandler::Instance().InviteToNewSession(
            user_id, {name}, fmt::format("ds3:{:x}:{}:{}", s_here_map.load(), s_here_area.load(),
                                         s_here_version.load()))) {
        std::scoped_lock lk{s_invited_mutex};
        std::erase_if(s_invited, [&](const Invited& player) { return player.name == name; });
        LOG_NOTIFICATION(shadNet, "The invite could not be sent");
        return;
    }
    LOG_NOTIFICATION(shadNet, "Invite sent to {}", name);
}

void OnPadInput(int user_id, unsigned int buttons) {
    if (!s_auto_summon) {
        return;
    }
    s_pad_user = user_id;
    static u32 held = 0;
    static u64 since = 0;
    static bool fired = false;
    const u32 combo = buttons & (ORBIS_PAD_BUTTON_L3 | ORBIS_PAD_BUTTON_UP | ORBIS_PAD_BUTTON_DOWN);
    const bool place = combo == (ORBIS_PAD_BUTTON_L3 | ORBIS_PAD_BUTTON_UP);
    const bool accept = combo == (ORBIS_PAD_BUTTON_L3 | ORBIS_PAD_BUTTON_DOWN);
    const u64 now = sceKernelGetProcessTime();
    if (combo != held) {
        held = combo;
        since = now;
        fired = false;
    }
    if (fired || (!place && !accept) || now - since < HOLD_TIME) {
        return;
    }
    fired = true;
    if (place && s_revived_at != 0) {
        s_reload_requested = true; // respawn test went wrong: use the normal reload
    } else if (place) {
        s_place_requested = true;
    } else if (s_host_item) {
        return; // the crystals replaced this shortcut
    } else if (s_box_ready) {
        s_box_requested = user_id;
    } else if (const auto names = PlayersToInvite(user_id); !names.empty()) {
        std::thread(SendInvite, user_id, names.front()).detach();
    }
}

static bool Write(u64 address, const void* data, u64 size) {
    proc_rw rw{};
    rw.address = address;
    rw.data = const_cast<void*>(data);
    rw.length = size;
    rw.write_flags = 1;
    sys_sdk_proc_rw(&rw);
    return std::memcmp(reinterpret_cast<const void*>(address), data, size) == 0;
}

// DS3 logs in on port 50042, but a PS4 game may not open ports that high (bind gives EACCES).
// Setting "login_port" moves it: "mov edx, 50042" is the only place in the game with that number.
static constexpr u16 RETAIL_LOGIN_PORT = 50042;
static bool SetLoginPort(u16 port) {
    static constexpr u64 LOGIN_PORT_OFFSET = 0x1541a6b;
    static constexpr u8 CODE[] = {0xba, 0x7a, 0xc3, 0x00, 0x00};
    const u64 address = s_game_base + LOGIN_PORT_OFFSET;
    const u32 value = port;
    const bool ok = std::memcmp(reinterpret_cast<const void*>(address), CODE, sizeof(CODE)) == 0 &&
                    Write(address + 1, &value, sizeof(value));
    LOG_INFO(shadNet, "DS3 redirect: login port {} set={}", port, ok);
    return ok;
}

// Setting "catch_up": DS3 moves another player to the newest received position in 1.2 times the time
// between two packets, so the shown player is always late and slides after rolls and attacks.
// Below 1.0 a running player would arrive early and stop between packets.
static void SetCatchUp(float factor) {
    static constexpr u64 FACTOR_OFFSET = 0x408af18; // read only by the remote update 0xcb1d10
    static constexpr float RETAIL_FACTOR = 1.2f;
    if (!(factor >= 0.5f && factor <= RETAIL_FACTOR)) {
        LOG_ERROR(shadNet, "DS3 catch-up: {} is not between 0.5 and 1.2", factor);
        return;
    }
    const u64 address = s_game_base + FACTOR_OFFSET;
    const bool ok = std::memcmp(reinterpret_cast<const void*>(address), &RETAIL_FACTOR,
                                sizeof(RETAIL_FACTOR)) == 0 &&
                    Write(address, &factor, sizeof(factor));
    LOG_INFO(shadNet, "DS3 catch-up: factor {} set={}", factor, ok);
}

// Setting "run_servers": this console also runs the sign-in server and the game server.
// "linked": the other consoles that run servers; the servers connect to each other.
// "wan_peer": id of the console in the other house; the servers and the game reach it through the
// internet tunnel. "wan_only" ignores the home network, to try the tunnel at home.
struct WanSettings {
    std::string peer, address, mode;
};
static void StartTunnel(const WanSettings& wan, MiniServer::Config& sign_in, MiniServer::GameConfig& game) {
    static std::unique_ptr<WanLink::Tunnel> tunnel; // lives as long as the game
    if (wan.peer.empty()) {
        return;
    }
    WanLink::TunnelConfig config;
    config.link.identity_file = "/data/ds3coop/wan_identity.txt";
    std::vector<std::string> codes; // "code,code,code"
    std::istringstream list{wan.peer};
    for (std::string code; std::getline(list, code, ',');) {
        codes.push_back(code);
        config.link.peers.push_back(std::strtoull(code.c_str(), nullptr, 16));
    }
    config.link.relay_only = wan.mode == "relay";
    config.link.log = [](const std::string& text) { LOG_INFO(shadNet, "DS3 {}", text); };
    config.address = wan.address;
    tunnel = WanLink::Tunnel::Start(config);
    if (!tunnel) {
        LOG_NOTIFICATION(shadNet, "Co-op over the internet could not start");
        return;
    }
    // Only one side dials; the other still needs an entry to accept links.
    static constexpr const char* NOBODY = "127.0.0.1:9";
    for (size_t i = 0; i < codes.size(); i++) {
        const auto through = [&](int stream) {
            return tunnel->Dials(i) ? "127.0.0.1:" + std::to_string(tunnel->StreamPort(i, stream))
                                    : std::string{NOBODY};
        };
        sign_in.peers.push_back(through(0));
        game.peers.push_back(through(1));
        sign_in.tunnel_ports["DS3-" + codes[i]] = tunnel->RelayPort(i);
    }
    sign_in.tunnel_address = config.address;
}

static void StartServers(u16 login_port, std::vector<std::string> linked, const WanSettings& wan,
                         const std::string& link_secret) {
    static const std::atomic<bool> stop{false}; // they end with the game
    static MiniServer::Config sign_in;
    static MiniServer::GameConfig game;
    std::ifstream accounts{"/data/ds3coop/server_accounts.txt"}, key{"/data/ds3coop/server.key"};
    for (std::string line; std::getline(accounts, line);) {
        std::istringstream words{line};
        std::string name, word, last;
        words >> name;
        while (words >> word) {
            last = word;
        }
        if (!last.empty()) {
            sign_in.accounts.push_back({name, last});
        }
    }
    game.private_key.assign(std::istreambuf_iterator<char>(key), {});
    game.login_port = login_port;
    if (login_port != RETAIL_LOGIN_PORT) {
        game.auth_port = login_port + 1;
        game.game_port = login_port + 2;
    }
    sign_in.link_secret = game.link_secret = link_secret;
    sign_in.peers = game.peers = std::move(linked);
    StartTunnel(wan, sign_in, game);
    if (sign_in.accounts.empty() || game.private_key.empty()) {
        LOG_NOTIFICATION(shadNet, "Co-op servers: account or key file is missing");
        return;
    }
    sign_in.log = game.log = [](const std::string& text) {
        LOG_INFO(shadNet, "DS3 server: {}", text);
        static std::atomic<u64> next_hint{0};
        const u64 now = sceKernelGetProcessTime();
        if (text.find("refused, different key") != std::string::npos && now >= next_hint) {
            next_hint = now + 120000000;
            LOG_NOTIFICATION(shadNet, "Co-op: everybody has to pick the same group of friends");
        }
    };
    const auto start = [](void* (*run)(void*)) {
        static constexpr size_t STACK = 1024 * 1024;
        pthread_attr_t attributes;
        pthread_t thread;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, STACK);
        const bool ok = pthread_create(&thread, &attributes, run, nullptr) == 0;
        pthread_attr_destroy(&attributes);
        if (ok) {
            pthread_detach(thread);
        }
        return ok;
    };
    const bool first = start([](void*) -> void* {
        if (!MiniServer::Run(sign_in, stop)) {
            LOG_NOTIFICATION(shadNet, "Co-op sign-in server could not start");
        }
        return nullptr;
    });
    const bool second = start([](void*) -> void* {
        if (!MiniServer::RunGame(game, stop)) {
            LOG_NOTIFICATION(shadNet, "Co-op game server could not start");
        }
        return nullptr;
    });
    LOG_INFO(shadNet, "DS3 server: threads {} {}, accounts {}", first, second, sign_in.accounts.size());
}

void Apply() {
    const auto& game = Common::ElfInfo::Instance();
    if (game.game_serial != "CUSA08155" || game.app_ver != "01.03") {
        return;
    }
    std::ifstream in{"/data/ds3coop/ds3_server.json"};
    if (!in) {
        LOG_INFO(shadNet, "DS3 redirect: no ds3_server.json, leaving the game alone");
        return;
    }
    const auto json = nlohmann::json::parse(in, nullptr, false);
    if (!json.is_object() || !json.contains("host") || !json["host"].is_string() ||
        !json.contains("public_key") || !json["public_key"].is_string()) {
        LOG_ERROR(shadNet, "DS3 redirect: ds3_server.json is invalid");
        return;
    }
    std::string host = json["host"];
    if (host == "auto") { // this console; Wi-Fi may need a moment after rest mode
        host = WanLink::OwnAddress();
        for (int i = 0; i < 15 && host.empty(); i++) {
            sceKernelUsleep(200000);
            host = WanLink::OwnAddress();
        }
        if (host.empty()) {
            LOG_NOTIFICATION(shadNet, "No network, co-op will not work");
            host = "127.0.0.1";
        }
        ShadNet::Settings::GetInstance().SetOwnAddress(host);
        LOG_INFO(shadNet, "DS3 redirect: this console is {}", host);
    }
    if (json.value("run_servers", false)) {
        std::vector<std::string> linked;
        if (json.contains("linked") && json["linked"].is_array()) {
            for (const auto& address : json["linked"]) {
                if (address.is_string()) {
                    linked.push_back(address.get<std::string>());
                }
            }
        }
        WanSettings wan{json.value("wan_peer", std::string{}), host,
                        json.value("wan_mode", std::string{"any"})};
        if (json.value("wan_only", false)) {
            linked.clear();
        }
        StartServers(json.value("login_port", RETAIL_LOGIN_PORT), std::move(linked), wan,
                     json.value("link_secret", std::string{}));
    }
    const std::string key = json["public_key"];
    constexpr u64 host_chars = sizeof(RETAIL_HOST) / sizeof(char16_t);
    if (host.empty() || host.size() >= host_chars || key.size() != KEY_SIZE ||
        !key.starts_with(KEY_HEADER)) {
        LOG_ERROR(shadNet, "DS3 redirect: host or key has the wrong size");
        return;
    }

    proc_info info{};
    if (sys_sdk_proc_info(&info) != 0 || info.base_address == 0) {
        LOG_ERROR(shadNet, "DS3 redirect: could not get the game base address");
        return;
    }
    const u64 base = info.base_address;
    const u64 host_address = base + HOST_OFFSET;
    const u64 key_address = base + KEY_OFFSET;
    if (std::memcmp(reinterpret_cast<const void*>(host_address), RETAIL_HOST,
                    sizeof(RETAIL_HOST)) != 0 ||
        std::memcmp(reinterpret_cast<const void*>(key_address), KEY_HEADER,
                    sizeof(KEY_HEADER) - 1) != 0) {
        LOG_ERROR(shadNet, "DS3 redirect: unexpected game data, nothing changed");
        return;
    }

    std::vector<char16_t> wide(host_chars, u'\0');
    for (u64 i = 0; i < host.size(); i++) {
        wide[i] = static_cast<unsigned char>(host[i]);
    }
    // Key first: with only the key changed, the retail server cannot be logged in to.
    if (!Write(key_address, key.data(), key.size()) ||
        !Write(host_address, wide.data(), sizeof(RETAIL_HOST))) {
        LOG_ERROR(shadNet, "DS3 redirect: writing to the game failed");
        return;
    }
    s_capture_log = json.value("game_log", false);
    s_smooth_remote = json.value("smooth_remote", true);
    s_move_trace = json.value("move_trace", false);
    s_hide_join = json.value("hide_join", false);
    s_travel_together = json.value("travel_together", false);
    s_shared_progress = json.value("shared_progress", false);
    s_travel_direct = json.value("travel_direct", false);
    s_travel_stay = json.value("travel_stay", false);
    s_respawn_screen = json.value("respawn_screen", false);
    s_game_base = base; // game data verified above, so the log offset is valid too
    if (s_travel_together) {
        OpenBeatenAreas();
        HookBonfireTravel();
        LogSessionLeaves(); // after travel_stay, which has calls of its own
    }
    if (json.value("shared_drops", false)) {
        HookItems();
    }
    if (s_hide_join) {
        HookEventMessage();
        HookTouchedSign();
        HookCharacterLook();
    }
    if (const u16 port = json.value("login_port", RETAIL_LOGIN_PORT);
        port != RETAIL_LOGIN_PORT && !SetLoginPort(port)) {
        LOG_NOTIFICATION(shadNet, "DS3 login port could not be changed");
    }
    if (s_smooth_remote || s_move_trace) {
        HookRemoteUpdate();
    }
    if (json.contains("catch_up")) {
        SetCatchUp(json.value("catch_up", 1.2f));
    }
    if (json.contains("players") && json["players"].is_array()) {
        for (const auto& player : json["players"]) {
            if (player.is_string()) {
                s_players.push_back(player.get<std::string>());
            }
        }
    }
    s_join_anywhere = json.value("join_anywhere", false);
    s_log_area = json.value("log_area", false);
    s_guest_warp = json.value("guest_warp", false);
    s_flat_scaling = json.value("flat_scaling", false);
    s_bonfire_coop = json.value("bonfire_coop", false);
    s_split_join = json.value("split_join", false);
    s_boss_again = json.value("boss_again", false);
    s_boss_rules = json.value("boss_rules", false);
    s_bonfire_sync = json.value("bonfire_sync", false);
    s_bonfire_mist = json.value("bonfire_mist", false);
    s_bonfire_heal = json.value("bonfire_heal", false);
    s_full_strength = json.value("full_strength", false);
    s_fast_join = json.value("fast_join", false);
    s_open_firelink = json.value("open_firelink", false);
    if (json.value("no_ember_needed", false)) {
        RemoveEmberRule();
    }
    if (json.value("revive_test", false)) {
        HookRevive();
        if (json.value("coop_respawn", false)) {
            HookPoses();
            HookCoopRespawn();
            if (s_split_join && s_bonfire_coop) {
                HookTalk();
            }
            if (json.value("bonfire_mist", false)) {
                HookMist();
            }
            if (json.value("mist_follow", false)) {
                HookMistFollow();
            }
            s_guest_souls = json.value("guest_souls", false);
        }
    }
    if (json.value("no_coop_walls", false)) {
        HookWalls();
    }
    if (json.value("auto_summon", false)) {
        HookSigns();
        if (s_auto_summon && json.value("game_box", true)) {
            HookBox();
            s_host_item = json.value("host_item", false) && HookItemTexts();
        }
        const s32 crystal_stage = json.value("crystal_stage", 0);
        if (s_box_ready && crystal_stage > 0) {
            HookCrystal(crystal_stage);
        }
    }
    if (json.value("test_control", false)) {
        TestControl::Start(json.value("test_pc", host));
    }
    LOG_NOTIFICATION(shadNet, "DS3 server redirected to {}", host);
}

static void HookBox() {
    static constexpr u8 TEXT_CODE[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x41, 0x89,
                                       0xf6, 0x31, 0xf6, 0xba, 0x65, 0x00, 0x00, 0x00};
    static constexpr u8 LOOKUP_CODE[] = {0x48, 0x8b, 0x7f, 0x08, 0x89, 0xf0, 0x48, 0x8b};
    static constexpr u8 SHOW_CODE[] = {0x48, 0x8b, 0x05, 0xb9, 0x7c, 0xfa, 0x03, 0x83};
    const u64 text = s_game_base + EVENT_TEXT_OFFSET;
    if (std::memcmp(reinterpret_cast<void*>(text), TEXT_CODE, sizeof(TEXT_CODE)) != 0 ||
        std::memcmp(reinterpret_cast<void*>(s_game_base + TEXT_LOOKUP_OFFSET), LOOKUP_CODE,
                    sizeof(LOOKUP_CODE)) != 0 ||
        std::memcmp(reinterpret_cast<void*>(s_game_base + SHOW_BOX_OFFSET), SHOW_CODE,
                    sizeof(SHOW_CODE)) != 0) {
        LOG_ERROR(shadNet, "DS3 box: unexpected game data, using the PS4 prompt");
        return;
    }
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 target = reinterpret_cast<u64>(&OnEventText);
    std::memcpy(jump + 6, &target, sizeof(target));
    if (!Write(text, jump, sizeof(jump))) {
        Write(text, TEXT_CODE, sizeof(jump));
        LOG_ERROR(shadNet, "DS3 box: could not be installed, using the PS4 prompt");
        return;
    }
    s_box_ready = true;
    LOG_INFO(shadNet, "DS3 box: ready");
}

// Synced to disk at once, so the last step survives a full console shutdown.
static void CrystalStep(const char* step) {
    LOG_INFO(shadNet, "DS3 crystal: {}", step);
    const s32 fd = sceKernelOpen("/data/ds3coop/crystal_step.txt", 0x0001 | 0x0200 | 0x0400, 0777);
    if (fd >= 0) {
        sceKernelWrite(fd, step, std::strlen(step));
        sceKernelFsync(fd);
        sceKernelClose(fd);
    }
}

// Both targets start with the same 20 position-independent bytes. They are copied, with a jump
// back, into a developer-menu function the retail game never runs. Uses the same writer as the
// box hook, so page protection is left alone.
static bool HookGameCode(u64 target, u64 stub, const void* hook) {
    static constexpr u64 COPIED = 20;
    u8 code[COPIED + 14];
    std::memcpy(code, reinterpret_cast<const void*>(target), COPIED);
    u8 jump[14] = {0xff, 0x25, 0, 0, 0, 0}; // jmp [rip], followed by the 64-bit target
    const u64 back = target + COPIED;
    std::memcpy(jump + 6, &back, sizeof(back));
    std::memcpy(code + COPIED, jump, sizeof(jump));
    if (!Write(stub, code, sizeof(code))) {
        return false;
    }
    std::memcpy(jump + 6, &hook, sizeof(hook));
    if (!Write(target, jump, sizeof(jump))) {
        Write(target, code, sizeof(jump));
        return false;
    }
    return true;
}

// Stage 1 only watches item use; stage 2 also makes the crystal usable when alone.
static void HookCrystal(s32 stage) {
    static constexpr u64 SPARE_OFFSET = 0xfcb030;
    // push rbp; mov rbp, rsp; push r15, r14, r13, r12, rbx; sub rsp, imm32
    static constexpr u8 START[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                   0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec};
    static constexpr u8 RETURN = 0xc3;
    const u64 can_use = s_game_base + CAN_USE_OFFSET;
    const u64 use_item = s_game_base + USE_ITEM_OFFSET;
    const u64 spare = s_game_base + SPARE_OFFSET;
    if (std::memcmp(reinterpret_cast<void*>(can_use), START, sizeof(START)) != 0 ||
        std::memcmp(reinterpret_cast<void*>(use_item), START, sizeof(START)) != 0 ||
        std::memcmp(reinterpret_cast<void*>(spare), START, 13) != 0) {
        CrystalStep("unexpected game data, nothing changed");
        return;
    }
    CrystalStep("1 preparing spare area");
    if (!Write(spare, &RETURN, 1)) {
        CrystalStep("1 failed");
        return;
    }
    CrystalStep("2 installing item use hook");
    s_use_item = reinterpret_cast<UseItem>(spare + 0x20);
    if (!HookGameCode(use_item, spare + 0x20, reinterpret_cast<const void*>(&OnUseItem))) {
        CrystalStep("2 failed");
        return;
    }
    CrystalStep("3 item use hook installed");
    if (stage < 2) {
        return;
    }
    CrystalStep("4 installing can-use hook");
    s_can_use = reinterpret_cast<CanUse>(spare + 0x60);
    if (!HookGameCode(can_use, spare + 0x60, reinterpret_cast<const void*>(&OnCanUse))) {
        CrystalStep("4 failed");
        return;
    }
    s_crystal_ready = true;
    CrystalStep("5 both hooks installed");
}

// Opens our copy of one event script, where the co-op fog walls stay hidden. Same size as the
// original; if it is missing the game opens its own file.
static constexpr char WALL_SCRIPT[] = "/data/ds3coop/ds3_common_func.emevd.dcx";
static Detour s_open_detour;
static s32 (*s_open)(const char*, s32, OrbisKernelMode) = nullptr;

static s32 OnOpen(const char* path, s32 flags, OrbisKernelMode mode) {
    if (const s32 fd = Ds3Share::OpenChanged(
            path, [](const char* p, int f, unsigned short m) -> int { return s_open(p, f, m); });
        fd >= 0) {
        return fd;
    }
    // Firelink's doorway fog waits until the host is alone; our copy starts its timer regardless.
    static constexpr const char* FILES[][2] = {
        {"/event/common_func.emevd.dcx", WALL_SCRIPT},
        {"/event/m40_00_00_00.emevd.dcx", "/data/ds3coop/ds3_m40.emevd.dcx"}};
    const u64 length = path != nullptr ? std::strlen(path) : 0;
    static constexpr char TALK[] = "/script/talk/";
    const char* talk = s_bonfire_coop && length > 0 ? std::strstr(path, TALK) : nullptr;
    if (talk != nullptr && std::strstr(talk, ".talkesdbnd.dcx") != nullptr) {
        const std::string copy = std::string("/data/ds3coop/talk/") + (talk + sizeof(TALK) - 1);
        const s32 fd = s_open(copy.c_str(), 0, 0);
        LOG_INFO(shadNet, "DS3 bonfire: '{}' replaced={}", path, fd >= 0);
        if (fd >= 0) {
            return fd;
        }
    }
    for (const auto& [name, copy] : FILES) {
        const u64 size = std::strlen(name);
        if (length < size || std::strcmp(path + length - size, name) != 0) {
            continue;
        }
        const s32 fd = s_open(copy, 0, 0);
        LOG_INFO(shadNet, "DS3 walls: '{}' replaced={}", path, fd >= 0);
        if (fd >= 0) {
            return fd;
        }
    }
    static constexpr char EVENT[] = "/event/";
    if (const char* event = length > 0 && s_travel_together ? std::strstr(path, EVENT) : nullptr;
        event != nullptr && std::strstr(event, ".emevd.dcx") != nullptr) {
        const std::string copy = std::string("/data/ds3coop/event/") + (event + sizeof(EVENT) - 1);
        if (const s32 fd = s_open(copy.c_str(), 0, 0); fd >= 0) {
            LOG_INFO(shadNet, "DS3 story: '{}' replaced", path);
            return fd;
        }
    }
    return s_open(path, flags, mode);
}

static void HookWalls() {
    Detour_Construct(&s_open_detour, DetourMode_x32);
    // The stub pointer is needed as soon as the hook is live, so take it from the detour itself.
    s_open = &::sceKernelOpen;
    void* stub = Detour_DetourFunction(&s_open_detour, reinterpret_cast<u64>(&::sceKernelOpen),
                                       reinterpret_cast<void*>(&OnOpen));
    if (stub != nullptr) {
        s_open = reinterpret_cast<decltype(s_open)>(stub);
    }
    LOG_INFO(shadNet, "DS3 walls: hook={}", stub != nullptr);
}

// The game hides white signs from a host without an Ember. "setne cl" after its ember test becomes
// "mov cl, 1; nop", so only this sign rule changes; the ember state and its health bonus do not.
static void RemoveEmberRule() {
    static constexpr u64 EMBER_TEST_OFFSET = 0xfc6e80;
    static constexpr u8 TEST[] = {0x80, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00}; // cmp [rax+0x100], 0
    static constexpr u8 SET[] = {0x0f, 0x95, 0xc1, 0x08, 0xd1};              // setne cl; or cl, dl
    static constexpr u8 ALWAYS[] = {0xb1, 0x01, 0x90};
    const u64 test = s_game_base + EMBER_TEST_OFFSET;
    const u64 set = test + 0x10;
    if (std::memcmp(reinterpret_cast<void*>(test), TEST, sizeof(TEST)) != 0 ||
        std::memcmp(reinterpret_cast<void*>(set), SET, sizeof(SET)) != 0) {
        LOG_ERROR(shadNet, "DS3 ember: unexpected game data, nothing changed");
        return;
    }
    LOG_INFO(shadNet, "DS3 ember: rule removed={}", Write(set, ALWAYS, sizeof(ALWAYS)));
}

static void HookSigns() {
    static constexpr u8 PROLOGUE[] = {0x55, 0x48, 0x89, 0xe5};
    const u64 slot = s_game_base + SIGN_PROMPT_SLOT;
    const u64 expected = s_game_base + SIGN_PROMPT_OFFSET;
    if (*reinterpret_cast<const u64*>(slot) != expected ||
        std::memcmp(reinterpret_cast<void*>(s_game_base + CREATE_SIGN_OFFSET), PROLOGUE, 4) != 0 ||
        std::memcmp(reinterpret_cast<void*>(s_game_base + ACCEPT_SIGN_OFFSET), PROLOGUE, 4) != 0) {
        LOG_ERROR(shadNet, "DS3 summon: unexpected game data, nothing changed");
        return;
    }
    s_sign_prompt = reinterpret_cast<SignPrompt>(expected);
    const u64 hook = reinterpret_cast<u64>(&OnSignPrompt);
    if (!Write(slot, &hook, sizeof(hook))) {
        LOG_ERROR(shadNet, "DS3 summon: could not be installed");
        return;
    }
    s_auto_summon = true;
    LOG_INFO(shadNet, "DS3 summon: controls on");
    if (s_join_anywhere) {
        const u64 send_slot = s_game_base + SEND_SUMMON_SLOT;
        const u64 send = s_game_base + SEND_SUMMON_OFFSET;
        const u64 send_hook = reinterpret_cast<u64>(&OnSendSummon);
        s_send_summon = reinterpret_cast<SendSummon>(send);
        const bool ready = *reinterpret_cast<const u64*>(send_slot) == send &&
                           Write(send_slot, &send_hook, sizeof(send_hook));
        LOG_INFO(shadNet, "DS3 join: invite hook={}", ready);
    }
}

static void HookRemoteUpdate() {
    const u64 slot = s_game_base + REMOTE_UPDATE_SLOT;
    const u64 expected = s_game_base + REMOTE_UPDATE_OFFSET;
    if (*reinterpret_cast<const u64*>(slot) != expected) {
        LOG_ERROR(shadNet, "DS3 movement fix: unexpected game data, nothing changed");
        return;
    }
    s_remote_update = reinterpret_cast<RemoteUpdate>(expected);
    const u64 hook = reinterpret_cast<u64>(&OnRemoteUpdate);
    if (!Write(slot, &hook, sizeof(hook))) {
        LOG_ERROR(shadNet, "DS3 movement fix: could not be installed");
        return;
    }
    LOG_INFO(shadNet, "DS3 movement fix: smooth={} trace={}", s_smooth_remote, s_move_trace);
    if (s_move_trace) {
        std::thread(TraceWriter).detach();
    }
}

} // namespace Ds3Redirect
