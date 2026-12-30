// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sstream>
#include <vector>
#include <orbis/MsgDialog.h>
#include <orbis/UserService.h>
#include <orbis/libkernel.h>
#include "common/logging/log.h"
#include "core/ds3_share.h"
#include "mini_common.h"
#include "node/Identity.hpp"

#include "core/ds3_files.inc"
#include "core/ds3_key.inc"

namespace Ds3Share {

static const std::string FOLDER = "/data/ds3coop/";
static constexpr size_t CODE_SIZE = 10;
static std::string s_code;   // ours, public
static constexpr size_t MOST_PICKED = 3; // DS3: a host and three friends
static std::vector<std::string> s_picked; // the friends this start of the game uses

static std::string ReadFile(const std::string& name) {
    std::ifstream in{FOLDER + name, std::ios::binary};
    return {std::istreambuf_iterator<char>(in), {}};
}

static bool WriteFile(const std::string& name, const std::string& text) {
    std::ofstream out{FOLDER + name, std::ios::binary | std::ios::trunc};
    out << text;
    out.flush();
    return out.good();
}

// Players may type a code with spaces, dashes or capitals.
static std::string CleanCode(const std::string& typed) {
    std::string code;
    for (const char c : typed) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            code += c;
        } else if (c >= 'A' && c <= 'F') {
            code += static_cast<char>(c - 'A' + 'a');
        } else if (c != ' ' && c != '-' && c != '\n' && c != '\r') {
            return {};
        }
    }
    return code.size() == CODE_SIZE ? code : std::string{};
}

static std::string PrettyCode(const std::string& code) {
    return code.size() == CODE_SIZE
               ? code.substr(0, 3) + "-" + code.substr(3, 3) + "-" + code.substr(6)
               : "none yet";
}

// friend.txt: the codes of the friends we play with, one per line.
static std::vector<std::string> LoadPicked() {
    std::vector<std::string> picked;
    std::istringstream lines{ReadFile("friend.txt")};
    for (std::string line; std::getline(lines, line) && picked.size() < MOST_PICKED;) {
        const std::string code = CleanCode(line);
        if (!code.empty() && code != s_code && std::find(picked.begin(), picked.end(), code) == picked.end()) {
            picked.push_back(code);
        }
    }
    return picked;
}

static bool SavePicked(const std::vector<std::string>& picked) {
    std::string text;
    for (const std::string& code : picked) {
        text += code + "\n";
    }
    return WriteFile("friend.txt", text);
}

static std::string OwnIdentity() {
    static constexpr char NAME[] = "wan_identity.txt";
    ZeroTier::Identity identity;
    if (!identity.fromString(ReadFile(NAME).c_str()) || !identity.hasPrivate()) {
        identity.generate(); // takes a moment, only on the first start
        char text[ZT_IDENTITY_STRING_BUFFER_LENGTH];
        if (!WriteFile(NAME, identity.toString(true, text))) {
            return {};
        }
        LOG_INFO(shadNet, "DS3 share: identity created");
    }
    return fmt::format("{:010x}", identity.address().toInt());
}

// Every console of a group has the same accounts in the same order: sorted by code.
static std::string PlayerName(const std::string& code) {
    return "DS3-" + code;
}

static void WriteSettings() {
    std::vector<std::string> group = s_picked;
    if (group.empty()) {
        group.push_back(std::string(CODE_SIZE, '0'));
    }
    group.push_back(s_code);
    std::sort(group.begin(), group.end());
    std::string all, accounts, peers;
    for (const std::string& code : group) {
        all += code;
    }
    for (const std::string& code : s_picked) {
        peers += (peers.empty() ? "" : ",") + code;
    }
    const std::string secret = MiniServer::Sha1("ds3coop accounts" + all);
    std::string password;
    for (const char c : secret) {
        password += fmt::format("{:02x}", static_cast<unsigned char>(c));
    }
    nlohmann::json players = nlohmann::json::array();
    for (const std::string& code : group) {
        accounts += PlayerName(code) + " " + password + "\n";
        players.push_back(PlayerName(code));
    }
    WriteFile("server_accounts.txt", accounts);
    WriteFile("server.key", PRIVATE_KEY);

    int player = ORBIS_USER_SERVICE_USER_ID_INVALID;
    sceUserServiceGetInitialUser(&player);
    const nlohmann::json config = {
        {std::to_string(player),
         {{"shadnet_appear_offline", false},
          {"shadnet_enabled", true},
          {"shadnet_npid", PlayerName(s_code)},
          {"shadnet_password", password}}},
        {"Server",
         {{"shadnet_enable_upnp", false},
          {"shadnet_p2p_port", 3658},
          {"shadnet_server", "auto:31313"},
          {"shadnet_webapi_server", "http://auto:31315"},
          {"disable_https", true},
          {"tty_logging", false}}}};
    WriteFile("config.json", config.dump(2));

    nlohmann::json game = {{"host", "auto"},
                           {"public_key", PUBLIC_KEY},
                           {"run_servers", true},
                           {"login_port", 31342},
                           {"link_secret", password},
                           {"players", players},
                           {"wan_peer", peers},
                           {"wan_mode", "any"},
                           {"crystal_stage", 2},
                           {"catch_up", 1.0},
                           {"smooth_remote", false}};
    for (const char* on :
         {"auto_summon", "no_coop_walls", "join_anywhere", "open_firelink", "no_ember_needed", "guest_warp",
          "fast_join", "flat_scaling", "full_strength", "revive_test", "coop_respawn", "guest_souls",
          "bonfire_coop", "bonfire_sync", "bonfire_mist", "bonfire_heal", "mist_follow", "split_join",
          "host_item", "boss_rules", "hide_join", "respawn_screen", "travel_together", "shared_drops",
          "travel_direct", "shared_progress"}) {
        game[on] = true;
    }
    WriteFile("ds3_server.json", game.dump(2));
}

void Prepare() {
    std::error_code error;
    std::filesystem::create_directories(FOLDER + "files", error);
    s_code = OwnIdentity();
    if (s_code.empty()) {
        LOG_NOTIFICATION(shadNet, "DS3 co-op cannot write to /data/ds3coop");
        return;
    }
    s_picked = LoadPicked();
    WriteSettings();
    if (s_picked.empty()) {
        LOG_NOTIFICATION(shadNet, "DS3 co-op: your code is {}. Hold L3 + R3 to add your friend", PrettyCode(s_code));
    } else {
        LOG_NOTIFICATION(shadNet, "DS3 co-op is on. Hold L3 + R3 for your code");
    }
}

// friends.txt: one "code name" per line.
struct Friend {
    std::string code, name;
};

static std::vector<Friend> LoadFriends() {
    std::vector<Friend> friends;
    const auto add = [&](const std::string& code, const std::string& name) {
        if (!code.empty() && code != s_code &&
            std::none_of(friends.begin(), friends.end(), [&](const Friend& f) { return f.code == code; })) {
            friends.push_back({code, name.empty() ? PrettyCode(code) : name});
        }
    };
    std::istringstream lines{ReadFile("friends.txt")};
    for (std::string line; std::getline(lines, line);) {
        const size_t space = line.find(' ');
        add(CleanCode(line.substr(0, space)), space == std::string::npos ? "" : line.substr(space + 1));
    }
    for (const std::string& code : LoadPicked()) { // the first version had no list
        add(code, "");
    }
    return friends;
}

static bool SaveFriends(const std::vector<Friend>& friends) {
    std::string text;
    for (const Friend& f : friends) {
        text += f.code + " " + f.name + "\n";
    }
    return WriteFile("friends.txt", text);
}

static void AddFriend(ShadNet::MessageDialog& dialog, std::vector<Friend>& friends, std::vector<std::string>& picked) {
    static constexpr size_t MOST = 50;
    const auto say = [&](const char* text) { dialog.Show(text, ORBIS_MSG_DIALOG_BUTTON_TYPE_OK); };
    if (friends.size() >= MOST) {
        say("Your list is full. Remove somebody first.");
        return;
    }
    const auto typed = dialog.ShowKeyboard("Your friend's code", "", ORBIS_TYPE_BASIC_LATIN, false, 16);
    if (!typed || typed->empty()) {
        return;
    }
    const std::string code = CleanCode(*typed);
    if (code.empty() || code == s_code) {
        say(code.empty() ? "That is not a code. It has 10 characters: 0-9 and a-f."
                         : "That is your own code. Enter your friend's.");
        return;
    }
    if (std::any_of(friends.begin(), friends.end(), [&](const Friend& f) { return f.code == code; })) {
        say("This friend is in your list already.");
        return;
    }
    auto name = dialog.ShowKeyboard("A name for this friend", "", ORBIS_TYPE_BASIC_LATIN, false, 16);
    std::string clean = name.value_or("");
    std::erase_if(clean, [](char c) { return static_cast<unsigned char>(c) < 0x20; });
    std::vector<Friend> changed = friends;
    changed.push_back({code, clean.empty() ? PrettyCode(code) : clean});
    std::vector<std::string> group = picked;
    const bool room = group.size() < MOST_PICKED;
    if (room) {
        group.push_back(code);
    }
    if (!SaveFriends(changed) || !SavePicked(group)) {
        say("Your friend could not be saved.");
        return;
    }
    friends = changed;
    picked = group;
    say(room ? "Saved and picked. Close Dark Souls III and start it again.\n\nEverybody in the group has to pick everybody."
             : "Saved, but not picked: you play with 3 friends already.");
}

static void ShowFriends(ShadNet::MessageDialog& dialog, std::vector<Friend>& friends, std::vector<std::string>& picked) {
    using Choice = ShadNet::MessageDialog::Choice;
    using Libraries::Pad::Button;
    size_t index = 0;
    while (!friends.empty()) {
        index = std::min(index, friends.size() - 1);
        const Friend f = friends[index];
        const auto at = std::find(picked.begin(), picked.end(), f.code);
        const bool is_picked = at != picked.end();
        const std::string text = fmt::format(
            "{}\n{}\n\n{}\n\n({}/{})\nPress L1 or R1 to see the next friend", f.name, PrettyCode(f.code),
            is_picked ? "Picked: you play together" : "Not picked", index + 1, friends.size());
        const Choice choice = dialog.Show(text, ORBIS_MSG_DIALOG_BUTTON_TYPE_2BUTTONS,
                                          is_picked ? "Do not pick" : "Pick", "Remove", Button::L1 | Button::R1);
        if (choice == Choice::L1) {
            index = (index + friends.size() - 1) % friends.size();
        } else if (choice == Choice::R1) {
            index = (index + 1) % friends.size();
        } else if (choice == Choice::Button1) {
            std::vector<std::string> group = picked;
            if (is_picked) {
                std::erase(group, f.code);
            } else if (group.size() >= MOST_PICKED) {
                dialog.Show("You can play with 3 friends at once. Take somebody else out first.",
                            ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
                continue;
            } else {
                group.push_back(f.code);
            }
            if (SavePicked(group)) {
                picked = group;
            } else {
                dialog.Show("That could not be saved.", ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
            }
        } else if (choice == Choice::Button2) {
            if (dialog.Show(fmt::format("Remove {}?", f.name), ORBIS_MSG_DIALOG_BUTTON_TYPE_YESNO) !=
                Choice::Button1) {
                continue;
            }
            std::vector<Friend> changed = friends;
            changed.erase(changed.begin() + static_cast<std::ptrdiff_t>(index));
            // The picked one first: a code left in friend.txt would come back into the list.
            std::vector<std::string> group = picked;
            std::erase(group, f.code);
            if (!SavePicked(group) || !SaveFriends(changed)) {
                dialog.Show("That could not be saved.", ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
                return;
            }
            friends = changed;
            picked = group;
        } else {
            return;
        }
    }
    dialog.Show("Your list is empty. Add a friend first.", ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
}

void FriendMenu(ShadNet::MessageDialog& dialog) {
    using Choice = ShadNet::MessageDialog::Choice;
    std::vector<Friend> friends = LoadFriends();
    std::vector<std::string> picked = LoadPicked();
    while (true) {
        std::string names;
        for (const Friend& f : friends) {
            if (std::find(picked.begin(), picked.end(), f.code) != picked.end()) {
                names += (names.empty() ? "" : ", ") + f.name;
            }
        }
        const std::string text =
            "Dark Souls III co-op\n\nYour code: " + PrettyCode(s_code) +
            "\nPlaying with: " + (names.empty() ? "nobody yet" : names) +
            (std::is_permutation(picked.begin(), picked.end(), s_picked.begin(), s_picked.end())
                 ? "\n\nEverybody in the group has to add and pick everybody."
                                : "\n\nClose Dark Souls III and start it again to use the change.");
        const Choice choice = dialog.Show(text, ORBIS_MSG_DIALOG_BUTTON_TYPE_2BUTTONS, "Add friend", "Friends");
        if (choice == Choice::Button1) {
            AddFriend(dialog, friends, picked);
        } else if (choice == Choice::Button2) {
            ShowFriends(dialog, friends, picked);
        } else {
            return;
        }
    }
}

static std::string HashOf(const std::string& data) {
    std::string hex;
    for (const char c : MiniServer::Sha1(data)) {
        hex += fmt::format("{:02x}", static_cast<unsigned char>(c));
    }
    return hex;
}

int OpenChanged(const char* path, OpenFile open) {
    const size_t length = path != nullptr ? std::strlen(path) : 0;
    for (const auto& file : CHANGED_FILES) {
        const size_t size = std::strlen(file.path);
        if (length < size || std::strcmp(path + length - size, file.path) != 0) {
            continue;
        }
        static std::mutex mutex;
        std::scoped_lock lk{mutex};
        const std::string name = std::string("files/") + (std::strrchr(file.path, '/') + 1);
        if (HashOf(ReadFile(name)) != file.sha1) {
            std::string data(file.size + 1, '\0');
            size_t got = 0;
            if (const int fd = open(path, 0, 0); fd >= 0) {
                while (got < data.size()) {
                    const auto n = sceKernelRead(fd, data.data() + got, data.size() - got);
                    if (n <= 0) {
                        break;
                    }
                    got += n;
                }
                sceKernelClose(fd);
            }
            data.resize(got);
            for (size_t i = 0; i < got && i < file.size; i++) {
                data[i] = static_cast<char>(data[i] ^ file.diff[i]);
            }
            if (got != file.size || HashOf(data) != file.sha1 || !WriteFile(name, data)) {
                LOG_ERROR(shadNet, "DS3 share: {} is not the expected file, left as it is", file.path);
                return -1;
            }
            LOG_INFO(shadNet, "DS3 share: {} prepared", file.path);
        }
        return open((FOLDER + name).c_str(), 0, 0);
    }
    return -1;
}
} // namespace Ds3Share
