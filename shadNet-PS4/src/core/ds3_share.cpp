// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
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
static std::string s_friend; // theirs, empty until typed in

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

// The other console has the same two accounts in the same order; the smaller code comes first.
static std::string PlayerName(const std::string& code) {
    return "DS3-" + code;
}

static void WriteSettings() {
    const std::string other = s_friend.empty() ? std::string(CODE_SIZE, '0') : s_friend;
    const std::string first = std::min(s_code, other), second = std::max(s_code, other);
    const std::string secret = MiniServer::Sha1("ds3coop accounts" + first + second);
    std::string password;
    for (const char c : secret) {
        password += fmt::format("{:02x}", static_cast<unsigned char>(c));
    }
    WriteFile("server_accounts.txt", PlayerName(first) + " " + password + "\n" + PlayerName(second) + " " + password + "\n");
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
                           {"players", {PlayerName(first), PlayerName(second)}},
                           {"wan_peer", s_friend},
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
    s_friend = CleanCode(ReadFile("friend.txt"));
    if (s_friend == s_code) {
        s_friend.clear();
    }
    WriteSettings();
    if (s_friend.empty()) {
        LOG_NOTIFICATION(shadNet, "DS3 co-op: your code is {}. Hold L3 + R3 to add your friend", PrettyCode(s_code));
    } else {
        LOG_NOTIFICATION(shadNet, "DS3 co-op is on. Hold L3 + R3 for your code");
    }
}

void FriendMenu(ShadNet::MessageDialog& dialog) {
    using Choice = ShadNet::MessageDialog::Choice;
    static std::string saved = s_friend;
    const std::string text = "Dark Souls III co-op\n\nYour code: " + PrettyCode(s_code) + "\nFriend's code: " + PrettyCode(saved) +
                             (saved == s_friend ? "\n\nBoth of you have to enter the other one's code."
                                                : "\n\nSaved. Close and restart the game to use it.");
    if (dialog.Show(text, ORBIS_MSG_DIALOG_BUTTON_TYPE_2BUTTONS, "Enter code", "Close") != Choice::Button1) {
        return;
    }
    const auto typed = dialog.ShowKeyboard("Your friend's code", saved, ORBIS_TYPE_BASIC_LATIN, false, 16);
    if (!typed || typed->empty()) {
        return;
    }
    const std::string code = CleanCode(*typed);
    if (code.empty() || code == s_code) {
        dialog.Show(code.empty() ? "That is not a code. It has 10 characters: 0-9 and a-f."
                                 : "That is your own code. Enter your friend's.",
                    ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
        return;
    }
    if (!WriteFile("friend.txt", code)) {
        dialog.Show("The code could not be saved.", ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
        return;
    }
    saved = code;
    dialog.Show("Saved. Close Dark Souls III and start it again.", ORBIS_MSG_DIALOG_BUTTON_TYPE_OK);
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
