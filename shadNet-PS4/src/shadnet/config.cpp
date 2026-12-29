// SPDX-FileCopyrightText: Copyright 2026 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <fstream>
#include <orbis/UserService.h>
#include "common/logging/log.h"
#include "shadnet/config.h"

namespace ShadNet {

Settings& Settings::GetInstance() {
    static Settings s_instance;
    return s_instance;
}

static const char* config_path = "/data/ds3coop/config.json";

static bool WriteConfig(const nlohmann::json& j) {
    if (!std::filesystem::exists("/data/ds3coop")) {
        // Need to make shadnet config folder.
        std::filesystem::create_directory("/data/ds3coop");
    }

    std::ofstream out{config_path};
    if (!out) {
        LOG_ERROR(Config, "Failed to open config for writing");
        return false;
    }
    out << std::setw(2) << j;
    if (out.fail()) {
        LOG_ERROR(Config, "Failed to write to config");
        return false;
    }
    return true;
}

void Settings::InitialSetup() {
    OrbisUserServiceLoginUserIdList user_list{};
    s32 result = sceUserServiceGetLoginUserIdList(&user_list);
    if (result != 0) {
        // Failed to get logged in users.
        LOG_ERROR(Config, "Failed to retrieve logged in users: {:#x}", (u32)result);
        return;
    }

    // Write initial settings
    nlohmann::json j;
    for (s32 i = 0; i < ORBIS_USER_SERVICE_MAX_LOGIN_USERS; i++) {
        s32 user_id = user_list.userId[i];
        if (user_id == ORBIS_USER_SERVICE_USER_ID_INVALID) {
            break;
        }
        std::string id_str = std::to_string(user_id);
        j[id_str] = m_user[user_id];
    }
    j["Server"] = m_server;
    WriteConfig(j);
}

bool Settings::Save(s32 user_id, const UserSettings& user, const ServerSettings& server) {
    // Start from the existing file, so other users' settings are kept.
    nlohmann::json j = nlohmann::json::object();
    if (std::filesystem::exists(config_path)) {
        std::ifstream in{config_path};
        nlohmann::json existing = nlohmann::json::parse(in, nullptr, false);
        if (existing.is_object()) {
            j = existing;
        } else {
            LOG_WARNING(Config, "existing config is invalid, overwriting it");
        }
    }

    j[std::to_string(user_id)] = user;
    j["Server"] = server;
    return WriteConfig(j);
}

static bool SameKind(const nlohmann::json& default_value, const nlohmann::json& saved) {
    if (default_value.is_boolean()) {
        return saved.is_boolean();
    }
    if (default_value.is_number()) {
        return saved.is_number();
    }
    if (default_value.is_string()) {
        return saved.is_string();
    }
    return default_value.type() == saved.type();
}

static void MergeSettings(nlohmann::json& current, const nlohmann::json& saved,
                          const std::string& section) {
    if (!saved.is_object()) {
        LOG_ERROR(Config, "config section '{}' is not an object, using its defaults", section);
        return;
    }
    for (auto it = saved.begin(); it != saved.end(); ++it) {
        const auto target = current.find(it.key());
        if (target == current.end()) {
            continue;
        }
        if (!SameKind(*target, it.value())) {
            LOG_ERROR(Config, "config value '{}' in '{}' has the wrong type, using its default",
                      it.key(), section);
            continue;
        }
        *target = it.value();
    }
}

// The co-op login belongs to the console: a PS4 user without an entry gets the one that is saved.
static nlohmann::json FindLogin(const nlohmann::json& saved, s32 user_id) {
    const auto has_login = [](const nlohmann::json& entry) {
        return entry.is_object() && entry.contains("shadnet_npid") &&
               entry["shadnet_npid"].is_string() && !entry["shadnet_npid"].empty() &&
               !entry["shadnet_npid"].get<std::string>().empty();
    };
    if (const auto own = saved.find(std::to_string(user_id)); own != saved.end() && has_login(*own)) {
        return *own;
    }
    for (auto it = saved.begin(); it != saved.end(); ++it) {
        if (it.key() != "Server" && has_login(it.value())) {
            return it.value();
        }
    }
    return nullptr;
}

void Settings::Initialize() {
    if (!std::filesystem::exists(config_path)) {
        // Config doesn't exist, create it.
        InitialSetup();
        m_first_run = true;
    } else {
        std::ifstream in{config_path};
        if (!in.good()) {
            LOG_ERROR(Config, "Failed to open read config file");
            return;
        }

        const nlohmann::json gj = nlohmann::json::parse(in, nullptr, false);
        if (gj.is_discarded() || !gj.is_object()) {
            LOG_ERROR(Config, "config file is not valid JSON, using default settings");
            LOG_INFO(shadNet, "Hold L3 + R3 to open the plugin menu");
            return;
        }
        OrbisUserServiceLoginUserIdList user_list{};
        s32 result = sceUserServiceGetLoginUserIdList(&user_list);
        if (result != 0) {
            // Failed to get logged in users.
            LOG_ERROR(Config, "Failed to retrieve logged in users: {:#x}", (u32)result);
            return;
        }

        // Whoever started the game plays; nobody else may use the same login at the same time.
        s32 player = ORBIS_USER_SERVICE_USER_ID_INVALID;
        nlohmann::json login = nullptr;
        if (sceUserServiceGetInitialUser(&player) == 0) {
            login = FindLogin(gj, player);
        }
        if (login.is_object()) {
            nlohmann::json current = m_user[player];
            MergeSettings(current, login, std::to_string(player));
            m_user[player] = current.get<ShadNet::UserSettings>();
            LOG_INFO(Config, "co-op login for user {}, own entry={}", player,
                     gj.contains(std::to_string(player)));
        }
        for (s32 i = 0; i < ORBIS_USER_SERVICE_MAX_LOGIN_USERS; i++) {
            s32 user_id = user_list.userId[i];
            if (user_id == ORBIS_USER_SERVICE_USER_ID_INVALID) {
                break;
            }
            std::string id_str = std::to_string(user_id);
            if (const auto it = gj.find(id_str); it != gj.end()) {
                if (user_id == player ||
                    (login.is_object() && it->is_object() && it->contains("shadnet_npid") &&
                     (*it)["shadnet_npid"] == login["shadnet_npid"])) {
                    continue;
                }
                nlohmann::json current = m_user[user_id];
                MergeSettings(current, *it, id_str);
                m_user[user_id] = current.get<ShadNet::UserSettings>();
            }
        }
        if (const auto it = gj.find("Server"); it != gj.end()) {
            nlohmann::json current = m_server;
            MergeSettings(current, *it, "Server");
            m_server = current.get<ShadNet::ServerSettings>();
        }

        // Tell the user how to access the settings menu
        LOG_INFO(shadNet, "Hold L3 + R3 to open the plugin menu");
    }
}

} // namespace ShadNet