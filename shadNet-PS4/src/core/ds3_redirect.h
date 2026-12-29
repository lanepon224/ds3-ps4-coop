// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

namespace Ds3Redirect {
// Points Dark Souls III (CUSA08155 01.03) at the server in /data/ds3coop/ds3_server.json.
void Apply();
// Copies the game's own session messages into the plugin log.
void CaptureGameLog();
// Test controls: hold L3 + D-pad Down to invite, L3 + D-pad Up to place a sign by hand.
void OnPadInput(int user_id, unsigned int buttons);
// Keeps an incoming invite for the in-game box. Returns false when the box is not available.
bool OnInviteReceived(int user_id, const char* invitation_id, const char* from);
// Places the guest's sign. Returns false when the DS3 summon feature is off.
bool OnInviteAccepted(int user_id, const char* session_id);
} // namespace Ds3Redirect
