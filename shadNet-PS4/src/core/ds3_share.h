// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <functional>
#include <string>
#include "shadnet/dialogs/message_dialog.h"

// Everything a console needs on its own: identity, friend code, settings and the changed game files.
namespace Ds3Share {
// Creates what is missing and writes the settings. Before anything reads them.
void Prepare();
// The page behind L3 + R3.
void FriendMenu(ShadNet::MessageDialog& dialog);
// Opens our version of a game file, made from the player's own copy. -1: use the original.
using OpenFile = int (*)(const char* path, int flags, unsigned short mode);
int OpenChanged(const char* path, OpenFile open);
} // namespace Ds3Share
