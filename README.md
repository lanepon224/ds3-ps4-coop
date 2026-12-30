# Dark Souls III co-op for PS4 (beta)
take it and better it dont know if im still going to work on it,

Play Dark Souls III together from start to finish on up to four jailbroken PS4s. No PC, account or router setup is needed.

**Beta: two players tested an earlier version on the same Wi-Fi. Playing with 3 or 4 players is new and has not been tested on real PS4s. Back up your save first.** Shared progress changes the save of the player who joins.

## You need
- A PS4 with GoldHEN (used on firmware 13.02 and 13.52)
- Dark Souls III **CUSA08155, version 1.03**, on both PS4s. Other versions do not work, because the mod changes exact places inside the game program, and those are somewhere else in every other version.
- An internet connection on both PS4s

## Install (both players)
You need a Windows PC once(can do it with phone but i didn’t do it that way). After that you only need the PS4.

1. **PS4:** load GoldHEN. In the GoldHEN settings, turn on **FTP** and **Plugins**.
2. **PS4:** close Dark Souls III.

   ![FTP](images/1-ftp.jpg)
   ![Plugins](images/2-plugins.jpg)

3. **PC:** download [ds3coop-beta.zip](../../releases) (the newest one is for up to 4 players; the one marked "Latest" is the tested one for 2), right-click it and choose **Extract All**.
4. **PC:** open the new folder and double-click **Install.bat**. The PC must be on the same Wi-Fi as the PS4.
5. Wait until it says **DONE!**, then start Dark Souls III. The first start takes a little longer.

   ![Installer](images/3-installer.jpg)

If it cannot find your PS4, type in its IP address. You can see it on the PS4 under **Settings > Network > View Connection Status**.

<details><summary>Without the installer (Mac, Linux, phone)</summary>

Copy `ds3coop.prx` to `/data/GoldHEN/plugins/` with an FTP app (port 2121), then add these two lines to `/data/GoldHEN/plugins.ini`:

```ini
[CUSA08155]
/data/GoldHEN/plugins/ds3coop.prx
```

</details>

## Add your friend (once)
1. Hold **L3 + R3**. Your code is shown there. Send it to your friend.
2. Choose **Add friend**, type in **their** code and give them a name. They do the same with yours.
3. Both close the game and start it again.

   ![Friend code](images/4-code.jpg)

**3 or 4 players:** you can save 50 friends and pick up to 3 of them. Everybody has to add and pick **everybody** in the group, and all need the same version of the mod. In **Friends** you choose who is picked. Start the game again after a change.

## Play
- **Host Crystal**: open your world, with or without a password.
- **Join Crystal**: join your friend.
- **Leave Crystal**: go home. Use it before you close the game.

![Crystals](images/5-crystals.jpg)

The crystals are in the inventory under Tools, about 8 seconds after your character has loaded. Rest at the Firelink bonfire before you join for the first time.

## Known limits
- Up to 4 players. More than 2 is untested. If the group is not the same on every PS4, nobody finds each other.
- Bonfire travel takes about a minute behind a black screen.
- Dead bodies can fall differently on each screen.
- The guest does not see every cutscene.
- Many bosses and long sessions are untested.

## Remove it
Delete the two lines from `plugins.ini`, `ds3coop.prx`, and the folder `/data/ds3coop`. **Never share that folder: it holds your private key.**

## Privacy
The PS4s find each other through the public ZeroTier servers. Your friend can see your IP address when the connection is direct.

## Build it yourself
`Build.ps1` builds the plugin on Windows. It needs Python, Ninja and OpenSSL, plus LLVM, CMake and the OpenOrbis toolchain in the `tools` folders named at the top of the script.

## Source and licences
The plugin is GPL-2.0-or-later and is based on [shadNet-PS4](https://github.com/StevenMiller123/shadNet-PS4). The game server follows [ds3os](https://github.com/TLeonardUK/ds3os) (MIT). The connection uses the [ZeroTier](https://github.com/zerotier/ZeroTierOne) core (MPL-2.0). See the licence files in the source.

No game files are included. `files/*.diff` only holds differences and does nothing without your own copy of the game.

Not affiliated with FromSoftware, Bandai Namco, Sony or the PC Seamless Co-op mod.
