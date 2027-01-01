# Jinn Network

A per-app network monitor and firewall for Windows 10 and 11 (64-bit), inspired by Little Snitch for Mac. It shares no code or artwork with it.

![Monitor: apps, servers, world map and live traffic](docs/screenshots/monitor.png)

| Notification in Active | Control centre in the tray |
|---|---|
| ![Notification asking whether an app may use the internet](docs/screenshots/alert.png) | ![Control centre with modes, traffic and recently denied apps](docs/screenshots/control-centre.png) |

**30 days of history**
![History by day and country](docs/screenshots/history.png)

**Rules**
![List of rules](docs/screenshots/rules.png)

**Blocklists**
![Blocklists](docs/screenshots/blocklists.png)

**Settings**
![Settings](docs/screenshots/settings.png)

The pictures use invented traffic.

## Features

- See which app talks to which server, on a Leaflet map that works offline
- **Active**: a new app has no internet access until you allow it in a notification beside the clock. **Passive**: new apps work normally until you deny them
- Allow or deny connections per app, domain, host, address, port and protocol, for good or for a while
- Copies of one app that run from different folders, such as an installer, are grouped into one row that expands. A rule for a signed app also holds its copies in other folders
- Runs as a Windows service, from start-up and while the window is closed
- Profiles that switch by network, blocklists, rule import and export, and 12 months of traffic history

## Install

1. Download the zip from the [latest release](https://github.com/th3n00bc0d3r/Jinn-Network/releases/latest) and extract it.
2. Double-click `Install.cmd` and accept the administrator prompt. Windows may warn you first, because the program is not code-signed.

This installs the app and its service in Program Files, shows its icon beside the clock at sign-in, and adds a Start menu entry. Install a newer version the same way; rules and history are kept.

To remove it, run `powershell -ExecutionPolicy Bypass -File uninstall.ps1` as administrator in that folder, with `-DeleteData` to delete rules and history too.

The map needs the Microsoft Edge WebView2 Runtime, which Windows 11 includes.

### Build it yourself

With the [.NET 10 SDK](https://dotnet.microsoft.com/download), run `install.ps1` from the source folder to build and install, or `release.ps1` to make the zip.

To try it without installing, build it and open `JinnNetwork.exe`. The firewall then runs inside the app and stops when you quit.

It starts in **Passive**: nothing is blocked until you deny an app or switch to **Active** or **Deny** (block new apps without asking). When you leave Passive, you can keep the apps already seen online working, so only new ones are held back.

## Limits

- Windows removes the filters if the service stops. After a crash it restarts within seconds, and connections are not filtered in between, nor in the first moments of start-up.
- In Passive, a new copy of a denied app can connect for a moment before Windows reports that it started; the connection is then cut. In Active it is blocked from the start.
- In Active, apps without a rule stay blocked while the window and tray icon are closed.
- The window needs administrator rights, so that ordinary programs cannot change your rules.
- A connection is refused rather than paused while you decide, so an app may need to retry. Pausing needs a signed kernel driver.
- Windows filters by address. Name rules and name blocklists start once Windows has looked the name up, so a first connection can get through for a moment. Apps with their own encrypted DNS can hide names.
- A name rule also affects other sites on the same address. Blocklists skip an address if it is also known for an unlisted name.
- Active and Deny cover outgoing connections. Windows Firewall still handles incoming ones.
- The program is not code-signed, so SmartScreen may warn on other PCs.

## Code

| Folder | Contents |
|---|---|
| `src/Jinn.Core` | Rules, Windows Filtering Platform, event tracing, blocklists, history |
| `src/Jinn.App` | WPF interface, and the Leaflet map in `Assets/map` |
| `src/Jinn.Service` | The Windows service that hosts the engine |
| `tests/Jinn.Tests` | `UnitTests` run anywhere. `PipeTests` need administrator rights. `Live*` tests need administrator rights and internet, and only block a private copy of curl |

`JinnNetwork.exe --demo FOLDER` saves pictures of every window using invented data.

Settings and history are in `C:\ProgramData\JinnNetwork`, which only administrators can open.

## Credits

Leaflet 1.9.4 (BSD 2-Clause), Natural Earth (public domain), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0), Microsoft TraceEvent and SQLite.

## Licence

Jinn Network is released under the [MIT License](LICENSE). The bundled parts listed under Credits keep their own licences.

Not affiliated with Objective Development, the makers of Little Snitch.
