# LabLTE — srsRAN 4G on Windows for USRP B210

LabLTE is an experimental Windows x64 port and desktop controller for an isolated LTE lab. It runs the srsRAN 4G eNodeB and EPC with a USRP B210, engineering SIMs and a native Windows desktop app.

- Starts and monitors the LTE stack and keeps per-session logs.
- Carries IPv4 data through Wintun and can share the PC's connection through WinNAT.
- Provides two-way SMS chats with the PC and a local broadcast channel.
- Receives game alerts, including «Выброс» (Emission), over an encrypted application link from the optional OsmoCBC-Windows companion.
- Includes Russian and English interfaces and a PC/SC SIM reader.
- Includes offline RRC, MAC and PHY diagnostics that run without a B210.

## Get started

1. Follow [BUILD.md](BUILD.md) to install the Windows toolchain, build LabLTE and extract the generated ZIP.
2. Read the [station guide in Russian](LabLTE/README.md) for the application, engineering SIM profiles and the local connectivity test.
3. Use your own lab SIM profiles. The [example CSVs](examples/README.md) are synthetic and show the import format.
4. To send a game alert to LabLTE, build and start the [OsmoCBC-Windows companion](OsmoCBC-Windows/README.md). Open the Alert link tab in both applications and pair them using the generated key.

Use the transmitter only in a controlled RF setup with appropriate spectrum authorisation. WinNAT is optional. The station can also run a local data and SMS lab.

## Status

The project has been exercised on one Windows PC with a B210 and a Galaxy A52. That bench carried LTE data, internet traffic and SMS. The 1.0.0 core was exercised with synthetic LTE subscribers, including registration, IP forwarding, SMS relay, PC chat and broadcast. The [release notes](RELEASE.md) describe the checks and the remaining hardware coverage.

The bundled source tree is based on [srsRAN 4G](https://github.com/srsran/srsRAN_4G) at [a5ed6e7](https://github.com/srsran/srsRAN_4G/commit/a5ed6e78f10974a8dce820e8d60a6edf1f062c70), with Windows changes in `srsRAN_4G/`. The desktop controller is in `LabLTE/`, and its PC/SC reader is in `LabSIM/`. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).

LabLTE and OsmoCBC-Windows share the application-link format in `shared/alert_wire.h`. The game-alert link can be tested on Windows with both applications on the same PC. See [RELEASE.md](RELEASE.md) for verification details.

## Voice calls

The 1.0.0 release focuses on LTE data and SMS. During native VoLTE tests with engineering SIMs, the Galaxy A52 found no matching Samsung VoLTE profile and did not request an `ims` connection. The default VoPS setting is part of the tested LTE compatibility configuration. Calls through the phone's built-in dialer would require successful IMS registration and validation of call setup and audio. See [the release notes](RELEASE.md) for the bench results.
