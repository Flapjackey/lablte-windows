# Source and dependencies

The project source in this snapshot is prepared under AGPL-3.0-or-later. Existing upstream and third-party notices apply to their respective files.

The underlying srsRAN 4G source is from Software Radio Systems Limited. The base revision is [a5ed6e78f10974a8dce820e8d60a6edf1f062c70](https://github.com/srsran/srsRAN_4G/commit/a5ed6e78f10974a8dce820e8d60a6edf1f062c70). The source snapshot contains local changes for the Windows toolchain, loopback SCTP transport, SGi through Wintun, NAS SMS and the desktop station controller. The upstream [copyright file](srsRAN_4G/COPYRIGHTS.txt), [licence](srsRAN_4G/LICENSE) and per-file notices are included.

The optional companion uses OsmoCBC 0.5.3 as its protocol and API reference. Its Windows source and AGPL notice are under `OsmoCBC-Windows/`. Its runtime installation includes the notices for nlohmann/json, cpp-httplib and usrsctp. [OsmoCBC upstream](https://github.com/osmocom/osmo-cbc/tree/0.5.3) · [Companion license](OsmoCBC-Windows/COPYING)

Build dependencies are obtained independently. Relevant upstream sources and package recipes are listed below.

| Dependency | Upstream or package information |
|---|---|
| UCRT64 toolchain and runtime packages | [MSYS2 MINGW package recipes](https://github.com/msys2/MINGW-packages) |
| Boost | [Boost](https://www.boost.org/) |
| FFTW | [FFTW](https://www.fftw.org/) |
| libconfig | [libconfig](https://github.com/hyperrealm/libconfig) |
| Mbed TLS | [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) |
| usrsctp | [usrsctp](https://github.com/sctplab/usrsctp) |
| UHD and device support | [Ettus UHD](https://github.com/EttusResearch/uhd) and the [UCRT64 libuhd package](https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-libuhd) |
| libusb | [libusb](https://github.com/libusb/libusb) |
| Python runtime, if imported by UHD | [CPython](https://github.com/python/cpython) |
| Wintun | [Official signed archive and source links](https://www.wintun.net/) |

The build collects the upstream notices, the licence from the official Wintun archive and dependency notices available in the selected package prefixes. For a public binary attachment, review the exact DLLs and UHD firmware files in the chosen build and provide the applicable notices and corresponding source arrangements for that build. The public source tree excludes locally installed drivers and build outputs.
