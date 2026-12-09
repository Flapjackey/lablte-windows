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

## LabLTE 1.2.0 Windows release dependencies

The corresponding LabLTE source is the `v1.2.0` tag. The application and diagnostic executables were built with MSYS2 UCRT64 GCC 16.1.0-5. The release includes the dependency notices and uses independently installed UHD device images and USB drivers.

| Component | Source for this release |
| --- | --- |
| GCC runtime 16.1.0-5 | [GCC 16.1.0](https://gcc.gnu.org/pub/gcc/releases/gcc-16.1.0/) · [MSYS2 build recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-gcc) |
| MinGW-w64 runtime 14.0.0.r179.g24aaa6147-1 | [MinGW-w64 revision](https://github.com/mingw-w64/mingw-w64/tree/24aaa6147) · [MSYS2 runtime recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-winpthreads) |
| Boost 1.91.0-3 | [Boost 1.91.0](https://www.boost.org/releases/1.91.0/) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-boost) |
| FFTW 3.3.11-1 | [FFTW 3.3.11 source](https://fftw.org/fftw-3.3.11.tar.gz) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-fftw) |
| libconfig 1.8.2-1 | [libconfig 1.8.2](https://github.com/hyperrealm/libconfig/tree/v1.8.2) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-libconfig) |
| Mbed TLS 3.6.6-1 | [Mbed TLS 3.6.6](https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.6) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-mbedtls) |
| usrsctp 0.9.5.0-2 | [usrsctp 0.9.5.0](https://github.com/sctplab/usrsctp/tree/0.9.5.0) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-usrsctp) |
| UHD 4.8.0.0-6 | [UHD 4.8.0.0](https://github.com/EttusResearch/uhd/tree/v4.8.0.0) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-libuhd) |
| libusb 1.0.30-1 | [libusb 1.0.30](https://github.com/libusb/libusb/tree/v1.0.30) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-libusb) |
| Python 3.14.6-1 | [CPython 3.14.6](https://github.com/python/cpython/tree/v3.14.6) · [MSYS2 recipe](https://github.com/msys2/MINGW-packages/tree/master/mingw-w64-python) |
| Wintun | [WireGuard signed redistribution and source](https://www.wintun.net/) |
