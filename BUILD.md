# Building on Windows

The build targets Windows x64 with the MSYS2 UCRT64 toolchain. The out-of-tree build and release ZIP are created under `build/` and `dist/`. The repository ships source and examples. Obtain the SDKs and hardware files below from their publishers.

## Dependencies

Install [MSYS2](https://www.msys2.org/docs/environments/#ucrt64). Open its UCRT64 terminal and update it with `pacman -Syu`. Reopen the terminal and finish the update if MSYS2 prompts you to do so. Install the toolchain and development libraries.

```bash
pacman -S --needed \
  mingw-w64-ucrt-x86_64-gcc \
  mingw-w64-ucrt-x86_64-binutils \
  mingw-w64-ucrt-x86_64-cmake \
  mingw-w64-ucrt-x86_64-ninja \
  mingw-w64-ucrt-x86_64-pkgconf \
  mingw-w64-ucrt-x86_64-boost \
  mingw-w64-ucrt-x86_64-fftw \
  mingw-w64-ucrt-x86_64-libconfig \
  mingw-w64-ucrt-x86_64-mbedtls \
  mingw-w64-ucrt-x86_64-usrsctp \
  mingw-w64-ucrt-x86_64-libuhd
```

The build uses the single-precision FFTW static library, mbedcrypto, usrsctp, UHD and the UCRT64 Boost libraries. The development headers and import libraries must match the runtime DLLs. The reference build used GCC 16.1, Boost 1.91, Mbed TLS 3.6 and UHD 4.8.

1. Extract the [official Wintun ZIP](https://www.wintun.net/#download) to a local SDK directory. The root passed to the build must contain `include/wintun.h`, `bin/amd64/wintun.dll` and `LICENSE.txt`.
2. Obtain the UHD images for the installed UHD version. The [Ettus UHD build and installation guide](https://files.ettus.com/manual/page_build_guide.html) documents the image downloader and the USB setup. Supply the directory containing `usrp_b200_fw.hex` and `usrp_b210_fpga.bin`. With the MSYS2 libuhd package, the downloader is at `$MINGW_PREFIX/bin/uhd_images_downloader`. Run it from the UCRT64 terminal with its Python environment. Use the vendor B2xx Windows USB driver for the B210.

   From the UCRT64 terminal, `uhd_images_downloader -t b2xx -i /c/SDKs/uhd-images` selects the B2xx image group. Check that the two named files are present after the download.

## Build and smoke test

In PowerShell, from the repository root, use the actual SDK and image paths on your machine.

```powershell
.\Build-Release.ps1 -WintunRoot C:\SDKs\wintun -UhdImages C:\SDKs\uhd-images -Tests
```

If MSYS2 is installed elsewhere, pass `-ToolchainRoot`. Set `-DependenciesRoot` when you keep the UCRT64 headers and libraries in a separate prefix. Use `-RuntimeBin` to add any additional directories containing DLLs from the same toolchain. Optional `-Ninja` and `-CMake` parameters accept full executable paths. The default `-Jobs 4` limits parallel compilation.

The build creates `dist/LabLTE-1.2.0-win64.zip` and its SHA-256 file. It runs the packaged RRC/MAC and PHY diagnostics before archiving. With `-Tests` the build also runs the SMS codec test and builds an S1 test client. Extract the ZIP into `dist` and open `Start-LabLTE.cmd` from the repository root, or launch `LabLTE.exe` from the extracted directory.

For the package with separately supplied vendor images, pass `-ExternalUhdImages` in place of `-UhdImages`. To run the station from that package, put the official `usrp_b200_fw.hex` and `usrp_b210_fpga.bin` for the installed UHD version in the `uhd` directory next to `LabLTE.exe`. Launch `LabLTE.exe` from the extracted directory. The offline diagnostics can run immediately after extraction.

For the synthetic EPS attach and chat check, open an elevated PowerShell. Keep the hardware station stopped while the test uses its own loopback S1 ports and a temporary Wintun adapter.

```powershell
.\srsRAN_4G\srsepc\test\Check-WindowsEpcStartup.ps1 -Chat `
  -EpcExecutable .\dist\LabLTE-1.2.0-win64\engine\srsepc.exe `
  -ClientExecutable .\build\epc-tests\srsepc\test\windows_s1_setup_smoke.exe
```

The synthetic check starts the EPC without radio transmission. It confirms assignment in `10.0.1.0/24`, IPv4 traffic through SGi, PC chat, message acknowledgements, broadcast and transient subscriber-to-subscriber relay.

## Offline diagnostics

Use the **CMAS / PWS** tab to run the codec, queue, RRC and MAC diagnostics. From the extracted directory, run `engine\lablte_phy_text_test.exe` separately to verify the fixed PDSCH transport block in memory. Both work without an SDR and without starting the station.

The optional direct CMake presets in `srsRAN_4G/` use `LABLTE_TOOLCHAIN` for the UCRT64 prefix, `LABLTE_DEPS` for the library prefix, and `LABLTE_WINTUN` for the extracted SDK. Set both prefix variables to the same UCRT64 directory for a standard installation. The root PowerShell build script takes those paths as parameters.

## Build the optional OsmoCBC-Windows companion

Use Visual Studio 2022 with Desktop development with C++, CMake 3.24 or newer, and Python 3 for the integration test. CMake downloads and verifies the pinned dependencies. From the repository root, run the following commands.

```powershell
cmake -S .\OsmoCBC-Windows -B .\build\osmo-cbc -G "Visual Studio 17 2022" -A x64
cmake --build .\build\osmo-cbc --config Release
ctest --test-dir .\build\osmo-cbc -C Release --output-on-failure
cmake --install .\build\osmo-cbc --config Release --component Runtime --prefix .\dist\OsmoCBC-Windows
```

Run `dist\OsmoCBC-Windows\osmo-cbc.exe`. Pair LabLTE with the generated key from its local web panel. The LabLTE and companion build commands can run independently. [OsmoCBC-Windows setup](OsmoCBC-Windows/README.md)
