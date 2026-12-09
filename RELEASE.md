# LabLTE 1.2.0

- The **CMAS / PWS** tab runs offline diagnostics for fixed codec fixtures, a virtual queue, the RRC buffer and MAC segment metadata. It writes the results to a per-run log.
- The Windows package includes a separate PDSCH loopback executable. It encodes a fixed UTF-8 test string in memory and checks the decoded transport block byte for byte, including its CRC result.
- The package build runs both diagnostics with the bundled DLLs before creating the ZIP and SHA-256 file. These checks cover software components on Windows. The diagnostics have no radio backend or handset-delivery path.
- The GitHub Windows package uses vendor-supplied B210 images installed separately. [Setup](BUILD.md#build-and-smoke-test)

## LabLTE 1.1.0

- The LabLTE desktop app and OsmoCBC-Windows companion can pair over an AES-256-GCM application link on one or two Windows PCs.
- The companion can publish text and the «Выброс» (Emission) event to the Alert link tab in LabLTE. Its status panel updates when LabLTE polls, and the operator can clear the active alert.
- The companion opens its local dashboard from `osmo-cbc.exe`. The default web panel uses TCP 12347 and the application link uses TCP 12346.
- Both applications build from this source tree and use the same alert format header. [Build instructions](BUILD.md)

### Windows verification

- Built the LabLTE release archive and passed its NAS SMS codec tests.
- Built the companion with MSVC and passed its protocol, configuration and loopback integration tests.
- Checked pairing, the live dashboard, and publishing, receiving, repeating and clearing «Выброс» over loopback. The 1.0.0 hardware results below describe the earlier radio bench.

## LabLTE 1.0.0

First public source snapshot of LabLTE, an experimental Windows x64 port for an isolated B210 LTE lab.

- Native Windows launch and shutdown of the srsRAN 4G eNodeB and EPC.
- Local IPv4 over Wintun and optional internet uplink through WinNAT.
- Two-way SMS between phones and the PC. Local broadcast uses the 811 conversation.
- Subscriber-to-subscriber forwarding uses an in-memory queue and removes delivered messages after acknowledgement.
- Russian and English desktop interface, SIM reading, process recovery and bounded session-log retention.

### Verification

- The earlier hardware bench used one B210 and one Galaxy A52. It exercised LTE registration, IP traffic, internet, PC SMS, broadcast delivery and recovery after an EPC failure.
- The 1.0.0 build was checked with synthetic subscribers on Windows. The check covered the default lab compatibility setting, EPS attach, addresses in `10.0.1.0/24`, bidirectional IP traffic, PC SMS, 811 broadcast and subscriber relay.
- Interface language switching and persistence across application restarts were checked with the packaged 1.0.0 executable.
- The publication tree was built in a new build directory on the reference Windows host using the prepared UCRT64 dependencies. The EPC from the resulting ZIP passed the synthetic attach, IPv4 and SMS check after extraction.

Two physical phones and a separate clean Windows installation remain outside the verified hardware coverage.

### Почему в 1.0.0 нет звонков

Мы проверяли звонки через штатную звонилку Galaxy A52 с инженерными SIM. В журнале Samsung появилось `found [null] for [VOLTE]`. Телефон не запросил отдельное подключение `ims`, поэтому стенд не дошёл до штатной регистрации в IMS и проверки вызова. Параметр VoPS остался частью проверенной конфигурации для LTE. Для звонков нужно подтвердить совместимость профиля телефона, регистрацию в IMS, установление вызова и передачу звука. В 1.0.0 в рабочий сценарий вошли IPv4 и SMS.

## Публикация версии 1.1.0

Для существующего репозитория отметьте проверенный коммит тегом `v1.1.0` и создайте релиз по этому тегу. GitHub сформирует архив исходников по тегу. В дерево исходников входят только примеры с вымышленными данными абонентов из `examples/`.

При публикации Windows-сборок приложите архив и его SHA-256. Сведения о происхождении и условиях распространения DLL, файлов UHD и других зависимостей приведены в `NOTICE.md`. [Сведения о зависимостях](NOTICE.md)
