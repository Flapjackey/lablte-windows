# LabLTE 1.0.0

First public source snapshot of LabLTE, an experimental Windows x64 port for an isolated B210 LTE lab.

- Native Windows launch and shutdown of the srsRAN 4G eNodeB and EPC.
- Local IPv4 over Wintun and optional internet uplink through WinNAT.
- Two-way SMS between phones and the PC. Local broadcast uses the 811 conversation.
- Subscriber-to-subscriber forwarding uses an in-memory queue and removes delivered messages after acknowledgement.
- Russian and English desktop interface, SIM reading, process recovery and bounded session-log retention.

## Verification

- The earlier hardware bench used one B210 and one Galaxy A52. It exercised LTE registration, IP traffic, internet, PC SMS, broadcast delivery and recovery after an EPC failure.
- The 1.0.0 build was checked with synthetic subscribers on Windows. The check covered the default lab compatibility setting, EPS attach, addresses in `10.0.1.0/24`, bidirectional IP traffic, PC SMS, 811 broadcast and subscriber relay.
- Interface language switching and persistence across application restarts were checked with the packaged 1.0.0 executable.
- The publication tree was built in a new build directory on the reference Windows host using the prepared UCRT64 dependencies. The EPC from the resulting ZIP passed the synthetic attach, IPv4 and SMS check after extraction.

Two physical phones and a separate clean Windows installation remain outside the verified hardware coverage.

## Почему в 1.0.0 нет звонков

Мы проверяли звонки через штатную звонилку Galaxy A52 с инженерными SIM. В журнале Samsung появилось `found [null] for [VOLTE]`. Телефон не запросил отдельное подключение `ims`, поэтому стенд не дошёл до штатной регистрации в IMS и проверки вызова. Параметр VoPS остался частью проверенной конфигурации для LTE. Для звонков нужно подтвердить совместимость профиля телефона, регистрацию в IMS, установление вызова и передачу звука. В 1.0.0 в рабочий сценарий вошли IPv4 и SMS.

## Публикация на GitHub

### 1. Создайте репозиторий

Выберите **New repository**, задайте имя `lablte-windows` и видимость **Public**. Оставьте выключенным создание README, `.gitignore` и лицензии. Эти файлы уже входят в заготовку. [Документация GitHub по импорту локального репозитория](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github)

### 2. Проверьте и отправьте исходники

Откройте PowerShell в подготовленной папке `git`. Проверьте файлы первого коммита. Базы реальных абонентов, выгрузки SIM, логи и захваты трафика храните отдельно. CSV в `examples/` содержат вымышленные профили.

```powershell
git status --short
git diff --cached --stat
```

Чтобы GitHub связал коммит с вашим профилем, задайте имя автора и адрес из **Settings → Emails**. Для приватности можно скопировать выданный GitHub адрес `noreply`. Команды меняют настройки только этого репозитория. [Документация GitHub об адресе автора](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address)

```powershell
git config user.name 'Ваше имя или псевдоним'
git config user.email 'Ваш адрес из настроек GitHub'
```

Подставьте свой логин GitHub вместо `YOUR-LOGIN`. При первом `push` пройдите предложенную Git авторизацию.

```powershell
git commit -m "LabLTE 1.0.0 source snapshot"
git remote add origin https://github.com/YOUR-LOGIN/lablte-windows.git
git remote -v
git push -u origin main
git tag -a v1.0.0 -m "LabLTE 1.0.0"
git push origin v1.0.0
```

### 3. Оформите страницу проекта

В блоке **About** нажмите шестерёнку и вставьте это описание в **Description**.

> Experimental srsRAN 4G port for Windows x64 and USRP B210. Run an isolated LTE lab with IPv4, SMS and a native desktop app.

В поле **Topics** добавьте `srsran`, `lte`, `sdr`, `usrp`, `b210`, `windows`, `4g`, `cpp` и `wintun`. По этим темам проект можно найти в каталоге GitHub. [Документация GitHub по темам](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics)

Для анонса подойдёт заголовок **LabLTE — srsRAN 4G on Windows for USRP B210**. Покажите один проверенный сценарий, например доставку SMS с ПК на Galaxy A52 или обмен IP-трафиком. Для скриншота подставьте вымышленные данные абонентов.

### 4. Создайте релиз с исходниками

Откройте **Releases → Draft a new release**, выберите тег `v1.0.0` и назовите релиз **LabLTE 1.0.0 — Experimental Windows port**. В описание можно перенести список возможностей и раздел **Verification** из этого файла. Отметьте **This is a pre-release**, учитывая текущий объём аппаратных проверок, и нажмите **Publish release**. GitHub формирует архив исходников по тегу автоматически. [Документация GitHub по релизам](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)

Для первой публикации достаточно исходников с лицензией и сведениями о зависимостях. Перед добавлением `LabLTE-1.0.0-win64.zip` проверьте условия распространения конкретных DLL и файлов UHD из вашей сборки. [Лицензия](LICENSE) · [Сведения о зависимостях](NOTICE.md)
