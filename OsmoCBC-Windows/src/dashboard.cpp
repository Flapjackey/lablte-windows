// SPDX-License-Identifier: AGPL-3.0-or-later
#include "dashboard.hpp"
#include "service.hpp"
#include "pws_reference.h"

#include <algorithm>
#include <sstream>
#include <string_view>
#include <nlohmann/json.hpp>

namespace cbc {
namespace {
using nlohmann::json;

constexpr std::string_view page_start = R"HTML(<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OsmoCBC</title>
<style>
  :root { color-scheme: light; font-family: "Segoe UI", system-ui, sans-serif;
          --ink: #24221c; --paper: #f3eee0; --white: #fefbf2; --wine: #4e2328;
          --olive: #404e36; --sand: #d9cfb7; --amber: #f0b65b; --muted: #6f6657;
          color: var(--ink); background: var(--paper); }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; grid-template-columns: 231px minmax(0, 1fr); }
  .sidebar { background: var(--wine); color: var(--white); border-right: 6px solid var(--sand);
             border-top: 7px solid var(--amber); padding: 21px 22px; }
  .brand { display: block; color: inherit; text-decoration: none; font: bold 2rem/1.1 Georgia, serif; }
  .sidebar p { margin-top: 7px; color: var(--sand); font: .78rem/1.5 Consolas, monospace; }
  .sidebar .running { color: var(--white); font: .9rem/1.35 "Segoe UI", system-ui, sans-serif; margin-top: 23px; }
  .sidebar .running::before { background: #b0ca75; }
  .sidebar .running[data-offline]::before { background: var(--amber); }
  main { width: 100%; max-width: 1440px; padding: 27px clamp(22px, 3vw, 42px) 36px; }
  h1, h2, p { margin: 0; }
  h1 { font: normal clamp(1.9rem, 4vw, 2.45rem)/1.12 Georgia, serif; margin-bottom: 18px; }
  h2 { font-size: 1.04rem; font-weight: 650; }
  .running::before { content: ""; display: inline-block; width: .56rem; height: .56rem;
                     margin: 0 .5rem .04rem 0; background: currentColor; }
  a { color: var(--wine); text-underline-offset: .2em; }
  :focus-visible { outline: 2px solid var(--wine); outline-offset: 3px; }
  .sidebar :focus-visible { outline-color: var(--amber); }
  .counts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px;
            margin: 0 0 18px; padding: 0; }
  .counts > div { min-width: 0; padding: 13px 15px; background: var(--sand); border-top: 3px solid var(--olive); }
  .muted, th { color: var(--muted); }
  dt { font-size: .88rem; }
  dd { margin: 4px 0 0; font: 1.65rem/1.15 Consolas, monospace; font-variant-numeric: tabular-nums; }
  section { background: var(--white); border: 1px solid var(--sand); margin-bottom: 15px; }
  .section-title { display: flex; justify-content: space-between; align-items: baseline;
                   flex-wrap: wrap; gap: 8px; padding: 14px 16px; }
  .empty { padding: 0 16px 15px; }
  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th, td { padding: 10px 16px; border-top: 1px solid var(--sand); vertical-align: top; }
  th { font-size: .84rem; font-weight: 600; text-align: left; }
  tr:nth-child(even) td { background: #f8f3e7; }
  code { font-family: Consolas, monospace; font-size: .92em; white-space: nowrap; }
  .good { color: var(--olive); font-weight: 650; }
  summary { cursor: pointer; color: var(--wine); white-space: nowrap; }
  ul { margin: 8px 0 0; padding-left: 18px; }
  .name { max-width: 260px; overflow-wrap: anywhere; }
  nav, .link-actions { display: flex; flex-wrap: wrap; gap: .4rem; }
  nav { padding-bottom: 7px; margin-bottom: 17px; border-bottom: 1px solid var(--muted); }
  nav a, button { padding: .48rem .8rem; border: 1px solid var(--muted); color: var(--ink);
                 background: var(--white); font: inherit; font-size: .91rem; text-decoration: none; }
  nav a[aria-current], button.primary { background: var(--olive); border-color: var(--olive); color: var(--white); }
  button.emission:enabled { background: var(--amber); border-color: var(--wine); font-weight: 650; }
  button.emission:enabled:hover { background: var(--sand); }
  nav a:hover, button:enabled:hover { background: var(--sand); color: var(--ink); }
  button { cursor: pointer; } button:disabled { background: var(--sand); border-color: var(--sand); color: var(--muted); cursor: default; }
  .link-grid { display: grid; grid-template-columns: minmax(250px, 1fr) minmax(300px, 1.5fr); gap: 15px; align-items: start; }
  .link-panel { min-width: 0; padding: 16px; }
  .link-panel .running { margin: .65rem 0 0; color: var(--olive); }
  .link-panel label { display: block; margin: .9rem 0 .35rem; }
  .link-panel input, .link-panel textarea { width: 100%; padding: .55rem .65rem; border: 1px solid var(--muted);
      background: var(--white); color: inherit; font: inherit; }
  .link-panel input { font-family: Consolas, monospace; }
  .link-panel textarea { display: block; min-height: 7rem; resize: vertical; }
  .link-actions { margin-top: .75rem; }
  .alert-text { white-space: pre-wrap; overflow-wrap: anywhere; }
  .emission-text { border-left: 4px solid var(--amber); margin: 0 16px 15px; padding: 8px 12px; background: var(--paper); }
  #active-alert { margin-top: .5rem; }
  #alert-result { margin-top: .6rem; color: var(--olive); }
  #alert-result[data-error] { color: var(--wine); }
  @media (max-width: 940px) { .link-grid { display: block; } }
  @media (max-width: 720px) {
    body { display: block; }
    .sidebar { border-right: 0; padding: 12px 20px; display: flex; flex-wrap: wrap; align-items: center; gap: .5rem 1rem; }
    .brand { font-size: 1.55rem; }
    .sidebar p, .sidebar .running { margin-top: 0; }
    main { padding: 16px 14px 26px; }
    .counts { gap: 6px; }
    .counts > div { padding: 8px 6px; }
    .counts dt { font-size: .75rem; }
    dd { font-size: 1.25rem; }
  }
</style>
</head>
<body>
<aside class="sidebar" aria-label="Сервер OsmoCBC">
  <a class="brand" href="/">OsmoCBC</a>
  <p>ЦЕНТР ОПОВЕЩЕНИЙ</p>
  <p id="server-status" class="running" role="status">Сервер работает</p>
</aside>
<main>
)HTML";

void render_navigation(std::ostringstream& html, bool alerts)
{
    html << R"(<nav aria-label="Разделы"><a href="/")" << (alerts ? "" : R"( aria-current="page")")
         << R"(>Состояние сервера</a><a href="/alerts")" << (alerts ? R"( aria-current="page")" : "")
         << R"(>Связь оповещений</a></nav>)";
}

std::string escape_html(std::string_view value)
{
    std::string result;
    for (const char ch : value) {
        switch (ch) {
        case '&': result += "&amp;"; break;
        case '<': result += "&lt;"; break;
        case '>': result += "&gt;"; break;
        case '"': result += "&quot;"; break;
        case '\'': result += "&#39;"; break;
        default: result += ch; break;
        }
    }
    return result;
}

std::string_view state_label(std::string_view state)
{
    if (state == "ready") return "На связи";
    if (state == "initializing") return "Подключается";
    if (state == "offline") return "Нет связи";
    if (state == "active") return "Активно";
    if (state == "expired") return "Завершено";
    if (state == "creating") return "Создаётся";
    if (state == "deleting") return "Останавливается";
    if (state == "accepted") return "Подтверждено";
    if (state == "partial") return "Частично принято";
    if (state == "rejected") return "Отклонено";
    if (state == "unconfirmed") return "Ожидает подтверждения";
    if (state == "busy") return "Узел занят";
    return "—";
}

void render_peers(std::ostringstream& html, const json& peers, const std::optional<AlertOverview>& alerts)
{
    html << R"(<section aria-labelledby="peers"><div class="section-title"><h2 id="peers">Подключения</h2></div>)";
    if (peers.empty() && !alerts) {
        html << R"(<p class="empty muted">В конфигурации пока нет узлов.</p></section>)";
        return;
    }
    html << R"(<div class="scroll"><table><thead><tr><th>Узел</th><th>Протокол</th><th>Адрес</th><th>Состояние</th></tr></thead><tbody>)";
    if (alerts) {
        html << R"(<tr><td><a href="/alerts">LabLTE</a></td><td>Игровой канал</td><td><code>TCP 12346</code></td><td id="lab-link-status")"
             << (alerts->connected ? R"( class="good")" : "") << '>'
             << (alerts->connected ? "На связи" : alerts->listening ? "Ожидает LabLTE" : "Канал закрыт")
             << "</td></tr>";
    }
    for (const auto& peer : peers) {
        const auto state = peer.at("state").get<std::string>();
        const auto protocol = peer.at("protocol") == "cbsp" ? "CBSP" : "SBc-AP";
        html << R"(<tr><td class="name">)" << escape_html(peer.at("name").get<std::string>())
             << "</td><td>" << protocol << "</td><td>";
        for (const auto& address : peer.at("addresses"))
            html << "<code>" << escape_html(address.get<std::string>()) << "</code> ";
        html << "</td><td";
        if (state == "ready")
            html << R"( class="good")";
        html << '>' << (peer.at("mode") == "disabled" ? "Отключён" : state_label(state));
        const auto error = peer.at("last_error").get<std::string>();
        if (!error.empty())
            html << R"(<div class="muted name">)" << escape_html(error) << "</div>";
        html << "</td></tr>";
    }
    html << "</tbody></table></div></section>";
}

void render_messages(std::ostringstream& html, const json& messages)
{
    constexpr std::size_t display_limit = 100;
    html << R"(<section aria-labelledby="messages"><div class="section-title"><h2 id="messages">Сообщения Cell Broadcast</h2>)";
    if (messages.size() > display_limit)
        html << R"(<a href="/api/ecbe/v1/message">Все сообщения ()" << messages.size() << ")</a>";
    html << "</div>";
    if (messages.empty()) {
        html << R"(<p class="empty muted">Сообщений пока нет.</p></section>)";
        return;
    }
    html << R"(<div class="scroll"><table><thead><tr><th>ID</th><th>Тип</th><th>Источник</th><th>Состояние</th><th>Доставка</th></tr></thead><tbody>)";
    for (std::size_t i = 0; i < (std::min)(display_limit, messages.size()); ++i) {
        const auto& message = messages.at(i);
        const auto id = message.at("message_id").get<std::uint16_t>();
        html << R"(<tr><td><a href="/api/ecbe/v1/message/)" << id << R"("><code>)" << id << "</code></a></td><td>"
             << (message.at("type") == "etws" ? "ETWS" : "CBS") << R"(</td><td class="name">)"
             << escape_html(message.at("cbe_name").get<std::string>()) << "</td><td>"
             << state_label(message.at("state").get<std::string>()) << "</td><td>";
        const auto& deliveries = message.at("peers");
        if (deliveries.empty()) {
            html << "Нет узлов";
        } else {
            html << R"(<details id="delivery-)" << id << R"("><summary>По узлам ()" << deliveries.size() << ")</summary><ul>";
            for (const auto& [name, delivery] : deliveries.items())
                html << R"(<li class="name">)" << escape_html(name) << " — "
                     << state_label(delivery.at("status").get<std::string>()) << "</li>";
            html << "</ul></details>";
        }
        html << "</td></tr>";
    }
    html << "</tbody></table></div></section>";
}

void render_game_alert(std::ostringstream& html, const AlertOverview& overview)
{
    html << R"(<section aria-labelledby="game-alert-heading"><div class="section-title"><h2 id="game-alert-heading">)"
         << (overview.emission ? "Выброс" : "Игровое оповещение")
         << R"(</h2><a href="/alerts">Открыть пульт</a></div>)";
    if (overview.alert.empty()) {
        html << R"(<p id="game-alert-text" class="empty muted">Нет активного оповещения.</p>)";
    } else {
        html << R"(<p id="game-alert-state" class="empty )" << (overview.polled ? "good" : "muted") << R"(">)"
             << (overview.polled ? "Запрошено LabLTE" : "Опубликовано · ожидает LabLTE")
             << R"(</p><p id="game-alert-text" class="empty alert-text)" << (overview.emission ? " emission-text" : "")
             << R"(">)" << escape_html(overview.alert) << "</p>";
    }
    html << "</section>";
}
}

std::string render_dashboard(Service& service, const std::optional<AlertOverview>& alerts, bool overview_only)
{
    const auto peers = service.peers();
    const auto messages = service.messages();
    const auto connected = static_cast<std::size_t>(std::ranges::count_if(peers, [](const auto& peer) { return peer.at("state") == "ready"; }));
    const auto expired = static_cast<std::size_t>(std::ranges::count_if(messages, [](const auto& message) { return message.at("state") == "expired"; }));
    std::ostringstream html;
    if (!overview_only) {
        html << page_start << R"(<h1>Состояние сервера</h1>)";
        render_navigation(html, false);
        html << R"(<div id="overview">)";
    }
    html << R"(<dl class="counts"><div><dt>Узлы на связи</dt><dd id="count-connected">)"
         << connected + (alerts && alerts->connected) << " / " << peers.size() + alerts.has_value()
         << R"(</dd></div><div><dt>Текущие сообщения</dt><dd id="count-current">)"
         << messages.size() - expired + (alerts && !alerts->alert.empty())
         << R"(</dd></div><div><dt>Завершённые</dt><dd id="count-completed">)"
         << expired + (alerts ? alerts->completed : 0) << "</dd></div></dl>";
    render_peers(html, peers, alerts);
    if (alerts) render_game_alert(html, *alerts);
    render_messages(html, messages);
    if (!overview_only) html << R"HTML(</div>
<script>
const overview = document.getElementById('overview');
const status = document.getElementById('server-status');
let previous;
async function updateOverview() {
    let online = false;
    try {
        const reply = await fetch('/dashboard/overview', {cache: 'no-store', signal: AbortSignal.timeout(4000)});
        if (!reply.ok) throw new Error();
        const markup = await reply.text();
        if (markup !== previous) {
            const expanded = [...overview.querySelectorAll('details[open]')].map(item => item.id);
            overview.innerHTML = markup;
            for (const id of expanded) {
                const item = document.getElementById(id);
                if (item) item.open = true;
            }
            previous = markup;
        }
        online = true;
    } catch { }
    const label = online ? 'Сервер работает' : 'Связь с сервером потеряна';
    if (status.textContent !== label) status.textContent = label;
    status.toggleAttribute('data-offline', !online);
    setTimeout(updateOverview, 2000);
}
setTimeout(updateOverview, 2000);
</script>
</main></body></html>)HTML";
    return std::move(html).str();
}

std::string render_alerts_dashboard()
{
    std::ostringstream html;
    html << page_start << "<h1>Связь оповещений</h1>";
    render_navigation(html, true);
    html << R"HTML(
<div class="link-grid">
<section class="link-panel" aria-labelledby="connection-heading">
  <h2 id="connection-heading">Подключение LabLTE · TCP 12346</h2>
  <p id="link-status" class="running" role="status">Проверяю состояние…</p>
  <div class="link-actions">
    <button id="open-link" class="primary" disabled>Открыть канал</button>
    <button id="close-link" disabled>Закрыть канал</button>
  </div>
  <div id="key-panel" hidden>
    <label for="link-key">Ключ подключения</label>
    <input id="link-key" type="password" readonly spellcheck="false" autocomplete="off">
    <div class="link-actions"><button id="show-key" type="button">Показать ключ</button></div>
  </div>
</section>
<section class="link-panel" aria-labelledby="alert-heading">
  <h2 id="alert-heading">Игровое оповещение</h2>
  <p id="active-alert" class="muted alert-text">Нет активного оповещения.</p>
  <p id="publication-state" class="muted" hidden></p>
  <form id="alert-form">
    <label for="new-alert">Новый текст</label>
    <textarea id="new-alert" maxlength="1000" required></textarea>
    <div class="link-actions">
      <button id="publish-alert" class="primary" type="submit" disabled>Опубликовать</button>
      <button id="emit-alert" class="emission" type="button" disabled>Объявить выброс</button>
      <button id="clear-alert" type="button" disabled>Снять</button>
    </div>
  </form>
  <p id="alert-result" role="status" hidden></p>
</section>
<section class="link-panel" aria-labelledby="diagnostics-heading">
  <h2 id="diagnostics-heading">Офлайн-диагностика LabLTE</h2>
  <form id="diagnostics-form">
    <label for="diagnostics-country">Страна для справки</label>
    <select id="diagnostics-country">)HTML";
    for (const auto& reference : offline_pws::references) {
        html << "<option value=\"" << reference.country << "\" data-url=\"" << reference.url << "\">"
             << reference.russian << " · " << reference.system << "</option>";
    }
    html << R"HTML(</select>
    <div class="link-actions">
      <button id="run-diagnostics" class="primary" disabled>Запустить офлайн-проверки</button>
      <a id="diagnostics-doc" target="_blank" rel="noopener noreferrer">Официальная справка</a>
    </div>
  </form>
  <p id="diagnostics-status" role="status" class="muted"></p>
  <p id="diagnostics-result" role="status" hidden></p>
</section>
</div>
<script>
const get = id => document.getElementById(id);
const key = get('link-key');
const draft = get('new-alert');
const result = get('alert-result');
const headers = {'X-Alert-Admin': '1', 'Content-Type': 'text/plain; charset=utf-8'};
let state = {};
let busy = false;
let updateId = 0;
function render() {
    get('open-link').disabled = busy || state.listening !== false;
    get('close-link').disabled = busy || !state.listening;
    get('publish-alert').disabled = busy || !state.listening;
    get('emit-alert').disabled = busy || !state.listening;
    get('clear-alert').disabled = busy || !state.alert;
    const diagnostics = state.diagnostics || {};
    get('run-diagnostics').disabled = busy || !diagnostics.available;
    const diagnosticLabels = {queued: 'Ожидает LabLTE', running: 'Передано в LabLTE', pass: 'Проверка пройдена',
        fail: 'Проверка завершилась с ошибкой', cancelled: 'Проверка отменена', expired: 'LabLTE не вернул результат вовремя'};
    const diagnosis = diagnosticLabels[diagnostics.status] ||
        (diagnostics.available ? 'LabLTE готов к проверке' : 'Ожидаю LabLTE с поддержкой офлайн-проверок');
    const options = [...get('diagnostics-country').options];
    const country = options.find(option => option.value === diagnostics.country);
    get('diagnostics-status').textContent = country ? diagnosis + ' · ' + country.textContent : diagnosis;
    get('link-status').textContent = state.listening === undefined ? 'Пульт недоступен' :
        state.connected ? 'LabLTE на связи' : state.listening ? 'Ожидаю LabLTE' : 'Канал закрыт';
    get('key-panel').hidden = !state.listening;
    if (key.value !== (state.key || '')) {
        key.value = state.key || '';
        key.type = 'password';
        get('show-key').textContent = 'Показать ключ';
    }
    const alert = state.alert || 'Нет активного оповещения.';
    if (get('active-alert').textContent !== alert) get('active-alert').textContent = alert;
    get('active-alert').classList.toggle('emission-text', Boolean(state.emission));
    const publication = get('publication-state');
    publication.hidden = !state.alert;
    publication.textContent = state.polled ? 'Запрошено LabLTE' : 'Опубликовано · ожидает LabLTE';
    publication.classList.toggle('good', Boolean(state.polled));
    const status = get('server-status');
    const online = state.listening !== undefined;
    const label = online ? 'Сервер работает' : 'Связь с сервером потеряна';
    if (status.textContent !== label) status.textContent = label;
    status.toggleAttribute('data-offline', !online);
}
async function update() {
    const id = ++updateId;
    let next;
    try {
        const reply = await fetch('/alerts/state', {headers, cache: 'no-store', signal: AbortSignal.timeout(4000)});
        if (!reply.ok) throw new Error();
        next = await reply.json();
    } catch { next = {}; }
    if (id !== updateId) return;
    state = next;
    render();
}
async function command(name, body) {
    const feedback = name === 'diagnostics' ? get('diagnostics-result') : result;
    busy = true;
    ++updateId;
    render();
    feedback.hidden = true;
    feedback.removeAttribute('data-error');
    try {
        const reply = await fetch('/alerts/' + name, {method: 'POST', headers, body: body || '', signal: AbortSignal.timeout(6000)});
        if (!reply.ok) throw new Error(await reply.text());
        if (name === 'publish') draft.value = '';
        if (name === 'publish' || name === 'clear' || name === 'emission') {
            feedback.textContent = name === 'emission' ? 'Выброс объявлен.' :
                name === 'publish' ? 'Оповещение опубликовано.' : 'Оповещение снято.';
            feedback.hidden = false;
        }
    } catch (error) {
        feedback.textContent = error.name === 'TimeoutError' ? 'Сервер не ответил вовремя.' : error.message || 'Пульт недоступен.';
        feedback.setAttribute('data-error', '');
        feedback.hidden = false;
    }
    await update();
    busy = false;
    render();
}
get('open-link').onclick = () => command('start');
get('close-link').onclick = () => command('stop');
get('clear-alert').onclick = () => command('clear');
get('emit-alert').onclick = () => command('emission');
get('show-key').onclick = () => {
    key.type = key.type === 'password' ? 'text' : 'password';
    get('show-key').textContent = key.type === 'text' ? 'Скрыть ключ' : 'Показать ключ';
    if (key.type === 'text') key.select();
};
get('alert-form').onsubmit = event => { event.preventDefault(); command('publish', draft.value); };
get('diagnostics-form').onsubmit = event => {
    event.preventDefault(); command('diagnostics', get('diagnostics-country').value);
};
function showDiagnosticsReference() {
    get('diagnostics-doc').href = get('diagnostics-country').selectedOptions[0].dataset.url;
}
get('diagnostics-country').onchange = showDiagnosticsReference;
showDiagnosticsReference();
async function poll() {
    if (!busy) await update();
    setTimeout(poll, 2000);
}
poll();
</script>
</main></body></html>)HTML";
    return std::move(html).str();
}
}
