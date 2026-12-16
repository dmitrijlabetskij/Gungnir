use crate::{
    Engine, configured_sing_box, connection_status, find_system_tool, interface_exists, load_exit, loyalsoldier, proxy, routing,
    render_xray, save_exit, subscription, warp,
};
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, SetAttribute};
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use crossterm::{execute, queue};
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use unicode_width::UnicodeWidthChar;

const NAVIGATION: &str = "↑ ↓  Выбор    Enter  Открыть    Esc  Назад";
const EDITING: &str = "Enter  Сохранить    Esc  Отмена    Ctrl+Shift+V / Shift+Insert  Вставить";

type Result<T> = std::result::Result<T, String>;

pub fn run() -> Result<()> {
    let mut screen = Screen::open()?;
    let mut selected = 0;
    let mut note = String::new();
    loop {
        let connected = interface_exists("warp") || interface_exists("sb-tun");
        let engine = Engine::load().unwrap_or(Engine::Auto);
        let mut summary = vec![connection_status().unwrap_or_else(|error| error)];
        let transport = crate::masque::Mode::load().unwrap_or(crate::masque::Mode::Auto);
        let warp = if crate::masque::profile_path().is_file() { "профиль MASQUE готов" } else { "нужен профиль MASQUE" };
        summary.push(format!("WARP: {} · {warp}", transport.label()));
        summary.push(match load_exit() {
            Ok(exit) => {
                let (host, port) = exit.endpoint();
                let host = subscription::safe_label(host, 80);
                let host = if host.contains(':') { format!("[{host}]") } else { host };
                format!("VPS: {host}:{port} · {} · {}", exit.name(), engine_label(engine))
            }
            Err(_) => format!("VPS: выберите профиль · {}", engine_label(engine)),
        });
        if !note.is_empty() {
            summary.push(note.clone());
        }
        let actions = [
            if connected { "Отключить" } else { "Подключить" },
            "WARP",
            "VPS и подписки",
            "Ядро VPS",
            "Пинг через прокси",
            "Настройки пинга",
            "Диагностика",
            "Маршрутизация",
            "Выход",
        ];
        let Some(choice) = screen.menu(crate::APP_NAME, &summary, &mut selected, actions.len(), |i| actions[i].into())? else {
            return Ok(());
        };
        let result = match choice {
            0 if connected => screen.command("Отключение", &["disconnect"], true),
            0 => screen.command("Подключение", &["connect"], true),
            1 => warp_settings(&mut screen),
            2 => vps_settings(&mut screen),
            3 => choose_engine(&mut screen),
            4 => screen.command("Пинг через прокси", &["ping"], false),
            5 => ping_settings(&mut screen),
            6 => diagnostics(&mut screen),
            7 => routing_settings(&mut screen),
            _ => return Ok(()),
        };
        if screen.quit || screen.interrupted.load(Ordering::Relaxed) {
            return Ok(());
        }
        note = match result {
            Ok(message) => message.unwrap_or_default(),
            Err(error) => {
                screen.text("Ошибка", &error)?;
                String::new()
            }
        };
        if screen.quit {
            return Ok(());
        }
    }
}

fn engine_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Auto => "Авто",
        Engine::SingBox => "sing-box",
        Engine::Xray => "Xray",
    }
}

fn choose_engine(screen: &mut Screen) -> Result<Option<String>> {
    let engines = [Engine::Auto, Engine::SingBox, Engine::Xray];
    let current = Engine::load()?;
    let mut selected = engines.iter().position(|&engine| engine == current).unwrap_or(0);
    let summary = ["Ядро транспорта до VPS. Системный TUN обслуживает sing-box.".into()];
    let Some(index) = screen.menu("Ядро VPS", &summary, &mut selected, engines.len(), |i| engine_label(engines[i]).into())? else {
        return Ok(None);
    };
    let engine = engines[index];
    if let Ok(exit) = load_exit() {
        engine.resolve(&exit)?;
    }
    engine.save()?;
    Ok(Some(format!("Ядро для следующего подключения: {}", engine_label(engine))))
}

fn warp_settings(screen: &mut Screen) -> Result<Option<String>> {
    let actions = [
        "Зарегистрировать MASQUE", "Импортировать профиль MASQUE", "Транспорт WARP",
        "Инструменты AmneziaWG", "Назад",
    ];
    let Some(choice) = screen.menu("WARP", &[], &mut 0, actions.len(), |i| actions[i].into())? else {
        return Ok(None);
    };
    match choice {
        0 => {
            if !crate::masque::profile_path().exists() && !confirm_registration(screen)? { return Ok(None); }
            screen.command("Регистрация устройства MASQUE", &["masque-register"], false)
        }
        1 => {
            let Some(path) = screen.input("Импорт MASQUE", "Путь к JSON-конфигу usque", false)? else { return Ok(None); };
            screen.command("Импорт MASQUE", &["masque-import", &path], false)
        }
        2 => {
            use crate::masque::Mode;
            let modes = [Mode::Auto, Mode::Http2, Mode::Http3];
            let current = Mode::load()?;
            let mut selected = modes.iter().position(|&mode| mode == current).unwrap_or(0);
            let info = ["Авто и HTTP/2 пробуют два способа разделения ClientHello. HTTP/3 подключается напрямую по QUIC.".into()];
            let Some(index) = screen.menu("Транспорт WARP", &info, &mut selected, modes.len(), |i| modes[i].label().into())? else {
                return Ok(None);
            };
            modes[index].save()?;
            Ok(Some(format!("Транспорт для следующего подключения: {}", modes[index].label())))
        }
        3 => warp_awg_settings(screen),
        _ => Ok(None),
    }
}

fn warp_awg_settings(screen: &mut Screen) -> Result<Option<String>> {
    let actions = ["Подобрать стратегию AmneziaWG", "Импортировать AWG-файл", "Зарегистрировать WARP",
        "Импорт из warp-cli", "Назад"];
    let details = ["Отдельная диагностика AmneziaWG.".into()];
    let Some(choice) = screen.menu("Инструменты AmneziaWG", &details, &mut 0, actions.len(), |i| actions[i].into())? else {
        return Ok(None);
    };
    match choice {
        0 => {
            let exit = load_exit().map_err(|_| "сначала выберите профиль в разделе «VPS и подписки»")?;
            Engine::load()?.resolve(&exit)?;
            if warp::needs_registration() && !confirm_registration(screen)? {
                return Ok(None);
            }
            screen.command("Подбор WARP · проверка доступа к выбранному VPS", &["warp-search", "--register"], true)
        }
        1 => {
            let Some(path) = screen.input("Импорт WARP", "Путь к файлу AmneziaWG", false)? else { return Ok(None); };
            screen.command("Импорт WARP", &["import-warp", &path], false)
        }
        2 => {
            if warp::needs_registration() && !confirm_registration(screen)? { return Ok(None); }
            screen.command("Регистрация WARP в Cloudflare", &["warp-register"], false)
        }
        3 => {
            let details = [
                "Нужна существующая регистрация официального клиента в режиме WireGuard.".into(),
                "Приложение сохранит локальную копию параметров туннеля.".into(),
            ];
            let actions = ["Назад", "Импортировать регистрацию"];
            if screen.menu("Импорт из warp-cli", &details, &mut 0, actions.len(), |i| actions[i].into())? != Some(1) {
                return Ok(None);
            }
            screen.command("Импорт из warp-cli", &["warp-import-cli"], true)
        }
        _ => Ok(None),
    }
}

fn confirm_registration(screen: &mut Screen) -> Result<bool> {
    let details = [
        "Будет создано бесплатное устройство на серверах Cloudflare WARP.".into(),
        "Продолжая, вы принимаете условия Cloudflare WARP.".into(),
    ];
    let actions = ["Назад", "Зарегистрировать устройство"];
    Ok(screen.menu("Регистрация WARP", &details, &mut 0, actions.len(), |i| actions[i].into())? == Some(1))
}

fn vps_settings(screen: &mut Screen) -> Result<Option<String>> {
    let actions = ["Вставить ссылку VLESS/Hysteria2", "Выбрать VPS из подписки", "Добавить или заменить URL подписки",
        "Маршрут обновления подписок", "Удалить подписку", "Назад"];
    let Some(choice) = screen.menu("VPS и подписки", &[], &mut 0, actions.len(), |i| actions[i].into())? else {
        return Ok(None);
    };
    match choice {
        0 => {
            let Some(uri) = screen.input("Импорт VPS", "Вставьте ссылку VLESS или Hysteria2", true)? else { return Ok(None); };
            let exit = save_exit(&uri)?;
            Ok(Some(format!("Выбран VPS {}. Профиль применится при подключении.", exit.name())))
        }
        1 => {
            let Some(source) = select_subscription(screen, "Открыть подписку")? else { return Ok(None); };
            open_subscription(screen, &source)
        }
        2 => {
            let Some(name) = screen.input("Добавление подписки", "Имя. Существующее имя заменит URL.", false)? else { return Ok(None); };
            subscription::validate_name(&name)?;
            let Some(url) = screen.input("Добавление подписки", "Вставьте URL подписки HTTP(S). Содержимое скрыто.", true)? else { return Ok(None); };
            let source = subscription::Source { name, url };
            subscription::save(&source)?;
            Ok(open_subscription(screen, &source)?.or_else(|| Some("Подписка сохранена.".into())))
        }
        3 => subscription_route_settings(screen),
        4 => {
            let Some(source) = select_subscription(screen, "Удалить подписку")? else { return Ok(None); };
            let actions = ["Назад".into(), format!("Удалить «{}»", source.name)];
            if screen.menu("Удаление подписки", &[], &mut 0, actions.len(), |i| actions[i].clone())? != Some(1) {
                return Ok(None);
            }
            subscription::remove(&source.name)?;
            Ok(Some("Подписка удалена. Текущий VPS можно использовать.".into()))
        }
        _ => Ok(None),
    }
}

fn subscription_route_settings(screen: &mut Screen) -> Result<Option<String>> {
    use subscription::DownloadRoute;
    let routes = [DownloadRoute::Auto, DownloadRoute::Connection, DownloadRoute::Masque];
    let current = DownloadRoute::load()?;
    let mut selected = routes.iter().position(|&route| route == current).unwrap_or(0);
    let details = ["Авто использует активное подключение приложения. Если оно отключено, используется MASQUE.".into()];
    let Some(index) = screen.menu("Маршрут обновления подписок", &details, &mut selected, routes.len(), |i| {
        routes[i].label().into()
    })? else {
        return Ok(None);
    };
    let route = routes[index];
    route.save()?;
    Ok(Some(format!("Маршрут обновления подписок: {}", route.label())))
}

fn open_subscription(screen: &mut Screen, source: &subscription::Source) -> Result<Option<String>> {
    match subscription::cached(source) {
        Ok(Some(feed)) => return choose_node(screen, source, feed, "Сохранённая копия"),
        Ok(None) => {}
        Err(error) => {
            screen.text("Ошибка чтения сохранённой копии", &error)?;
            if screen.quit { return Ok(None); }
        }
    }
    let Some(feed) = screen.refresh_feed(source)? else { return Ok(None); };
    choose_node(screen, source, feed, "Подписка обновлена")
}

fn select_subscription(screen: &mut Screen, title: &str) -> Result<Option<subscription::Source>> {
    let mut sources = subscription::list()?;
    if sources.is_empty() {
        screen.text(title, "Список пуст. Добавьте URL в разделе «VPS и подписки».")?;
        return Ok(None);
    }
    let selected = screen.menu(title, &[], &mut 0, sources.len(), |i| sources[i].name.clone())?;
    Ok(selected.map(|index| sources.remove(index)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Pending,
    Working(u32),
    Failed,
}

struct FeedView {
    results: Vec<Health>,
    order: Vec<usize>,
}

impl FeedView {
    fn new(count: usize) -> Self {
        Self { results: vec![Health::Pending; count], order: (0..count).collect() }
    }

    fn update(&mut self, samples: &[crate::sweep::Sample]) {
        for sample in samples {
            let Some(status) = self.results.get_mut(sample.index) else { continue; };
            *status = match (sample.ms, *status) {
                (Some(ms), Health::Working(old)) => Health::Working(((u64::from(old) * 2 + u64::from(ms)) / 3) as u32),
                (Some(ms), _) => Health::Working(ms),
                (None, _) => Health::Failed,
            };
        }
    }

    fn sort(&mut self) {
        self.order.sort_unstable_by_key(|&index| {
            let key = match self.results[index] {
                Health::Working(ms) => (0, ms),
                Health::Pending => (1, 0),
                Health::Failed => (2, 0),
            };
            (key, index)
        });
    }

    fn line(&self, feed: &subscription::Feed, id: usize) -> String {
        let node = &feed.nodes[id];
        let result = match self.results[id] {
            Health::Working(ms) => format!("{ms:>4} мс"),
            Health::Pending => "     · ".into(),
            Health::Failed => "   сбой".into(),
        };
        let details = format!("{} · {}", node.server, node.kind);
        if node.label.is_empty() { format!("{result}  {details}") } else {
            format!("{result}  {} · {details}", node.label)
        }
    }
}

fn choose_node(
    screen: &mut Screen, source: &subscription::Source, mut feed: subscription::Feed, status: &str,
) -> Result<Option<String>> {
    use crate::{privilege::FeedJob, sweep::Event as Update};

    let mut view = FeedView::new(feed.nodes.len());
    let mut job: Option<FeedJob> = None;
    let mut selected: usize = 0;
    let mut phase = format!("{status} · Профили VPS: {} · Пропущено: {}", feed.nodes.len(), feed.skipped);
    let mut redraw = true;
    let mut visible = 1;
    loop {
        if screen.quit || screen.interrupted.load(Ordering::Relaxed) {
            screen.quit = true;
            return Ok(None);
        }
        let mut results_changed = false;
        let mut ended = false;
        if let Some(ref active) = job {
            while let Ok(update) = active.events.try_recv() {
                redraw = true;
                match update {
                    Update::Results(samples) => {
                        view.update(&samples);
                        results_changed = true;
                    }
                    Update::Stage(message) => phase = message,
                    Update::Error(error) => {
                        phase = format!("Ошибка: {error}");
                        ended = true;
                    }
                    Update::Finished => {
                        phase = "Проверка завершена.".into();
                        ended = true;
                    }
                    Update::Ready => {}
                }
            }
        }
        if ended { job = None; }
        if results_changed {
            let id = selected.checked_sub(1).map(|pos| view.order[pos]);
            view.sort();
            if let Some(id) = id {
                selected = view.order.iter().position(|&entry| entry == id).unwrap_or(0) + 1;
            }
        }

        if redraw {
            let (_, height) = screen.frame("Серверы подписки", "↑ ↓  Выбор    Enter  Открыть    P  Проверка    R  Обновить    Esc  Назад")?;
            let working = view.results.iter().filter(|value| matches!(value, Health::Working(_))).count();
            let checked = view.results.iter().filter(|&&value| value != Health::Pending).count();
            screen.line(1, &phase, false)?;
            screen.line(2, &format!("Рабочих {working} из {} · Проверено {checked}", view.results.len()), false)?;
            visible = height.saturating_sub(5).max(1) as usize;
            let first = selected.saturating_sub(visible - 1);
            for row in first..(first + visible).min(view.order.len() + 1) {
                let label = if row == 0 {
                    if job.is_some() { "Остановить проверки".into() } else { "Проверить все серверы".into() }
                } else {
                    view.line(&feed, view.order[row - 1])
                };
                screen.line(4 + (row - first) as u16, &format!("  {label}"), selected == row)?;
            }
            screen.out.flush().map_err(io_error)?;
            redraw = false;
        }

        if !event::poll(Duration::from_millis(100)).map_err(io_error)? { continue; }
        let input = event::read().map_err(io_error)?;
        redraw = true;
        let Some(key) = screen.key(input) else { continue; };
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return Ok(None),
            KeyCode::Up | KeyCode::Char('k') => selected = selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => selected = (selected + 1).min(view.order.len()),
            KeyCode::PageUp => selected = selected.saturating_sub(visible),
            KeyCode::PageDown => selected = (selected + visible).min(view.order.len()),
            KeyCode::Home => selected = 0,
            KeyCode::End => selected = view.order.len(),
            KeyCode::Enter if selected != 0 => {
                let id = view.order[selected - 1];
                save_exit(&feed.nodes[id].uri)?;
                return Ok(Some("VPS выбран. Профиль применится при следующем подключении.".into()));
            }
            KeyCode::Char('r' | 'R' | 'к' | 'К') => {
                if job.is_some() && subscription::DownloadRoute::load()?.resolve() == subscription::DownloadRoute::Masque {
                    phase = "Остановите проверку клавишей P перед обновлением через MASQUE.".into();
                    continue;
                }
                match screen.refresh_feed(source) {
                    Ok(Some(updated)) => {
                        let old = selected.checked_sub(1).map(|pos| feed.nodes[view.order[pos]].uri.as_str());
                        selected = old.and_then(|uri| updated.nodes.iter().position(|node| node.uri == uri))
                            .map_or(0, |index| index + 1);
                        let _ = job.take();
                        feed = updated;
                        view = FeedView::new(feed.nodes.len());
                        phase = format!("Подписка обновлена · Профили VPS: {} · Пропущено: {}", feed.nodes.len(), feed.skipped);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        screen.text("Обновление не удалось", &error)?;
                        phase = "Показана последняя сохранённая копия.".into();
                    }
                }
            }
            KeyCode::Enter | KeyCode::Char('p' | 'P' | 'з' | 'З') => {
                if job.take().is_some() {
                    phase = "Проверка остановлена.".into();
                } else {
                    match screen.start_feed_check(&feed) {
                        Ok(active) => {
                            let old_selection = selected.checked_sub(1).map(|pos| view.order[pos]);
                            view = FeedView::new(feed.nodes.len());
                            selected = old_selection.map_or(0, |id| id + 1);
                            job = Some(active);
                            phase = "Запуск проверки…".into();
                        }
                        Err(error) => phase = format!("Ошибка: {error}"),
                    }
                }
            }
            _ => {}
        }
    }
}

fn ping_settings(screen: &mut Screen) -> Result<Option<String>> {
    let url = proxy::url()?;
    let host = url.split_once("://").unwrap().1.split(['/', '?', '#']).next().unwrap();
    let host = host.rsplit('@').next().unwrap();
    let details = [format!("Сервер проверки: {}", subscription::safe_label(host, 80))];
    let actions = ["Изменить URL", "Вернуть URL по умолчанию", "Назад"];
    match screen.menu("Настройки пинга", &details, &mut 0, actions.len(), |i| actions[i].into())? {
        Some(0) => {
            let Some(url) = screen.input("URL пинга", "Введите или вставьте URL HTTP(S)", true)? else { return Ok(None); };
            proxy::set_url(&url)?;
        }
        Some(1) => proxy::set_url(proxy::DEFAULT_URL)?,
        _ => return Ok(None),
    }
    Ok(Some("URL проверки сохранён.".into()))
}

fn routing_settings(screen: &mut Screen) -> Result<Option<String>> {
    let mut settings = routing::Settings::load()?;
    let mut selected = 0;
    let details = [
        "Отрабатывает первое совпавшее правило. Остальной трафик идёт через VPS.".into(),
        "Пинг через прокси проверяет VPS. Для проверки правил используйте системный маршрут.".into(),
    ];
    loop {
        let connected = proxy::active();
        let first_rule = if connected { 5 } else { 3 };
        let total = settings.entries.len() + first_rule;
        selected = selected.min(total - 1);
        let choice = screen.menu("Маршрутизация", &details, &mut selected, total, |i| match i {
            0 => "Добавить домен, IP-адрес или сеть".into(),
            1 => "Загрузить набор из репозитория".into(),
            2 => "Каталог Loyalsoldier".into(),
            3 if connected => "Переподключить и применить правила".into(),
            4 if connected => "Проверить URL по правилам".into(),
            i => {
                let entry = &settings.entries[i - first_rule];
                format!("{} · {}", entry.name, entry.action.label())
            }
        })?;
        let Some(choice) = choice else { return Ok(None); };
        let result = match choice {
            0 => add_manual_route(screen, &mut settings),
            1 => add_repository_route(screen, &mut settings),
            2 => loyalsoldier_settings(screen, &mut settings),
            3 if connected => {
                screen.command("Отключение", &["disconnect"], true)?;
                return screen.command("Применение правил", &["connect"], true);
            }
            4 if connected => {
                if let Some(url) = screen.input("Проверка системного маршрута", "Введите URL HTTP(S)", false)? {
                    screen.busy("Проверка системного маршрута")?;
                    let result = crate::http::request(&url, &[
                        "--noproxy", "*", "--connect-timeout", "6", "--max-time", "12",
                        "--output", "/dev/null", "--write-out", "HTTP %{http_code}",
                    ], None, 128);
                    match result {
                        Ok(status) => screen.text("Системный маршрут", &String::from_utf8_lossy(&status))?,
                        Err(error) => screen.text("Системный маршрут", &error)?,
                    }
                }
                if screen.quit {
                    return Ok(None);
                }
                continue;
            }
            index => edit_route(screen, &mut settings, index - first_rule),
        };
        match result {
            Ok(true) => {
                if let Err(error) = settings.save() {
                    screen.text("Ошибка сохранения правил", &error)?;
                    settings = routing::Settings::load()?;
                }
            }
            Ok(false) => {}
            Err(error) => screen.text("Ошибка маршрутизации", &error)?,
        }
        if screen.quit { return Ok(None); }
    }
}

fn choose_route_action(screen: &mut Screen, current: routing::Action) -> Result<Option<routing::Action>> {
    use routing::Action;
    let actions = [Action::Vps, Action::Direct, Action::Block];
    let mut selected = actions.iter().position(|&action| action == current).unwrap_or(0);
    Ok(screen.menu("Действие правила", &[], &mut selected, actions.len(), |i| actions[i].label().into())?
        .map(|index| actions[index]))
}

fn add_manual_route(screen: &mut Screen, settings: &mut routing::Settings) -> Result<bool> {
    let Some(input) = screen.input("Новое правило", "Домен с поддоменами, IP-адрес или сеть CIDR", false)? else {
        return Ok(false);
    };
    let Some(action) = choose_route_action(screen, routing::Action::Vps)? else { return Ok(false); };
    settings.entries.push(routing::Entry::manual(&input, action)?);
    Ok(true)
}

fn add_repository_route(screen: &mut Screen, settings: &mut routing::Settings) -> Result<bool> {
    let Some(name) = screen.input("Набор правил", "Имя набора", false)? else { return Ok(false); };
    let Some(url) = screen.input("Набор правил", "HTTPS-ссылка на файл sing-box JSON или SRS", true)? else {
        return Ok(false);
    };
    let Some(action) = choose_route_action(screen, routing::Action::Vps)? else { return Ok(false); };
    let entry = screen.routing_download(|| routing::Entry::repository(name, url, action))?;
    settings.entries.push(entry);
    Ok(true)
}

fn loyalsoldier_settings(screen: &mut Screen, settings: &mut routing::Settings) -> Result<bool> {
    use loyalsoldier::{Catalog, Kind};
    let mut catalog = match Catalog::load() {
        Ok(catalog) => catalog,
        Err(error) => {
            screen.text("Ошибка чтения Loyalsoldier", &error)?;
            None
        }
    };
    let mut selected = 0;
    loop {
        let details = [if catalog.is_some() {
            "Списки сохранены локально. Выбор списка и действия не требует прав администратора.".into()
        } else {
            "Загрузите каталог, чтобы выбрать список доменов или сетей.".into()
        }];
        let actions = ["Списки доменов geosite", "Списки сетей geoip", "Скачать или обновить каталог"];
        let choice = screen.menu("Каталог Loyalsoldier", &details, &mut selected, actions.len(), |i| actions[i].into())?;
        let Some(choice) = choice else { return Ok(false); };
        if let Some(ref catalog) = catalog {
            if choice < 2 {
                let kind = if choice == 0 { Kind::Site } else { Kind::Ip };
                return choose_loyalsoldier_list(screen, settings, catalog, kind);
            }
        }
        let methods = ["Через подключение приложения или MASQUE", "По маршруту ОС (без пароля)"];
        let info = ["Второй вариант скачивает публичные файлы по текущему маршруту ОС.".into()];
        let method = screen.menu("Загрузка каталога", &info, &mut 0, methods.len(), |i| methods[i].into())?;
        let Some(method) = method else { continue; };
        let direct = method == 1;
        let download = || Catalog::download(direct, |catalog| settings.refresh_loyalsoldier(catalog));
        let result = if direct {
            screen.busy("Загрузка каталога Loyalsoldier")?;
            download()
        } else {
            screen.routing_download(download)
        };
        match result {
            Ok(replacements) => {
                if !replacements.is_empty() {
                    for (index, entry) in replacements {
                        settings.entries[index] = entry;
                    }
                    if let Err(error) = settings.save() {
                        screen.text("Ошибка сохранения правил", &error)?;
                        *settings = routing::Settings::load()?;
                    }
                }
                catalog = Catalog::load()?;
                if choice < 2 {
                    let kind = if choice == 0 { Kind::Site } else { Kind::Ip };
                    if let Some(ref catalog) = catalog {
                        return choose_loyalsoldier_list(screen, settings, catalog, kind);
                    }
                }
            }
            Err(error) => screen.text("Ошибка обновления Loyalsoldier", &error)?,
        }
        if screen.quit { return Ok(false); }
    }
}

fn choose_loyalsoldier_list(
    screen: &mut Screen, settings: &mut routing::Settings, catalog: &loyalsoldier::Catalog, kind: loyalsoldier::Kind,
) -> Result<bool> {
    let lists = catalog.lists(kind)?;
    let title = format!("Loyalsoldier · {}", kind.label());
    let mut filter = String::new();
    let mut selected = 0;
    loop {
        let names: Vec<_> = lists.names().filter(|name| name.contains(&filter)).collect();
        let details = [format!("Списков: {}", names.len())];
        let choice = screen.menu(&title, &details, &mut selected, names.len() + 1, |i| {
            if i == 0 { "Поиск по имени списка".into() } else { names[i - 1].into() }
        })?;
        let Some(choice) = choice else { return Ok(false); };
        if choice == 0 {
            if let Some(query) = screen.input("Поиск по имени списка", "Имя, часть имени или * для сброса", false)? {
                filter = if query == "*" { String::new() } else { query.to_ascii_lowercase() };
            }
            continue;
        }
        let name = names[choice - 1];
        let key = format!("{}:{name}", kind.label());
        let index = settings.entries.iter().position(|entry| entry.loyal && entry.name == key);
        let current = index.map_or(routing::Action::Vps, |index| settings.entries[index].action);
        let Some(action) = choose_route_action(screen, current)? else { continue; };
        screen.busy("Проверка выбранного списка")?;
        let entry = routing::Entry::loyalsoldier(kind, name, action, lists.rule(name)?)?;
        if let Some(index) = index {
            settings.entries[index] = entry;
        } else {
            settings.entries.push(entry);
        }
        return Ok(true);
    }
}

fn edit_route(screen: &mut Screen, settings: &mut routing::Settings, index: usize) -> Result<bool> {
    let entry = &settings.entries[index];
    let mut actions = vec!["Изменить действие"];
    if entry.url.is_some() { actions.push("Обновить из репозитория"); }
    if index > 0 { actions.push("Поднять выше"); }
    if index + 1 < settings.entries.len() { actions.push("Опустить ниже"); }
    actions.push("Удалить правило");
    let Some(choice) = screen.menu(&entry.name, &[], &mut 0, actions.len(), |i| actions[i].into())? else {
        return Ok(false);
    };
    match actions[choice] {
        "Изменить действие" => {
            let Some(action) = choose_route_action(screen, entry.action)? else { return Ok(false); };
            settings.entries[index].action = action;
        }
        "Обновить из репозитория" => screen.routing_download(|| settings.entries[index].refresh())?,
        "Поднять выше" => settings.entries.swap(index, index - 1),
        "Опустить ниже" => settings.entries.swap(index, index + 1),
        "Удалить правило" => { settings.entries.remove(index); }
        _ => return Ok(false),
    }
    Ok(true)
}

fn diagnostics(screen: &mut Screen) -> Result<Option<String>> {
    let actions = ["Проверить настройки", "Конфигурация sing-box (содержит данные доступа)", "Конфигурация Xray (содержит данные доступа)", "Назад"];
    let choice = screen.menu("Диагностика", &[], &mut 0, actions.len(), |i| actions[i].into())?;
    let json = match choice {
        Some(0) => return screen.command("Проверка настроек", &["check"], false),
        Some(1) => {
            let exit = load_exit()?;
            configured_sing_box(&exit, Engine::load()?.resolve(&exit)?, None)?
        }
        Some(2) => render_xray(&load_exit()?)?,
        _ => return Ok(None),
    };
    let value: serde_json::Value = serde_json::from_str(&json).map_err(|error| error.to_string())?;
    let json = serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?;
    screen.text("Конфигурация", &json)?;
    Ok(None)
}

struct Screen {
    out: io::Stdout,
    quit: bool,
    interrupted: Arc<AtomicBool>,
    signals: Vec<signal_hook::SigId>,
}

impl Screen {
    fn open() -> Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err("для TUI откройте приложение в терминале; список команд доступен через help".into());
        }
        let mut screen = Self {
            out: io::stdout(),
            quit: false,
            interrupted: Arc::new(AtomicBool::new(false)),
            signals: Vec::new(),
        };
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            screen.signals.push(signal_hook::flag::register(signal, screen.interrupted.clone()).map_err(io_error)?);
        }
        enable_raw_mode().map_err(io_error)?;
        execute!(screen.out, EnterAlternateScreen, EnableBracketedPaste, Hide).map_err(io_error)?;
        Ok(screen)
    }

    fn key(&mut self, input: Event) -> Option<KeyEvent> {
        let Event::Key(key) = input else { return None; };
        if key.kind == KeyEventKind::Release {
            return None;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return Some(KeyEvent::from(KeyCode::Esc));
        }
        Some(key)
    }

    fn event(&mut self) -> Result<Event> {
        while !self.interrupted.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(100)).map_err(io_error)? {
                return event::read().map_err(io_error);
            }
        }
        self.quit = true;
        Ok(Event::Key(KeyEvent::from(KeyCode::Esc)))
    }

    fn menu(
        &mut self, title: &str, summary: &[String], selected: &mut usize, count: usize,
        label: impl Fn(usize) -> String,
    ) -> Result<Option<usize>> {
        if self.quit || count == 0 { return Ok(None); }
        *selected = (*selected).min(count - 1);
        loop {
            let (_, height) = self.frame(title, NAVIGATION)?;
            let header = summary.len().min(height.saturating_sub(5) as usize);
            for (index, line) in summary.iter().take(header).enumerate() {
                self.line(2 + index as u16, line, false)?;
            }
            let start_row = 2 + header as u16 + u16::from(header != 0);
            let visible = height.saturating_sub(start_row + 1).max(1) as usize;
            let first = selected.saturating_sub(visible - 1);
            for index in first..(first + visible).min(count) {
                self.line(start_row + (index - first) as u16, &format!("  {}", label(index)), index == *selected)?;
            }
            self.out.flush().map_err(io_error)?;
            let input = self.event()?;
            let Some(key) = self.key(input) else { continue; };
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1).min(count - 1),
                KeyCode::PageUp => *selected = selected.saturating_sub(visible),
                KeyCode::PageDown => *selected = (*selected + visible).min(count - 1),
                KeyCode::Home => *selected = 0,
                KeyCode::End => *selected = count - 1,
                KeyCode::Enter => return Ok(Some(*selected)),
                KeyCode::Esc | KeyCode::Char('q') => return Ok(None),
                _ => {}
            }
        }
    }

    fn input(&mut self, title: &str, instruction: &str, secret: bool) -> Result<Option<String>> {
        let mut field = Input::default();
        let mut note = String::new();
        loop {
            let (width, height) = self.frame(title, EDITING)?;
            if height > 2 {
                self.line(2, instruction, false)?;
            }
            if height > 4 {
                self.line(3, &field.display(width as usize, secret), true)?;
            }
            if height > 5 {
                self.line(4, &note, false)?;
            }
            self.out.flush().map_err(io_error)?;
            let input = self.event()?;
            if let Event::Paste(text) = input {
                match field.paste(&text) {
                    Ok(()) => note.clear(),
                    Err(error) => note = error,
                }
                continue;
            }
            let Some(key) = self.key(input) else { continue; };
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            match key.code {
                KeyCode::Enter if !field.text.trim().is_empty() => return Ok(Some(field.text.trim().into())),
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('v') if ctrl => {
                    note = clipboard().and_then(|text| field.paste(&text)).err().unwrap_or_default();
                }
                KeyCode::Insert if key.modifiers.contains(KeyModifiers::SHIFT) => {
                    note = clipboard().and_then(|text| field.paste(&text)).err().unwrap_or_default();
                }
                KeyCode::Char('u') if ctrl => { field = Input::default(); note.clear(); }
                KeyCode::Home => field.cursor = 0,
                KeyCode::End => field.cursor = field.text.len(),
                KeyCode::Left => field.cursor = field.before(),
                KeyCode::Right => field.cursor = field.after(),
                KeyCode::Backspace => {
                    let before = field.before();
                    field.text.drain(before..field.cursor);
                    field.cursor = before;
                    note.clear();
                }
                KeyCode::Delete => { field.text.drain(field.cursor..field.after()); note.clear(); }
                KeyCode::Char(character) if !ctrl && !character.is_control() => {
                    let mut buf = [0; 4];
                    note = field.insert(character.encode_utf8(&mut buf)).err().unwrap_or_default();
                }
                _ => {}
            }
        }
    }

    fn text(&mut self, title: &str, text: &str) -> Result<()> {
        if self.quit { return Ok(()); }
        let mut offset: usize = 0;
        loop {
            let (width, height) = self.frame(title, "↑ ↓  Прокрутка    Enter / Esc  Назад")?;
            let lines = wrap(text, width.saturating_sub(1).max(1) as usize);
            let limit = height.saturating_sub(3).max(1) as usize;
            offset = offset.min(lines.len().saturating_sub(limit));
            for (index, line) in lines.iter().skip(offset).take(limit).enumerate() {
                self.line(2 + index as u16, line, false)?;
            }
            self.out.flush().map_err(io_error)?;
            let input = self.event()?;
            let Some(key) = self.key(input) else { continue; };
            match key.code {
                KeyCode::Down => offset += 1,
                KeyCode::Up => offset = offset.saturating_sub(1),
                KeyCode::PageDown => offset += limit,
                KeyCode::PageUp => offset = offset.saturating_sub(limit),
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                _ => {}
            }
        }
    }

    fn busy(&mut self, title: &str) -> Result<()> {
        self.frame(title, "Подождите…")?;
        self.out.flush().map_err(io_error)
    }

    fn command(&mut self, title: &str, args: &[&str], authorize: bool) -> Result<Option<String>> {
        self.busy(title)?;
        let exe = std::env::current_exe().map_err(io_error)?;
        let mut cmd = Command::new(exe);
        cmd.args(args);
        if authorize {
            // A text polkit agent may need its own terminal input mode.
            disable_raw_mode().map_err(io_error)?;
            execute!(self.out, DisableBracketedPaste, Show, MoveTo(0, 3)).map_err(io_error)?;
            cmd.stdin(Stdio::inherit());
        }
        let output = cmd.output();
        if authorize {
            enable_raw_mode().map_err(io_error)?;
            execute!(self.out, EnableBracketedPaste, Hide).map_err(io_error)?;
        }
        let output = output.map_err(io_error)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(if stderr.trim().is_empty() { stdout.trim().into() } else { stderr.trim().into() });
        }
        Ok(stdout.lines().last().map(str::to_owned))
    }

    fn routing_download<T>(&mut self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.busy("Загрузка правил маршрутизации")?;
        if proxy::active() {
            return action();
        }
        disable_raw_mode().map_err(io_error)?;
        let result = (|| {
            execute!(self.out, DisableBracketedPaste, Show, MoveTo(0, 3)).map_err(io_error)?;
            action()
        })();
        enable_raw_mode().map_err(io_error)?;
        execute!(self.out, EnableBracketedPaste, Hide).map_err(io_error)?;
        result
    }

    fn refresh_feed(&mut self, source: &subscription::Source) -> Result<Option<subscription::Feed>> {
        use subscription::DownloadRoute;
        let route = DownloadRoute::load()?.resolve();
        if route == DownloadRoute::Connection {
            self.busy("Обновление через активное подключение WARP → VPS")?;
            return subscription::refresh(source, route).map(Some);
        }
        if !crate::masque::profile_path().is_file() && !crate::masque::connected() {
            if !confirm_registration(self)? { return Ok(None); }
            self.command("Регистрация устройства MASQUE", &["masque-register"], false)?;
        }
        self.busy("Обновление подписки через MASQUE")?;
        disable_raw_mode().map_err(io_error)?;
        let result = (|| {
            execute!(self.out, DisableBracketedPaste, Show, MoveTo(0, 3)).map_err(io_error)?;
            subscription::refresh(source, route).map(Some)
        })();
        enable_raw_mode().map_err(io_error)?;
        execute!(self.out, EnableBracketedPaste, Hide).map_err(io_error)?;
        result
    }

    fn start_feed_check(&mut self, feed: &subscription::Feed) -> Result<crate::privilege::FeedJob> {
        use crate::sweep::Event as Update;
        use std::sync::mpsc::RecvTimeoutError;
        use std::time::Instant;

        let choice = Engine::load()?;
        self.busy("Проверка подписки · авторизация")?;
        disable_raw_mode().map_err(io_error)?;
        let result = (|| {
            execute!(self.out, DisableBracketedPaste, Show, MoveTo(0, 3)).map_err(io_error)?;
            let job = crate::privilege::check_feed(feed, choice)?;
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline && !self.interrupted.load(Ordering::Relaxed) {
                match job.events.recv_timeout(Duration::from_millis(100)) {
                    Ok(Update::Ready) => return Ok(job),
                    Ok(Update::Error(error)) => return Err(error),
                    Err(RecvTimeoutError::Disconnected) => return Err("проверка подписки не запустилась".into()),
                    _ => {}
                }
            }
            Err("проверка не запустилась: истекло ожидание авторизации или запуск отменён".into())
        })();
        enable_raw_mode().map_err(io_error)?;
        execute!(self.out, EnableBracketedPaste, Hide).map_err(io_error)?;
        result
    }

    fn frame(&mut self, title: &str, footer: &str) -> Result<(u16, u16)> {
        let (width, height) = crossterm::terminal::size().map_err(io_error)?;
        queue!(self.out, Clear(ClearType::All)).map_err(io_error)?;
        self.line(0, title, true)?;
        if height > 1 { self.line(height - 1, footer, false)?; }
        Ok((width, height))
    }

    fn line(&mut self, row: u16, text: &str, highlight: bool) -> Result<()> {
        let (width, height) = crossterm::terminal::size().map_err(io_error)?;
        if row >= height || width < 2 { return Ok(()); }
        queue!(self.out, MoveTo(0, row)).map_err(io_error)?;
        if highlight { queue!(self.out, SetAttribute(Attribute::Reverse)).map_err(io_error)?; }
        let mut written = 0;
        for character in text.chars().filter(|c| !c.is_control()) {
            let cells = character.width().unwrap_or(0);
            if written + cells >= width as usize { break; }
            write!(self.out, "{character}").map_err(io_error)?;
            written += cells;
        }
        queue!(self.out, SetAttribute(Attribute::Reset)).map_err(io_error)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(self.out, DisableBracketedPaste, Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
        for signal in &self.signals {
            signal_hook::low_level::unregister(*signal);
        }
    }
}

#[derive(Default)]
struct Input {
    text: String,
    cursor: usize,
}

impl Input {
    fn insert(&mut self, text: &str) -> Result<()> {
        if self.text.len() + text.len() > 16 * 1024 {
            return Err("в поле можно ввести до 16 КиБ".into());
        }
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
        Ok(())
    }

    fn paste(&mut self, text: &str) -> Result<()> {
        let text = text.trim();
        if text.chars().any(|character| character.is_control()) {
            return Err("вставьте одну строку без управляющих символов".into());
        }
        self.insert(text)
    }

    fn before(&self) -> usize {
        self.text[..self.cursor].char_indices().next_back().map(|(index, _)| index).unwrap_or(0)
    }

    fn after(&self) -> usize {
        self.cursor + self.text[self.cursor..].chars().next().map(char::len_utf8).unwrap_or(0)
    }

    fn display(&self, width: usize, secret: bool) -> String {
        let mask = |character| if secret { '•' } else { character };
        let space = width.saturating_sub(6);
        let mut available = space;
        let mut before = Vec::new();
        for c in self.text[..self.cursor].chars().rev().map(mask) {
            let cells = c.width().unwrap_or(0);
            if cells > available { break; }
            before.push(c);
            available -= cells;
        }
        let left: String = before.into_iter().rev().collect();
        let right: String = self.text[self.cursor..].chars().map(mask)
            .take_while(|c| {
                let cells = c.width().unwrap_or(0);
                if cells > available { return false; }
                available -= cells;
                true
            }).collect();
        format!("  {left}│{right}  ")
    }
}

fn clipboard() -> Result<String> {
    for (name, args) in [
        ("wl-paste", &["--no-newline"][..]),
        ("xclip", &["-selection", "clipboard", "-out"][..]),
        ("xsel", &["--clipboard", "--output"][..]),
    ] {
        if let Some(tool) = find_system_tool(name) {
            if let Ok(output) = Command::new(tool).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output() {
                if output.status.success() {
                    return String::from_utf8(output.stdout).map_err(|_| "буфер обмена содержит текст в другой кодировке".into());
                }
            }
        }
    }
    Err("Вставьте через Ctrl+Shift+V, Shift+Insert или меню терминала.".into())
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut output = Vec::new();
    for line in text.lines() {
        let mut segment = String::new();
        let mut cells = 0;
        for character in line.chars().filter(|c| !c.is_control()) {
            let length = character.width().unwrap_or(0);
            if cells + length > width && !segment.is_empty() {
                output.push(std::mem::take(&mut segment));
                cells = 0;
            }
            segment.push(character);
            cells += length;
        }
        output.push(segment);
    }
    output
}

fn io_error(error: io::Error) -> String { error.to_string() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_working_servers_first_and_reinserts_a_recovered_server() {
        let mut view = FeedView::new(5);
        view.update(&[
            crate::sweep::Sample { index: 4, ms: Some(40) },
            crate::sweep::Sample { index: 0, ms: None },
            crate::sweep::Sample { index: 2, ms: Some(20) },
        ]);
        view.sort();
        assert_eq!(view.order, [2, 4, 1, 3, 0]);
        view.update(&[
            crate::sweep::Sample { index: 4, ms: None },
            crate::sweep::Sample { index: 0, ms: Some(10) },
        ]);
        view.sort();
        assert_eq!(view.order, [0, 2, 1, 3, 4]);
    }

    #[test]
    fn paste_keeps_the_url_and_hides_it_when_rendered() {
        let mut input = Input::default();
        input.paste("\r\nhttps://example.test/sub?q=a%2Bb&token=secret\r\n").unwrap();
        assert_eq!(input.text, "https://example.test/sub?q=a%2Bb&token=secret");
        assert!(!input.display(70, true).contains("secret"));
        assert!(input.paste("line\nsecond").is_err());
    }
}
