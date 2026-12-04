use crate::{Engine, effective_uid, find_system_tool};
use std::env;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

struct StagingDir(PathBuf);

impl StagingDir {
    fn new() -> Result<Self, String> {
        let mktemp = find_system_tool("mktemp").ok_or("не найдена системная команда mktemp")?;
        let mut last_error = String::new();
        let candidates = env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .into_iter()
            .chain([env::temp_dir(), PathBuf::from("/var/tmp")]);
        for parent in candidates.filter(|path| path.is_absolute()) {
            let result = Command::new(&mktemp)
                .arg("-d")
                .arg(parent.join("warp-vps.XXXXXXXXXX"))
                .output()
                .map_err(|e| format!("не удалось запустить mktemp: {e}"))?;
            if !result.status.success() {
                last_error = String::from_utf8_lossy(&result.stderr).trim().to_owned();
                continue;
            }
            let path = result.stdout.strip_suffix(b"\n").unwrap_or(&result.stdout);
            let dir = Self(PathBuf::from(std::ffi::OsString::from_vec(path.to_vec())));
            let probe = dir.0.join("exec-check");
            fs::File::create(&probe).and_then(|file| file.set_permissions(fs::Permissions::from_mode(0o700)))
                .map_err(|e| format!("не удалось подготовить {}: {e}", dir.0.display()))?;
            if can_execute(&probe) {
                fs::remove_file(probe).map_err(|e| e.to_string())?;
                return Ok(dir);
            }
            last_error = format!("в {} запрещено выполнение файлов", parent.display());
        }
        Err(format!("не удалось создать временный каталог для helper: {last_error}"))
    }

    fn copy_binary(&self, source: &Path) -> Result<PathBuf, String> {
        let name = source.file_name().ok_or("у бинарника отсутствует имя файла")?;
        let target = self.0.join(name);
        fs::copy(source, &target)
            .and_then(|_| fs::set_permissions(&target, fs::Permissions::from_mode(0o700)))
            .map_err(|e| format!("не удалось подготовить {}: {e}", source.display()))?;
        Ok(target)
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn can_execute(path: &Path) -> bool {
    unsafe extern "C" {
        fn access(path: *const std::ffi::c_char, mode: std::ffi::c_int) -> std::ffi::c_int;
    }
    CString::new(path.as_os_str().as_bytes()).is_ok_and(|path| unsafe { access(path.as_ptr(), 1) == 0 })
}

struct Helper {
    command: Command,
    _staging: Option<StagingDir>,
    engines: PathBuf,
}

impl Helper {
    fn new(action: &str, engine: Option<Engine>) -> Result<Self, String> {
        let exe = env::current_exe().map_err(|e| format!("не удалось найти warp-vps: {e}"))?;
        let app_bin = exe.parent().ok_or("не удалось определить каталог warp-vps")?;
        // Copy AppImage files before asking polkit to cross the FUSE boundary.
        let staging = if env::var_os("WARP_VPS_BUNDLE").is_some() && effective_uid() != 0 {
            Some(StagingDir::new()?)
        } else {
            None
        };
        let (helper, engines) = if let Some(dir) = &staging {
            if let Some(engine) = engine {
                dir.copy_binary(&app_bin.join("sing-box"))?;
                if engine == Engine::Xray {
                    dir.copy_binary(&app_bin.join("xray"))?;
                }
            }
            (dir.copy_binary(&exe)?, dir.0.clone())
        } else {
            (exe.clone(), app_bin.to_owned())
        };
        let mut command = if effective_uid() == 0 {
            Command::new(&helper)
        } else {
            let pkexec = find_system_tool("pkexec").ok_or("нужен pkexec (polkit)")?;
            let mut command = Command::new(pkexec);
            command.arg(&helper);
            command
        };
        command.arg(action);
        Ok(Self { command, _staging: staging, engines })
    }
    fn stage_usque(&self) -> Result<(), String> {
        if let Some(dir) = &self._staging {
            let app_bin = crate::executable_dir().ok_or("не найден каталог AppImage")?;
            let source = app_bin.join("usque");
            if source.is_file() {
                dir.copy_binary(&source)?;
            }
        }
        Ok(())
    }

}

pub struct Connect<'a> {
    pub exit: &'a Path,
    pub engine: Engine,
    pub masque: &'a Path,
    pub mode: crate::masque::Mode,
    pub routing: &'a Path,
}

pub fn run(action: &str, profiles: Option<Connect<'_>>) -> Result<(), String> {
    let mut helper = Helper::new(action, profiles.as_ref().map(|options| options.engine))?;
    if let Some(options) = profiles {
        helper.stage_usque()?;
        helper.command.arg(options.exit).arg(&helper.engines).arg(options.engine.name())
            .arg(options.masque).arg(options.mode.name()).arg(options.routing);
    }
    let status = helper.command.status().map_err(|e| format!("не удалось запустить helper: {e}"))?;
    check_status(status)
}

pub fn warp_strategy(path: &Path, exit: &Path, engine: Engine) -> Result<usize, String> {
    let mut helper = Helper::new("--root-warp-search", Some(engine))?;
    let result = helper.command.arg(path).arg(exit).arg(&helper.engines).arg(engine.name())
        .stdin(Stdio::inherit()).stderr(Stdio::inherit()).output()
        .map_err(|e| format!("не удалось запустить проверку WARP: {e}"))?;
    check_status(result.status)?;
    let output = std::str::from_utf8(&result.stdout).map_err(|_| "не получена стратегия WARP")?;
    output.trim().parse().map_err(|_| "не получена стратегия WARP".into())
}

pub fn official_warp_profile() -> Result<Vec<u8>, String> {
    let mut helper = Helper::new("--root-warp-import-cli", None)?;
    let result = helper.command.stdin(Stdio::inherit()).stderr(Stdio::inherit()).output()
        .map_err(|e| format!("не удалось прочитать регистрацию warp-cli: {e}"))?;
    check_status(result.status)?;
    Ok(result.stdout)
}

pub struct FeedJob {
    pub events: std::sync::mpsc::Receiver<crate::sweep::Event>,
    _control: std::process::ChildStdin,
}

pub fn check_feed(feed: &crate::subscription::Feed, choice: Engine) -> Result<FeedJob, String> {
    use crate::sweep::Event;
    use std::io::{BufRead, BufReader, Read};

    let request = StagingDir::new()?;
    let request_file = request.0.join("nodes.json");
    let uris: Vec<_> = feed.nodes.iter().map(|node| node.uri.as_str()).collect();
    let data = serde_json::to_vec(&uris).map_err(|e| e.to_string())?;
    if data.len() > 16 * 1024 * 1024 {
        return Err("данные профилей подписки превышают 16 МиБ".into());
    }
    crate::secure_write(&request_file, &data)?;
    let profile = std::path::absolute(crate::masque::profile_path()).map_err(|e| e.to_string())?;
    let mode = crate::masque::Mode::load()?;
    let mut helper = Helper::new("--root-feed-check", Some(Engine::Xray))?;
    helper.stage_usque()?;
    let mut child = helper.command.arg(&request_file).arg(profile).arg(&helper.engines).arg(choice.name()).arg(mode.name())
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("не удалось запустить проверку подписки: {e}"))?;
    let control = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (events_tx, events) = std::sync::mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let _staging = (helper, request);
        let errors = std::thread::spawn(move || {
            let mut details = String::new();
            let _ = stderr.take(4096).read_to_string(&mut details);
            details
        });
        let mut completed = false;
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(event) = serde_json::from_str::<Event>(&line) {
                completed |= matches!(event, Event::Error(_) | Event::Finished);
                if events_tx.send(event).is_err() { break; }
            }
        }
        let status = child.wait();
        let details = errors.join().unwrap_or_default();
        if !completed {
            let error = if !details.trim().is_empty() {
                details.trim().to_owned()
            } else {
                status.map_or_else(|e| e.to_string(), |s| format!("проверка подписки завершилась ({s})"))
            };
            let _ = events_tx.send(Event::Error(error));
        }
    }).map_err(|e| format!("не удалось запустить наблюдение за проверкой: {e}"))?;
    Ok(FeedJob { events, _control: control })
}

fn check_status(status: ExitStatus) -> Result<(), String> {
    match status.code() {
        Some(0) => Ok(()),
        Some(126) => Err("авторизация polkit отменена".into()),
        Some(127) => Err("polkit не смог авторизовать или запустить helper; см. сообщение выше".into()),
        _ => Err(format!("helper завершился с ошибкой ({status}); см. сообщение выше")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_helper_is_private_executable_and_removed_after_use() {
        let dir = StagingDir::new().unwrap();
        let helper = dir.copy_binary(&find_system_tool("true").unwrap()).unwrap();
        assert_eq!(fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&helper).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(Command::new(&helper).status().unwrap().success());
        drop(dir);
        assert!(!helper.exists());
    }
}


pub fn download_feed(url: &str) -> Result<Vec<u8>, String> {
    crate::http::validate_url(url)?;
    let request = StagingDir::new()?;
    let request_file = request.0.join("subscription-url");
    crate::secure_write(&request_file, url.as_bytes())?;
    let profile = std::path::absolute(crate::masque::profile_path()).map_err(|e| e.to_string())?;
    let mode = crate::masque::Mode::load()?;
    let mut helper = Helper::new("--root-feed-download", Some(Engine::SingBox))?;
    helper.stage_usque()?;
    let result = helper.command.arg(request_file).arg(profile).arg(&helper.engines).arg(mode.name())
        .stdin(Stdio::inherit()).output().map_err(|e| format!("не удалось запустить обновление подписки: {e}"))?;
    if !result.status.success() && !result.stderr.is_empty() {
        return Err(String::from_utf8_lossy(&result.stderr).trim().to_owned());
    }
    check_status(result.status)?;
    Ok(result.stdout)
}


pub fn download_loyalsoldier() -> Result<Vec<u8>, String> {
    let profile = std::path::absolute(crate::masque::profile_path()).map_err(|e| e.to_string())?;
    let mode = crate::masque::Mode::load()?;
    let mut helper = Helper::new("--root-loyalsoldier-download", Some(Engine::SingBox))?;
    helper.stage_usque()?;
    let output = helper.command.arg(profile).arg(&helper.engines).arg(mode.name())
        .stdin(Stdio::inherit()).output().map_err(|e| format!("не удалось запустить загрузку Loyalsoldier: {e}"))?;
    if !output.status.success() && !output.stderr.is_empty() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    check_status(output.status)?;
    Ok(output.stdout)
}
