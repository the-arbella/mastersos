//! The desktop: the session of each mode and the web app launchers (Ruling 7, 8; spec §6.5;
//! config profiles design §4). What each mode does is one row of [`Profile`]: a locked session
//! (`learning`, and a legacy `mode = "browser"` Group) or the full desktop (`full`).
//!
//! - **dconf**：`/etc/dconf/db/mastersos.d/50-mastersos` 与 `locks/50-mastersos`（profile `user` 是
//!   `user-db:user` + `system-db:mastersos`，镜像里）。内容变了（或上次 `dconf update` 没成功）才跑 `dconf update`。
//! - **网页应用**：`google-chrome-stable --app=<url>` 的 `.desktop`（Ruling 8），写在 [`XDG_DIR`]`/applications/`
//!   （`/var/lib/mastersos-public` 下、root 0755，用户会话读得到；镜像的 `40-mastersos.conf` 把它排在 `XDG_DATA_DIRS`
//!   最前面）。每一项先过 [`checks::web_app`]，不合格的跳过、回报 `webapp:<name>` 失败。图标见 [`icon_source`]：
//!   https 的只在 `Phase::Full` 下载（开机快速应用只用已缓存的），下载失败或格式不对用通用的 `web-browser`，
//!   回报成功但 `detail` 写明。清单里没有了的启动器与图标删掉。
//! - **锁住的会话**：`/usr/share/applications` 与系统 Flatpak 导出目录里看得见的 `.desktop`（不是 `NoDisplay`/
//!   `Hidden` 的），除了 Chrome、网页应用与（`learning` 下）配置里装好的 Flatpak 导出的，都在
//!   [`XDG_DIR`]`/applications/` 写一个同名的 `Hidden=true` 覆盖；
//!   文件管理器与设置的 D-Bus 激活覆盖成 `/bin/false`（[`DBUS_OVERRIDES`]）。这些只管搜索、Dash 与被别的程序拉起：
//!   `~/.local/share`（`XDG_DATA_HOME`）永远排在 `XDG_DATA_DIRS` 前面，学生自己写的 `.desktop` 能盖过它们，所以
//!   终端、文件管理器、设置另由 [`super::exec_block`] 在执行层堵住。`full` 删掉全部覆盖、卸掉桩。
//! - **锁住的会话的 dconf** 锁住 Dash（概览里的收藏栏）、运行对话框、终端快捷键、用户管理与 shell 扩展（只开
//!   mastersos 会话模式的两个，[`LOCKED_EXTENSIONS`]）。文件选择框（上传、另存为）不能跟着
//!   Nautilus 一起没了：GNOME 50 的 xdg-desktop-portal-gnome 把它交给 Nautilus，镜像里的
//!   `/usr/share/xdg-desktop-portal/mastersos-portals.conf` 把 FileChooser 改走 xdg-desktop-portal-gtk。
//! - **锁定应用**（计划 9 Task 6）：`in_session = true` 的，在 [`XDG_DIR`]`/applications/` 写
//!   `mastersos-kiosk-<id>.desktop`（执行 `mastersos-kiosk enter <id>`：确认后结束当前会话，回到登录界面点这个应用）并
//!   排进 Dash（每种模式都是，在网页应用之后）。只给 kiosk 步骤（排在前面）建好了的应用写——有它的 `launch.json`；
//!   图标用 kiosk 步骤缓存的那份。锁住的会话的 `Hidden=true` 覆盖不盖它、切模式删覆盖时也不碰它。
//! - **Signed-in kiosk apps** (`signed_in = true`, design docs/specs/2026-12-14-signed-in-kiosk-window-design.md):
//!   `mastersos-kiosk-window-<id>.desktop` (`mastersos-kiosk window <id>`) in [`SCHOOL_XDG_DIR`]`/applications/`, which
//!   only school accounts' sessions read (the image's `61-mastersos-school` generator); not in the Dash.
//! - **Flatpak**（`learning` 与 `full`；旧的浏览器模式没有）：Dash 里加上配置里已由
//!   [`super::flatpak::FlatpakJob`] 装好的应用；装卸由那个后台任务做，它改了状态会叫主循环再应用一次。
//! - **.deb 应用**（deb-apps design §4.7；`learning` 与 `full`，旧的浏览器模式没有）：`kiosk = false`、在 deb-apps 的
//!   公开状态里 `ready` 的，它的扩展带的 `mastersos-app-<id>.desktop` 排进 Dash（Flatpak 之前），锁住的会话也不盖它。
//! - 回报项 `desktop`（dconf、覆盖、执行层堵法的错误汇总在这一项）与每个网页应用的 `webapp:<name>`。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mastersos_bundle::{
    checks, kiosk, Capability, Caps, Config, DebApp, Interface, ItemResult, KioskApp, WebApp,
    ALL_CAPS,
};

use super::text::{desktop_exec_arg, keyfile_escape, slug};
use super::{exec_block, failed, ok, public_dir, Env, IconFailures, Step, SysPaths, SysState};
use crate::apply::{is_not_found, ApplyContext, Phase};
use crate::deb_apps;
use crate::deb_apps::status::{AppState, PublicApp};
use crate::runner::{run_ok, Cmd, Runner};
use crate::safefs;

/// 回报项的名字。
pub const ITEM: &str = "desktop";
/// 用户会话读的覆盖目录（root 0755；`public_dir` 下的 `xdg`）。
pub const XDG_DIR: &str = "/var/lib/mastersos-public/xdg";
const XDG_SUB: &str = "xdg";
/// kiosk 步骤的目录（`public_dir` 下的 `kiosk`，即 [`super::kiosk::PUBLIC_DIR`]）。
const KIOSK_SUB: &str = "kiosk";
/// Chrome 的 desktop id（Chrome 的 sysext 带的）与 Chrome 本体。
pub const CHROME_DESKTOP: &str = "google-chrome.desktop";
pub const CHROME_BIN: &str = "/usr/bin/google-chrome-stable";
/// The desktop Chrome's user data directory under the home directory, and the profile in it that the sign-in handoff
/// writes cookies into (`signin_handoff::import`). Moving to Chromium changes these with [`CHROME_BIN`].
pub const CHROME_USER_DATA: &str = ".config/google-chrome";
pub const CHROME_PROFILE: &str = "Default";
/// `full` 的 Dash 里另有文件管理器。
pub const NAUTILUS_DESKTOP: &str = "org.gnome.Nautilus.desktop";
/// 网页应用的启动器与图标的文件名前缀（后面是 `slug`）。
pub const WEB_PREFIX: &str = "mastersos-web-";
/// 通用图标（图标主题里的名字）。
pub const GENERIC_ICON: &str = "web-browser";
/// 锁定应用的启动器的文件名前缀（后面是 id）、执行的程序、没有图标缓存时的图标。
pub const KIOSK_PREFIX: &str = "mastersos-kiosk-";
pub const KIOSK_BIN: &str = "/usr/bin/mastersos-kiosk";
/// The school accounts' own data dir (`public_dir` 下的 `school-xdg`): the image's user environment generator
/// `61-mastersos-school` puts it in `XDG_DATA_DIRS` of a session whose account name has an `@` (an authd account) only.
/// The launchers of `signed_in` kiosk apps live here (design docs/specs/2026-12-14-signed-in-kiosk-window-design.md).
pub const SCHOOL_XDG_DIR: &str = "/var/lib/mastersos-public/school-xdg";
const SCHOOL_XDG_SUB: &str = "school-xdg";
/// The file name prefix of a signed-in kiosk app's launcher in [`SCHOOL_XDG_DIR`].
pub const WINDOW_PREFIX: &str = "mastersos-kiosk-window-";
pub const KIOSK_GENERIC_ICON: &str = "application-x-executable";
/// The launcher of a .deb app that its extension brings (`mastersos-app-<id>.desktop`, deb-apps design §4.3).
pub const DEB_PREFIX: &str = deb_apps::assemble::OUR_DESKTOP_PREFIX;
/// https 图标的大小上限。
pub const MAX_ICON_BYTES: usize = 512 * 1024;
/// 下载图标时的 User-Agent。
const ICON_USER_AGENT: &str = concat!("mastersos-agent/", env!("CARGO_PKG_VERSION"));
/// 一轮应用里所有图标下载合计的时限（复审 T13 发现 6）：超了的下一轮再下，不让一串慢的图标站点把应用任务拖住。
const ICON_BUDGET: Duration = Duration::from_secs(60);

// 测试用：非 0 时代替 [`ICON_BUDGET`]（毫秒）；按线程设，并行的测试互不影响。
#[cfg(test)]
thread_local! {
    pub(crate) static TEST_ICON_BUDGET_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn icon_budget() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_ICON_BUDGET_MS.with(|c| c.get());
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    ICON_BUDGET
}

/// 一轮里图标下载的共享状态：截止时刻与下载失败过的地址（存在 `SysState::icon_failures`）。
pub(crate) struct Downloads<'a> {
    deadline: std::time::Instant,
    failed: &'a mut BTreeSet<String>,
    /// Icons downloaded in this round, by address: several user configs with the same web app download it once.
    fetched: BTreeMap<String, Vec<u8>>,
}

impl<'a> Downloads<'a> {
    /// The download state of one round. `key` names the web app lists of the round: the remembered failures are
    /// cleared when it changes.
    pub(crate) fn new(sys: &'a mut SysState, key: String) -> Self {
        if sys.icon_failures.key != key {
            sys.icon_failures = IconFailures {
                key,
                urls: BTreeSet::new(),
            };
        }
        Downloads {
            deadline: std::time::Instant::now() + icon_budget(),
            failed: &mut sys.icon_failures.urls,
            fetched: BTreeMap::new(),
        }
    }
}

/// The key of [`Downloads::new`] for a web app list (or any serializable set of lists).
pub(crate) fn icon_key(apps: &impl serde::Serialize) -> String {
    slug(&serde_json::to_string(apps).unwrap_or_default())
}

/// dconf 的 keyfile 目录与 locks 目录（相对系统根）、我们的文件名。
pub const DCONF_DIR: &str = "etc/dconf/db/mastersos.d";
pub const DCONF_LOCKS_DIR: &str = "etc/dconf/db/mastersos.d/locks";
pub const DCONF_FILE: &str = "50-mastersos";

/// 锁住的会话要藏的 `.desktop` 从这些目录里找（相对系统根）：镜像自带的与系统 Flatpak 导出的。
pub const SYSTEM_APPS_DIR: &str = "usr/share/applications";
pub const FLATPAK_APPS_DIR: &str = "var/lib/flatpak/exports/share/applications";
pub const APP_DIRS: &[&str] = &[SYSTEM_APPS_DIR, FLATPAK_APPS_DIR];

/// The visible `.desktop` ids of [`APP_DIRS`], by where they were found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisibleApps {
    /// In [`SYSTEM_APPS_DIR`] (the image's own).
    pub system: BTreeSet<String>,
    /// In [`FLATPAK_APPS_DIR`] (exported by system Flatpaks).
    pub flatpak: BTreeSet<String>,
}

/// 锁住的会话里覆盖成 `/bin/false` 的 D-Bus 激活（文件名；总线名是去掉 `.service` 的部分）。Chrome 的「在文件夹中
/// 显示」走 `org.freedesktop.FileManager1`，快捷设置里的齿轮走 `org.gnome.Settings`（Ruling 7）。
pub const DBUS_OVERRIDES: &[&str] = &[NAUTILUS_SERVICE, FILE_MANAGER1_SERVICE, SETTINGS_SERVICE];
/// The entries of [`DBUS_OVERRIDES`]: the file manager's two (lifted together by `file_manager`) and the settings'.
pub const NAUTILUS_SERVICE: &str = "org.gnome.Nautilus.service";
pub const FILE_MANAGER1_SERVICE: &str = "org.freedesktop.FileManager1.service";
pub const SETTINGS_SERVICE: &str = "org.gnome.Settings.service";

/// The extensions the locked sessions turn on: exactly those of the image's session mode
/// (`/usr/share/gnome-shell/modes/mastersos.json`, design 2026-11-10; a test reads that file and compares). The locked
/// sessions lock `enabled-extensions` to this list and `disable-user-extensions` to true: extensions a student puts in
/// `~/.local/share/gnome-shell/extensions` do not load (复审 T13 发现 5).
pub const LOCKED_EXTENSIONS: &[&str] = &["ubuntu-appindicators@ubuntu.com", MANAGED_EXTENSION];

/// The image's quick-settings extension showing "This device is managed by <school>".
pub const MANAGED_EXTENSION: &str = "mastersos-managed@mastersos.org";

/// 锁住的会话（学习模式、旧的浏览器模式）锁住的键。
pub const LOCKED_KEYS: &[&str] = &[
    "/org/gnome/shell/favorite-apps",
    "/org/gnome/desktop/lockdown/disable-command-line",
    "/org/gnome/desktop/lockdown/user-administration-disabled",
    "/org/gnome/settings-daemon/plugins/media-keys/terminal",
    "/org/gnome/shell/disabled-extensions",
    "/org/gnome/shell/disable-user-extensions",
    "/org/gnome/shell/enabled-extensions",
    "/org/gnome/shell/allow-extension-installation",
    "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings",
];

/// What a session looks like in one mode (config profiles design §4.4). Each mode is one row
/// ([`LEGACY_BROWSER`], [`LEARNING`], [`FULL`]), so the later `create` mode is another row rather
/// than more branches through the steps.
#[derive(Debug, PartialEq, Eq)]
pub struct Profile {
    /// The dconf keys locked. Non-empty means a locked-down session: the lockdown settings in
    /// dconf, `Hidden=true` over every app not in the Dash, the D-Bus overrides ([`DBUS_OVERRIDES`])
    /// and the stub over the terminal, file manager and settings ([`exec_block::TARGETS`]).
    pub locks: &'static [&'static str],
    /// The file manager has a place in the Dash (the overview's favourites).
    pub dock_files: bool,
    /// The Config's Flatpaks are installed ([`super::flatpak`]), and once installed sit in the
    /// Dash and stay visible. The same holds for the .deb apps (deb-apps design §4.1): without it
    /// they are neither installed ([`crate::deb_apps::status::wanted_from`]) nor shown, here or as
    /// locked apps ([`super::kiosk::deb_kiosk_apps`], the login policy).
    pub flatpaks: bool,
}

impl Profile {
    pub fn locked(&self) -> bool {
        !self.locks.is_empty()
    }
}

/// A legacy `mode = "browser"` Group: today's browser mode, byte for byte (§3.1).
pub const LEGACY_BROWSER: Profile = Profile {
    locks: LOCKED_KEYS,
    dock_files: false,
    flatpaks: false,
};
/// `learning`: the browser mode plus the Config's Flatpaks (§4.2).
pub const LEARNING: Profile = Profile {
    locks: LOCKED_KEYS,
    dock_files: false,
    flatpaks: true,
};
/// `full`: the whole desktop (the old desktop mode).
pub const FULL: Profile = Profile {
    locks: &[],
    dock_files: true,
    flatpaks: true,
};

/// The keys of [`LOCKED_KEYS`] a user config with capabilities `caps` keeps locked (user layer design §2.3): those of
/// the lifted capabilities are left out; the keys that belong to no capability stay locked unless every capability
/// is lifted, so `full` locks nothing, as [`FULL`] does.
pub fn session_locks(caps: &Caps) -> Vec<&'static str> {
    let all = ALL_CAPS.iter().all(|c| caps.contains(c));
    LOCKED_KEYS
        .iter()
        .copied()
        .filter(|key| match lifted_by(key) {
            Some(cap) => !caps.contains(&cap),
            None => !all,
        })
        .collect()
}

/// The capability whose lift unlocks `key` of [`LOCKED_KEYS`]; `None` for the keys of no capability.
fn lifted_by(key: &str) -> Option<Capability> {
    match key {
        "/org/gnome/desktop/lockdown/disable-command-line"
        | "/org/gnome/settings-daemon/plugins/media-keys/terminal" => Some(Capability::Terminal),
        "/org/gnome/desktop/lockdown/user-administration-disabled" => Some(Capability::Settings),
        "/org/gnome/shell/disabled-extensions"
        | "/org/gnome/shell/disable-user-extensions"
        | "/org/gnome/shell/enabled-extensions"
        | "/org/gnome/shell/allow-extension-installation" => Some(Capability::Extensions),
        _ => None,
    }
}

/// The row for `config`'s mode.
pub fn profile(config: &Config) -> &'static Profile {
    match config.interface {
        Interface::Full => &FULL,
        Interface::Learning if config.legacy_browser => &LEGACY_BROWSER,
        Interface::Learning => &LEARNING,
    }
}

/// `Hidden=true` 覆盖的内容（注释里的 browser mode 是旧名字，留着：旧形状的浏览器模式要逐字节不变）。
const HIDDEN_ENTRY: &str = "[Desktop Entry]\n\
    # Generated by mastersos-agent (browser mode); do not edit.\n\
    Type=Application\n\
    Name=Hidden by Arbella OS\n\
    Hidden=true\n";

const HEADER: &str = "# Generated by mastersos-agent from the settings bundle; do not edit.\n";

pub fn step() -> Step {
    Step {
        name: "desktop",
        fast: true,
        run,
        without_bundle: None,
    }
}

/// GVariant 文本里的字符串（单引号，`\` 与 `'` 前加 `\`）。
fn gv_str(s: &str) -> String {
    let mut o = String::from("'");
    for c in s.chars() {
        if c == '\\' || c == '\'' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('\'');
    o
}

/// dconf 的 keyfile 与 locks。`webapps` 是网页应用的 desktop 文件名（按清单顺序），`kiosk` 是锁定应用的启动器
/// （每种模式都进 Dash），`debs` 是就绪的 `kiosk = false` .deb 应用的 desktop 文件名（[`deb_dock_apps`]），`flatpaks`
/// 是已装好的受管 Flatpak id；后两样只在 [`Profile::flatpaks`] 的模式进 Dash，.deb 应用在 Flatpak 之前。
pub fn render_dconf(
    config: &Config,
    webapps: &[String],
    kiosk: &[String],
    debs: &[String],
    flatpaks: &[String],
) -> (String, String) {
    let p = profile(config);
    let session = SessionDconf {
        locks: p.locks,
        dock_files: p.dock_files,
        dock_apps: p.flatpaks,
    };
    render_session_dconf(&session, webapps, kiosk, debs, flatpaks)
}

/// The session part of the dconf files: which keys are locked, and what the Dash holds besides Chrome, the web
/// apps and the locked apps.
#[derive(Debug, Clone, Copy)]
pub struct SessionDconf<'a> {
    /// The keys locked, a subset of [`LOCKED_KEYS`]; each one's value is written only when it is locked.
    pub locks: &'a [&'a str],
    /// The file manager has a place in the Dash.
    pub dock_files: bool,
    /// The .deb apps and Flatpaks go into the Dash.
    pub dock_apps: bool,
}

/// [`render_dconf`] for a given session part. With every key of [`LOCKED_KEYS`] or none locked the text is that of
/// the locked modes or of `full`, byte for byte.
pub fn render_session_dconf(
    session: &SessionDconf,
    webapps: &[String],
    kiosk: &[String],
    debs: &[String],
    flatpaks: &[String],
) -> (String, String) {
    let locked = |key: &str| session.locks.contains(&key);
    let mut fav = vec![CHROME_DESKTOP.to_string()];
    fav.extend(webapps.iter().cloned());
    fav.extend(kiosk.iter().cloned());
    if session.dock_files {
        fav.push(NAUTILUS_DESKTOP.to_string());
    }
    if session.dock_apps {
        fav.extend(debs.iter().cloned());
        fav.extend(flatpaks.iter().map(|id| format!("{id}.desktop")));
    }
    let fav: Vec<String> = fav.iter().map(|f| gv_str(f)).collect();
    let enabled: Vec<String> = LOCKED_EXTENSIONS.iter().map(|e| gv_str(e)).collect();
    let enabled = format!("enabled-extensions=[{}]", enabled.join(", "));
    let mut k = String::from(HEADER);
    k.push_str(&format!(
        "\n[org/gnome/shell]\nfavorite-apps=[{}]\n",
        fav.join(", ")
    ));
    for (key, line) in [
        (
            "/org/gnome/shell/disabled-extensions",
            "disabled-extensions=@as []",
        ),
        (
            "/org/gnome/shell/disable-user-extensions",
            "disable-user-extensions=true",
        ),
        (
            "/org/gnome/shell/allow-extension-installation",
            "allow-extension-installation=false",
        ),
        ("/org/gnome/shell/enabled-extensions", enabled.as_str()),
    ] {
        if locked(key) {
            k.push_str(line);
            k.push('\n');
        }
    }
    k.push_str("\n[org/gnome/desktop/screensaver]\nlock-enabled=true\n");
    let sections: [(&str, [(&str, &str); 2]); 2] = [
        (
            "org/gnome/desktop/lockdown",
            [
                (
                    "/org/gnome/desktop/lockdown/disable-command-line",
                    "disable-command-line=true",
                ),
                (
                    "/org/gnome/desktop/lockdown/user-administration-disabled",
                    "user-administration-disabled=true",
                ),
            ],
        ),
        (
            "org/gnome/settings-daemon/plugins/media-keys",
            [
                (
                    "/org/gnome/settings-daemon/plugins/media-keys/terminal",
                    "terminal=['']",
                ),
                (
                    "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings",
                    "custom-keybindings=@as []",
                ),
            ],
        ),
    ];
    for (section, lines) in sections {
        let lines: Vec<&str> = lines
            .iter()
            .filter(|(key, _)| locked(key))
            .map(|(_, line)| *line)
            .collect();
        if !lines.is_empty() {
            k.push_str(&format!("\n[{section}]\n"));
            for line in lines {
                k.push_str(line);
                k.push('\n');
            }
        }
    }
    let mut locks = String::new();
    if !session.locks.is_empty() {
        locks.push_str(HEADER);
        for l in LOCKED_KEYS.iter().filter(|l| locked(l)) {
            locks.push_str(l);
            locks.push('\n');
        }
    }
    (k, locks)
}

/// 网页应用图标的来源（Ruling 8）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconSource {
    /// 包里的 `files/…`。
    Bundle(String),
    /// `https://` 链接。
    Https(String),
    /// 没有图标，或不在包里、不是 https：用 [`GENERIC_ICON`]。
    Generic,
}

/// `files/…` 且在包里（`present`）→ `Bundle`；`https://` → `Https`；其余 → `Generic`。
pub fn icon_source(icon: Option<&str>, present: &BTreeSet<String>) -> IconSource {
    match icon {
        Some(i) if i.starts_with("files/") && present.contains(i) => IconSource::Bundle(i.into()),
        Some(i) if i.starts_with("https://") => IconSource::Https(i.into()),
        _ => IconSource::Generic,
    }
}

/// 网页应用的启动器文件名：`mastersos-web-<slug(url)>.desktop`。
pub fn webapp_file(url: &str) -> String {
    format!("{WEB_PREFIX}{}.desktop", slug(url))
}

/// (文件名, 内容)。`icon` 是图标的绝对路径，`None` 用 [`GENERIC_ICON`]。`--app=<url>` 整个是一个加引号的参数
/// （[`desktop_exec_arg`]）。不写 `StartupWMClass`（留空）。
pub fn render_webapp(app: &WebApp, icon: Option<&str>) -> (String, String) {
    let text = format!(
        "[Desktop Entry]\n\
         # Generated by mastersos-agent from the settings bundle; do not edit.\n\
         Type=Application\n\
         Name={name}\n\
         Exec={CHROME_BIN} {arg}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories=Network;\n",
        name = keyfile_escape(&app.name),
        arg = desktop_exec_arg(&format!("--app={}", app.url)),
        icon = keyfile_escape(icon.unwrap_or(GENERIC_ICON)),
    );
    (webapp_file(&app.url), text)
}

/// 锁定应用的启动器 (文件名, 内容)。`id` 已过 [`kiosk::check_id`]（只有小写字母、数字与 `-`），在 `Exec` 里不必
/// 加引号；名字照 GKeyFile 转义。`icon` 是图标缓存的绝对路径，`None` 用 [`KIOSK_GENERIC_ICON`]。
pub fn render_kiosk_launcher(id: &str, name: &str, icon: Option<&str>) -> (String, String) {
    let text = format!(
        "[Desktop Entry]\n\
         # Generated by mastersos-agent from the settings bundle (kiosk app); do not edit.\n\
         Type=Application\n\
         Name={name}\n\
         Exec={KIOSK_BIN} enter {id}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories=Education;\n",
        name = keyfile_escape(name),
        icon = keyfile_escape(icon.unwrap_or(KIOSK_GENERIC_ICON)),
    );
    (format!("{KIOSK_PREFIX}{id}.desktop"), text)
}

/// A `signed_in` kiosk app's launcher (file name, text): `mastersos-kiosk window <id>` opens its window in this session.
/// `id` and `icon` as for [`render_kiosk_launcher`].
pub fn render_window_launcher(id: &str, name: &str, icon: Option<&str>) -> (String, String) {
    let text = format!(
        "[Desktop Entry]\n\
         # Generated by mastersos-agent from the settings bundle (signed-in kiosk app); do not edit.\n\
         Type=Application\n\
         Name={name}\n\
         Exec={KIOSK_BIN} window {id}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories=Education;\n",
        name = keyfile_escape(name),
        icon = keyfile_escape(icon.unwrap_or(KIOSK_GENERIC_ICON)),
    );
    (format!("{WINDOW_PREFIX}{id}.desktop"), text)
}

/// 锁住的会话里要写 `Hidden=true` 覆盖的 desktop id：`visible` 里不在 `keep`、也不以 `mastersos-web-`、
/// `mastersos-kiosk-` 开头的，去重排序。`keep_apps` 里的 Flatpak 导出的（[`exported_by`]）也不藏，但只认
/// Flatpak 导出目录里的 id：镜像自带的同名前缀启动器照藏（一个 id 两处都有时也照藏——覆盖按 id 生效，放行它就把
/// 镜像那份一起放出来了）。
pub fn hidden_overrides(
    visible: &VisibleApps,
    keep: &[String],
    keep_apps: &[String],
) -> Vec<String> {
    let kept_export = |id: &String| {
        visible.flatpak.contains(id)
            && !visible.system.contains(id)
            && keep_apps.iter().any(|app| exported_by(app, id))
    };
    let set: BTreeSet<&String> = visible
        .system
        .iter()
        .chain(&visible.flatpak)
        .filter(|id| {
            !keep.contains(id)
                && !kept_export(id)
                && !id.starts_with(WEB_PREFIX)
                && !id.starts_with(KIOSK_PREFIX)
        })
        .collect();
    set.into_iter().cloned().collect()
}

/// The launchers of the `kiosk = false` .deb apps of `config` that the public status `public` has as `ready`
/// (`mastersos-app-<id>.desktop`, by id; deb-apps design §4.7). Not ready, `kiosk = true` (no place in a normal
/// session) or no longer in the settings (still merged until it is removed): left out.
pub fn deb_dock_apps(config: &Config, public: &BTreeMap<String, PublicApp>) -> Vec<String> {
    deb_dock_from(&config.apps.deb, public)
}

/// [`deb_dock_apps`] of a list of .deb apps (a Config's or a user config's).
pub fn deb_dock_from(
    apps: &BTreeMap<String, DebApp>,
    public: &BTreeMap<String, PublicApp>,
) -> Vec<String> {
    apps.iter()
        .filter(|(id, app)| {
            !app.kiosk
                && kiosk::check_id(id).is_ok()
                && public.get(*id).is_some_and(|p| p.state == AppState::Ready)
        })
        .map(|(id, _)| format!("{DEB_PREFIX}{id}.desktop"))
        .collect()
}

/// Whether the Flatpak `app` exports the launcher `desktop_id`: Flatpak only exports files named
/// after the app id, `<app>.desktop` or `<app>.<more>.desktop` (LibreOffice exports one per
/// component).
pub fn exported_by(app: &str, desktop_id: &str) -> bool {
    desktop_id
        .strip_prefix(app)
        .and_then(|rest| rest.strip_suffix(".desktop"))
        .is_some_and(|mid| mid.is_empty() || mid.starts_with('.'))
}

fn dbus_override(file: &str) -> String {
    let name = file.strip_suffix(".service").unwrap_or(file);
    format!("[D-BUS Service]\nName={name}\nExec=/bin/false\n")
}

fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    if ctx.user_layer().is_some() {
        return run_device_layer(ctx, env);
    }
    let p = profile(ctx.config);
    let mut errs: Vec<String> = Vec::new();
    // Invariant 1: tightening is published before anything else can fail.
    if p.locked() {
        if let Err(e) = exec_block::write_session_mode(env.paths, true) {
            errs.push(format!("session mode: {e:#}"));
        }
        // Students get no standing user manager in learning mode (spec invariant 2).
        let admins = super::login::bundle_policy(ctx, env).admin_users;
        if let Err(e) = super::home_tidy::linger_off_for_students(env.runner, &admins) {
            errs.push(format!("linger: {e:#}"));
        }
    }
    let mut lock_steps_ok = true;
    let (ids, mut out) = match webapps(ctx, env.paths, env.sys) {
        Ok(r) => r,
        Err(e) => {
            errs.push(format!("web apps: {e:#}"));
            (Vec::new(), Vec::new())
        }
    };
    // 清单里已按清单装好的 Flatpak（后台任务的状态，读不出当作空；Task 16）
    let flatpaks = super::flatpak::dock_apps(env.paths, &ctx.config.apps.flatpak);
    let kiosk = match kiosk_launchers(env.paths, ctx.config) {
        Ok(k) => k,
        Err(e) => {
            errs.push(format!("locked app launchers: {e:#}"));
            Vec::new()
        }
    };
    if let Err(e) = window_launchers(env.paths, ctx.config) {
        errs.push(format!("signed-in app launchers: {e:#}"));
    }
    // the .deb apps the deb-apps round has ready (its public status; unreadable: none)
    let public =
        deb_apps::status::read_public(&env.paths.public_dir.join(deb_apps::status::PUBLIC_NAME));
    let debs = deb_dock_apps(ctx.config, &public);
    let (keyfile, locks) = render_dconf(ctx.config, &ids, &kiosk, &debs, &flatpaks);
    if let Err(e) = apply_dconf(&env.paths.root, env.runner, env.sys, &keyfile, &locks) {
        lock_steps_ok = false;
        errs.push(format!("dconf: {e:#}"));
    }
    let r = if p.locked() {
        let mut keep = vec![CHROME_DESKTOP.to_string()];
        keep.extend(ids.iter().cloned());
        // learning lets the ready .deb apps through like the Flatpaks; the legacy browser mode shows neither (§4.1)
        if p.flatpaks {
            keep.extend(debs.iter().cloned());
        }
        let apps: &[String] = if p.flatpaks { &flatpaks } else { &[] };
        write_overrides(env.paths, &keep, apps)
    } else {
        remove_overrides(env.paths)
    };
    if let Err(e) = r {
        lock_steps_ok = false;
        errs.push(format!("overrides: {e:#}"));
    }
    if let Err(e) = exec_block::apply(env.paths, env.runner, p.locked()) {
        lock_steps_ok = false;
        errs.push(format!("terminal, file manager and settings: {e:#}"));
    }
    // Loosening is published last, and only when every lock-related step succeeded.
    if !p.locked() && lock_steps_ok {
        if let Err(e) = exec_block::write_session_mode(env.paths, false) {
            errs.push(format!("session mode: {e:#}"));
        }
    }
    if p.locked() {
        out.extend(home_tidy_item(env.paths));
    }
    out.push(if errs.is_empty() {
        ok(ITEM)
    } else {
        failed(ITEM, errs.join("; "))
    });
    out
}

/// The step under a format 3 bundle: only what belongs to the Device. The session's dconf, xdg overrides, web apps,
/// exec-block and session mode come from the user config switched in at login, pre-rendered by the `user-layer`
/// step (which also runs the one `dconf update` of the round). Here: the locked-app launchers in [`XDG_DIR`], an
/// empty `mastersos.d` keyfile without locks, and none of the web app launchers or overrides a format 1/2 bundle
/// left in [`XDG_DIR`] (they sit behind the session's xdg dir and would still hide apps from it).
fn run_device_layer(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    let mut errs: Vec<String> = Vec::new();
    if let Err(e) = super::home_tidy::linger_off_for_everyone(env.runner) {
        errs.push(format!("linger: {e:#}"));
    }
    if let Err(e) = kiosk_launchers(env.paths, ctx.config) {
        errs.push(format!("locked app launchers: {e:#}"));
    }
    if let Err(e) = window_launchers(env.paths, ctx.config) {
        errs.push(format!("signed-in app launchers: {e:#}"));
    }
    if let Err(e) = clear_device_xdg(env.paths) {
        errs.push(format!("web apps and overrides: {e:#}"));
    }
    match write_dconf(&env.paths.root, DCONF_DIR, HEADER, "") {
        Ok(changed) => env.sys.dconf_update_pending |= changed,
        Err(e) => errs.push(format!("dconf: {e:#}")),
    }
    let mut out: Vec<ItemResult> = home_tidy_item(env.paths).into_iter().collect();
    out.push(if errs.is_empty() {
        ok(ITEM)
    } else {
        failed(ITEM, errs.join("; "))
    });
    out
}

/// Removes the web app launchers and icons and every override from [`XDG_DIR`].
fn clear_device_xdg(paths: &SysPaths) -> Result<()> {
    let xdg = xdg_dir(paths)?;
    for sub in ["applications", "icons"] {
        if let Some(dir) = safefs::open_child_dir(&xdg, sub)? {
            for name in safefs::list_at(&dir)? {
                if name.starts_with(WEB_PREFIX) {
                    safefs::remove_at(&dir, &name)?;
                }
            }
        }
    }
    remove_overrides_in(&xdg)
}

/// The `home-tidy` report item from the latest login's result; none when no login has written one. The detail
/// holds counts and reason names only.
fn home_tidy_item(paths: &SysPaths) -> Option<ItemResult> {
    const NAME: &str = "home-tidy";
    let dir = safefs::open_abs_dir(&paths.var_dir, false).ok()?;
    let bytes = safefs::read_at(&dir, super::home_tidy::RESULT_FILE).ok()??;
    let Ok(t) = serde_json::from_slice::<super::home_tidy::LastTidy>(&bytes) else {
        return Some(failed(NAME, "result unreadable".into()));
    };
    let reasons = t.skipped.join(",");
    let detail = format!(
        "{}: moved {}, skipped {} [{}]",
        t.outcome,
        t.moved,
        t.skipped.len(),
        reasons
    );
    let clean = t.skipped.is_empty() && matches!(t.outcome.as_str(), "tidied" | "skipped-active");
    Some(if clean {
        ItemResult {
            item: NAME.into(),
            ok: true,
            detail: Some(detail),
        }
    } else {
        failed(NAME, detail)
    })
}

/// 打开（必要时建出）`dir` 里的子目录 `rel`，强制 0755。
fn sub_dir(dir: &OwnedFd, rel: &str) -> Result<OwnedFd> {
    let d = safefs::open_dir_at(dir, Path::new(rel), true)?;
    safefs::set_mode(&d, 0o755)?;
    Ok(d)
}

fn xdg_dir(paths: &SysPaths) -> Result<OwnedFd> {
    sub_dir(&public_dir(paths)?, XDG_SUB)
}

/// 写网页应用的启动器与图标，删掉清单里没有了的。返回写好的启动器文件名（按清单顺序）与每一项的回报。
fn webapps(
    ctx: &ApplyContext,
    paths: &SysPaths,
    sys: &mut SysState,
) -> Result<(Vec<String>, Vec<ItemResult>)> {
    // 下载失败过的图标地址，网页应用清单变了才清掉（复审 T13 发现 6）
    let mut dl = Downloads::new(sys, icon_key(&ctx.config.apps.web));
    let xdg = xdg_dir(paths)?;
    let xdg_abs = paths.public_dir.join(XDG_SUB);
    write_webapps(ctx, &ctx.config.apps.web, &xdg, &xdg_abs, &mut dl)
}

/// Writes the launchers and icons of `apps` into `applications/` and `icons/` of the xdg dir `xdg` (whose absolute
/// path is `xdg_abs`: the launchers name their icons by it) and removes the web app launchers and icons not in
/// `apps`. Returns the launcher file names (in list order) and one report item per web app.
pub(crate) fn write_webapps(
    ctx: &ApplyContext,
    apps: &[WebApp],
    xdg: &OwnedFd,
    xdg_abs: &Path,
    dl: &mut Downloads,
) -> Result<(Vec<String>, Vec<ItemResult>)> {
    let apps_dir = sub_dir(xdg, "applications")?;
    let icons_dir = sub_dir(xdg, "icons")?;
    let present = bundle_icons(ctx.bundle_dir, apps);
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut keep_icons = BTreeSet::new();
    let mut out = Vec::new();
    for app in apps {
        let item = format!("webapp:{}", app.name);
        if let Err(e) = checks::web_app(app) {
            out.push(failed(&item, e));
            continue;
        }
        let file = webapp_file(&app.url);
        if !seen.insert(file.clone()) {
            out.push(failed(
                &item,
                "same address as an earlier web app; skipped".into(),
            ));
            continue;
        }
        let icon = place_icon(ctx, &icons_dir, app, &present, dl);
        let (detail, path) = match icon {
            Ok(Some(name)) => {
                let abs = xdg_abs.join("icons").join(&name);
                keep_icons.insert(name);
                (None, Some(abs.to_string_lossy().into_owned()))
            }
            Ok(None) => (None, None),
            Err(why) => (Some(format!("{why}; using the generic icon")), None),
        };
        let (_, text) = render_webapp(app, path.as_deref());
        match safefs::write_at(&apps_dir, &file, text.as_bytes(), 0o644) {
            Ok(_) => {
                ids.push(file);
                out.push(ItemResult {
                    item,
                    ok: true,
                    detail,
                });
            }
            Err(e) => out.push(failed(&item, format!("write launcher: {e:#}"))),
        }
    }
    let written: BTreeSet<&String> = ids.iter().collect();
    for name in safefs::list_at(&apps_dir)? {
        if name.starts_with(WEB_PREFIX) && !written.contains(&name) {
            safefs::remove_at(&apps_dir, &name)?;
        }
    }
    for name in safefs::list_at(&icons_dir)? {
        if name.starts_with(WEB_PREFIX) && !keep_icons.contains(&name) {
            safefs::remove_at(&icons_dir, &name)?;
        }
    }
    Ok((ids, out))
}

/// 写 `in_session = true`、校验过、kiosk 步骤也建好了（有 `launch.json`）的锁定应用的启动器，删掉其余的
/// `mastersos-kiosk-*.desktop`。返回写好的文件名（按 id 排序）。
fn kiosk_launchers(paths: &SysPaths, config: &Config) -> Result<Vec<String>> {
    let apps_dir = sub_dir(&xdg_dir(paths)?, "applications")?;
    app_launchers(
        paths,
        config,
        &apps_dir,
        KIOSK_PREFIX,
        |a| a.in_session,
        render_kiosk_launcher,
    )
}

/// The launchers of the `signed_in` kiosk apps the kiosk step has made, in [`SCHOOL_XDG_DIR`]`/applications`; the rest
/// of `mastersos-kiosk-window-*.desktop` there go.
fn window_launchers(paths: &SysPaths, config: &Config) -> Result<Vec<String>> {
    let school = sub_dir(&public_dir(paths)?, SCHOOL_XDG_SUB)?;
    let apps_dir = sub_dir(&school, "applications")?;
    app_launchers(
        paths,
        config,
        &apps_dir,
        WINDOW_PREFIX,
        |a| a.signed_in,
        render_window_launcher,
    )
}

fn app_launchers(
    paths: &SysPaths,
    config: &Config,
    apps_dir: &OwnedFd,
    prefix: &str,
    wanted: fn(&KioskApp) -> bool,
    render: fn(&str, &str, Option<&str>) -> (String, String),
) -> Result<Vec<String>> {
    let pubd = public_dir(paths)?;
    let base = safefs::open_child_dir(&pubd, KIOSK_SUB)?;
    let mut written = Vec::new();
    for (id, app) in &config.apps.kiosk {
        if !wanted(app) || kiosk::check(id, app).is_err() {
            continue;
        }
        let Some(dir) = base
            .as_ref()
            .map(|b| safefs::open_child_dir(b, id))
            .transpose()?
            .flatten()
        else {
            continue;
        };
        if safefs::open_file_at(&dir, super::kiosk::LAUNCH_FILE)?.is_none() {
            continue;
        }
        let icon = safefs::open_file_at(&dir, super::kiosk::ICON_FILE)?.map(|_| {
            paths
                .public_dir
                .join(KIOSK_SUB)
                .join(id)
                .join(super::kiosk::ICON_FILE)
                .to_string_lossy()
                .into_owned()
        });
        let (file, text) = render(id, &app.name, icon.as_deref());
        safefs::write_at(apps_dir, &file, text.as_bytes(), 0o644)
            .with_context(|| format!("write {file}"))?;
        written.push(file);
    }
    for name in safefs::list_at(apps_dir)? {
        if name.starts_with(prefix) && !written.contains(&name) {
            safefs::remove_at(apps_dir, &name)?;
        }
    }
    Ok(written)
}

/// The locked-app launchers the `desktop` step left in [`XDG_DIR`] (`mastersos-kiosk-*.desktop`, sorted): they go
/// into the Dash of every user config. Unreadable: none.
pub(crate) fn kiosk_dock(paths: &SysPaths) -> Vec<String> {
    let dir = paths.public_dir.join(XDG_SUB).join("applications");
    safefs::open_abs_dir(&dir, false)
        .and_then(|d| safefs::list_at(&d))
        .map(|names| {
            names
                .into_iter()
                .filter(|n| n.starts_with(KIOSK_PREFIX) && n.ends_with(".desktop"))
                .collect()
        })
        .unwrap_or_default()
}

/// 清单里引用的、包里确实有的 `files/…` 图标（普通文件）。
fn bundle_icons(bundle_dir: &Path, apps: &[WebApp]) -> BTreeSet<String> {
    apps.iter()
        .filter_map(|a| a.icon.as_deref())
        .filter(|i| i.starts_with("files/") && read_bundle_file(bundle_dir, i).is_ok())
        .map(String::from)
        .collect()
}

pub(crate) fn read_bundle_file(bundle_dir: &Path, rel: &str) -> Result<Vec<u8>> {
    let p = Path::new(rel);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        bail!("not a normalized path");
    };
    let dir = safefs::open_dir(bundle_dir, parent, false)?;
    let Some(f) = safefs::open_file_at(&dir, name)? else {
        bail!("this file is not in the bundle");
    };
    let mut buf = Vec::new();
    f.take(MAX_ICON_BYTES as u64 + 1).read_to_end(&mut buf)?;
    Ok(buf)
}

/// 按文件头认 PNG 或 SVG，返回扩展名。SVG 要求跳过 XML 声明、注释、DOCTYPE 与空白之后的第一个元素就是 `<svg`
/// （复审 T13 发现 8：只是「里面有 `<svg`」的 HTML 会被存成 .svg、Dash 里画不出来）。
pub fn sniff_icon(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("png");
    }
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    let head = String::from_utf8_lossy(&b[..b.len().min(4096)]).to_ascii_lowercase();
    let mut t = head.as_str();
    loop {
        t = t.trim_start();
        let end = if t.starts_with("<?") {
            t.find("?>").map(|i| i + 2)
        } else if t.starts_with("<!--") {
            t.find("-->").map(|i| i + 3)
        } else if t.starts_with("<!doctype svg") {
            t.find('>').map(|i| i + 1)
        } else {
            break;
        };
        t = &t[end?..];
    }
    let rest = t.strip_prefix("<svg")?;
    rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .then_some("svg")
}

/// 检查大小与格式，写进 `icons/<base>.<ext>`，返回文件名。
/// 内容本身的问题（太大、不是 PNG 或 SVG）：换哪一轮下都一样。
pub(crate) fn icon_problem(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_ICON_BYTES {
        return Some(format!("icon is over {} KiB", MAX_ICON_BYTES / 1024));
    }
    sniff_icon(bytes)
        .is_none()
        .then(|| "icon is not PNG or SVG".into())
}

fn store_icon(icons_dir: &OwnedFd, base: &str, bytes: &[u8]) -> Result<String, String> {
    if let Some(p) = icon_problem(bytes) {
        return Err(p);
    }
    let Some(ext) = sniff_icon(bytes) else {
        return Err("icon is not PNG or SVG".into());
    };
    let name = format!("{base}.{ext}");
    safefs::write_at(icons_dir, &name, bytes, 0o644).map_err(|e| format!("write icon: {e:#}"))?;
    Ok(name)
}

/// 放好这个网页应用的图标，返回 `icons/` 里的文件名；`Ok(None)` 是清单没给图标；`Err` 是给了但用不上的原因。
fn place_icon(
    ctx: &ApplyContext,
    icons_dir: &OwnedFd,
    app: &WebApp,
    present: &BTreeSet<String>,
    dl: &mut Downloads,
) -> Result<Option<String>, String> {
    match icon_source(app.icon.as_deref(), present) {
        IconSource::Generic => match &app.icon {
            None => Ok(None),
            Some(i) => Err(format!(
                "icon {i} is neither in the bundle nor an https link"
            )),
        },
        IconSource::Bundle(src) => {
            let bytes = read_bundle_file(ctx.bundle_dir, &src)
                .map_err(|e| format!("cannot read icon {src} from the bundle: {e:#}"))?;
            let base = format!("{WEB_PREFIX}{}", slug(&app.url));
            store_icon(icons_dir, &base, &bytes).map(Some)
        }
        IconSource::Https(url) => {
            let base = format!("{WEB_PREFIX}{}", slug(&url));
            for ext in ["png", "svg"] {
                let name = format!("{base}.{ext}");
                if matches!(safefs::open_file_at(icons_dir, &name), Ok(Some(_))) {
                    return Ok(Some(name));
                }
            }
            if let Some(bytes) = dl.fetched.get(&url) {
                return store_icon(icons_dir, &base, bytes).map(Some);
            }
            if ctx.phase != Phase::Full {
                return Err(
                    "icon not downloaded yet (the quick apply at boot does not download)".into(),
                );
            }
            if dl.failed.contains(&url) {
                return Err(
                    "icon download failed last time; will retry when the web app manifest changes"
                        .into(),
                );
            }
            if ctx.superseded.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(
                    "a newer apply request is pending; not downloading icons this round".into(),
                );
            }
            let left = dl
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if left < Duration::from_secs(1) {
                return Err(
                    "icon download time for this round is used up; will download next round".into(),
                );
            }
            // 只记下换一轮也不会好的失败（复审 T13 R3）：4xx、太大、不是图片。超时、连不上、5xx、被这一轮的时间截断、
            // 写盘失败都下一轮完整应用再试
            let r = match download_icon(&url, left) {
                Err(e) => Err((
                    format!("icon download failed: {e:#}"),
                    e.downcast_ref::<Definitive>().is_some(),
                )),
                Ok(bytes) => match icon_problem(&bytes) {
                    Some(p) => Err((p, true)),
                    None => {
                        let stored = store_icon(icons_dir, &base, &bytes).map_err(|m| (m, false));
                        dl.fetched.insert(url.clone(), bytes);
                        stored
                    }
                },
            };
            if let Err((_, true)) = &r {
                dl.failed.insert(url.clone());
            }
            r.map(Some).map_err(|(m, _)| m)
        }
    }
}

/// 测试用：把 `https://<前缀>` 改写到 wiremock 的地址（只在测试里编译）。
#[cfg(test)]
pub(crate) static TEST_URL_MAP: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn effective_url(url: &str) -> String {
    #[cfg(test)]
    {
        let map = TEST_URL_MAP.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((from, to)) = map.iter().find(|(f, _)| url.starts_with(f.as_str())) {
            return format!("{to}{}", &url[from.len()..]);
        }
    }
    url.to_string()
}

/// 下载图标（最多 [`MAX_ICON_BYTES`] + 1 字节就停）。应用在 `spawn_blocking` 的线程里跑：有运行时就借它的
/// `block_on`，没有（同步的测试）就临时建一个。
/// 换一轮下也不会好的下载失败（4xx、太大）。
#[derive(Debug)]
pub(crate) struct Definitive(String);

impl std::fmt::Display for Definitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Definitive {}

pub(crate) fn download_icon(url: &str, total: Duration) -> Result<Vec<u8>> {
    let url = effective_url(url);
    let fut = async move {
        let client = crate::fetch::http_client(crate::fetch::HttpOpts {
            connect: Duration::from_secs(15),
            read: Some(Duration::from_secs(30)),
            total: Some(total),
        });
        // 不带 User-Agent 的请求有的站点回 403（Wikimedia，VM 上实测），reqwest 默认不带
        let resp = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, ICON_USER_AGENT)
            .send()
            .await?;
        if resp.status().is_client_error() {
            return Err(Definitive(format!("icon address returned {}", resp.status())).into());
        }
        let mut resp = resp.error_for_status()?;
        let too_big = || Definitive(format!("icon is over {} KiB", MAX_ICON_BYTES / 1024));
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_ICON_BYTES as u64)
        {
            return Err(too_big().into());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            buf.extend_from_slice(&chunk);
            if buf.len() > MAX_ICON_BYTES {
                return Err(too_big().into());
            }
        }
        Ok(buf)
    };
    match tokio::runtime::Handle::try_current() {
        Ok(h) => h.block_on(fut),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build the tokio runtime")?
            .block_on(fut),
    }
}

/// 写 dconf 的 keyfile 与 locks；有变化（或上次没编译成功、或状态读失败）就 `dconf update`。
fn apply_dconf(
    root: &Path,
    runner: &dyn Runner,
    sys: &mut SysState,
    keyfile: &str,
    locks: &str,
) -> Result<()> {
    if write_dconf(root, DCONF_DIR, keyfile, locks)? {
        sys.dconf_update_pending = true;
    }
    dconf_update(runner, sys)
}

/// Writes [`DCONF_FILE`] with `keyfile` into the keyfile directory `dir` (relative to `root`) and with `locks` into
/// its `locks/` (removed when `locks` is empty). Returns whether anything changed on disk.
pub(crate) fn write_dconf(root: &Path, dir: &str, keyfile: &str, locks: &str) -> Result<bool> {
    let fd = safefs::open_dir(root, Path::new(dir), true)?;
    write_dconf_at(&fd, &format!("/{dir}"), keyfile, locks)
}

/// [`write_dconf`] into the open keyfile directory `fd` (shown as `dir` in errors).
pub(crate) fn write_dconf_at(fd: &OwnedFd, dir: &str, keyfile: &str, locks: &str) -> Result<bool> {
    let mut changed = safefs::write_at(fd, DCONF_FILE, keyfile.as_bytes(), 0o644)
        .with_context(|| format!("write {dir}/{DCONF_FILE}"))?;
    let ld = safefs::open_dir_at(fd, Path::new("locks"), true)?;
    if locks.is_empty() {
        if safefs::read_at(&ld, DCONF_FILE)?.is_some() {
            safefs::remove_at(&ld, DCONF_FILE)?;
            changed = true;
        }
    } else {
        changed |= safefs::write_at(&ld, DCONF_FILE, locks.as_bytes(), 0o644)
            .with_context(|| format!("write {dir}/locks/{DCONF_FILE}"))?;
    }
    Ok(changed)
}

/// Runs `dconf update` when a keyfile changed since the last successful one (or the state could not be read).
pub(crate) fn dconf_update(runner: &dyn Runner, sys: &mut SysState) -> Result<()> {
    if sys.dconf_update_pending || sys.load_failed {
        run_ok(runner, Cmd::new("dconf", &["update"]))?;
        sys.dconf_update_pending = false;
    }
    Ok(())
}

/// `[Desktop Entry]` 组里 `NoDisplay=true` 或 `Hidden=true` 的不算看得见。
fn visible(text: &str) -> bool {
    let mut in_entry = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if matches!(k.trim(), "NoDisplay" | "Hidden") && v.trim() == "true" {
                return false;
            }
        }
    }
    true
}

/// [`APP_DIRS`] 里看得见的 `.desktop`（只看顶层）。按路径读：这些目录 root 所有（Flatpak 的导出是指向
/// `/var/lib/flatpak/app/…` 的链接，要跟随）；只读不写。不存在的目录跳过。
fn visible_desktop_ids(root: &Path) -> Result<VisibleApps> {
    Ok(VisibleApps {
        system: visible_in(root, SYSTEM_APPS_DIR)?,
        flatpak: visible_in(root, FLATPAK_APPS_DIR)?,
    })
}

fn visible_in(root: &Path, d: &str) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let dir = root.join(d);
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e).with_context(|| format!("list /{d}")),
    };
    for e in rd {
        let e = e?;
        let Some(name) = e.file_name().to_str().map(String::from) else {
            continue;
        };
        if !name.ends_with(".desktop") || name.starts_with('.') {
            continue;
        }
        let mut text = String::new();
        let Ok(f) = std::fs::File::open(e.path()) else {
            continue;
        };
        if f.take(1 << 20).read_to_string(&mut text).is_err() {
            continue;
        }
        if visible(&text) {
            out.insert(name);
        }
    }
    Ok(out)
}

/// 我们放在 `applications/` 里的 `Hidden=true` 覆盖（网页应用与锁定应用的启动器以外的 `.desktop`）。
fn is_override(name: &str) -> bool {
    name.ends_with(".desktop")
        && !name.starts_with(WEB_PREFIX)
        && !name.starts_with(KIOSK_PREFIX)
        && !name.starts_with('.')
}

fn write_overrides(paths: &SysPaths, keep: &[String], keep_apps: &[String]) -> Result<()> {
    write_overrides_in(&paths.root, &xdg_dir(paths)?, keep, keep_apps)?;
    write_dbus_overrides(&xdg_dir(paths)?, DBUS_OVERRIDES)
}

/// Writes a `Hidden=true` override into `applications/` of the xdg dir `xdg` for every visible app of the system
/// under `root` that [`hidden_overrides`] hides, and removes the overrides of the others.
pub(crate) fn write_overrides_in(
    root: &Path,
    xdg: &OwnedFd,
    keep: &[String],
    keep_apps: &[String],
) -> Result<()> {
    let apps_dir = sub_dir(xdg, "applications")?;
    let hide = hidden_overrides(&visible_desktop_ids(root)?, keep, keep_apps);
    for id in &hide {
        safefs::write_at(&apps_dir, id, HIDDEN_ENTRY.as_bytes(), 0o644)
            .with_context(|| format!("write the override for {id}"))?;
    }
    for name in safefs::list_at(&apps_dir)? {
        if is_override(&name) && !hide.contains(&name) {
            safefs::remove_at(&apps_dir, &name)?;
        }
    }
    Ok(())
}

/// Writes the D-Bus overrides `wanted` (a subset of [`DBUS_OVERRIDES`]) into `dbus-1/services/` of the xdg dir
/// `xdg` and removes the other ones of [`DBUS_OVERRIDES`].
pub(crate) fn write_dbus_overrides(xdg: &OwnedFd, wanted: &[&str]) -> Result<()> {
    let services = sub_dir(&sub_dir(xdg, "dbus-1")?, "services")?;
    for s in DBUS_OVERRIDES {
        if wanted.contains(s) {
            safefs::write_at(&services, s, dbus_override(s).as_bytes(), 0o644)
                .with_context(|| format!("write D-Bus override {s}"))?;
        } else {
            safefs::remove_at(&services, s)?;
        }
    }
    Ok(())
}

/// Removes every `Hidden=true` override from `applications/` of the xdg dir `xdg`.
pub(crate) fn remove_hidden_in(xdg: &OwnedFd) -> Result<()> {
    if let Some(apps_dir) = safefs::open_child_dir(xdg, "applications")? {
        for name in safefs::list_at(&apps_dir)? {
            if is_override(&name) {
                safefs::remove_at(&apps_dir, &name)?;
            }
        }
    }
    Ok(())
}

fn remove_overrides(paths: &SysPaths) -> Result<()> {
    remove_overrides_in(&xdg_dir(paths)?)
}

/// Removes every `Hidden=true` override and D-Bus override from the xdg dir `xdg`.
pub(crate) fn remove_overrides_in(xdg: &OwnedFd) -> Result<()> {
    remove_hidden_in(xdg)?;
    match safefs::open_dir_at(xdg, Path::new("dbus-1/services"), false) {
        Ok(services) => {
            for s in DBUS_OVERRIDES {
                safefs::remove_at(&services, s)?;
            }
        }
        Err(e) if is_not_found(&e) => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
