/* window.rs
 *
 * Copyright 2026 Yash Gaurkar
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gio, glib};
use portwatch_core::{
    scan_listening_ports, terminate_and_confirm_exit, BindScope, ExitConfirmation, ListenerSocket,
    PortEntry, ProcessInfo, Protocol, ScanSnapshot, TerminationSignal, VerifiedTarget,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct DisplayEntry {
    sockets: Vec<ListenerSocket>,
    processes: Vec<ProcessInfo>,
}

impl DisplayEntry {
    fn port(&self) -> u16 {
        self.sockets[0].port
    }

    fn bind_scope(&self) -> BindScope {
        self.sockets[0].bind_scope
    }

    fn primary_uid(&self) -> u32 {
        self.sockets[0].uid
    }

    fn primary_socket(&self) -> &ListenerSocket {
        &self.sockets[0]
    }
}

fn row_subtitle_for_process(proc: &ProcessInfo) -> String {
    if let Some(unit) = &proc.systemd_unit {
        return unit.clone();
    }
    if let Some(cwd) = &proc.cwd {
        if let Some(name) = cwd.file_name().and_then(|n| n.to_str()) {
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    proc.cmdline.clone()
}

fn browser_url_for_entry(entry: &DisplayEntry) -> Option<String> {
    let eligible: Vec<&ListenerSocket> = entry
        .sockets
        .iter()
        .filter(|s| matches!(s.bind_scope, BindScope::Loopback | BindScope::AllInterfaces))
        .collect();
    if eligible.is_empty() {
        return None;
    }
    if eligible.iter().any(|s| s.protocol == Protocol::Tcp4) {
        Some(format!("http://127.0.0.1:{}", entry.port()))
    } else {
        Some(format!("http://[::1]:{}", entry.port()))
    }
}

fn scope_tag(scope: BindScope) -> u8 {
    match scope {
        BindScope::Loopback => 0,
        BindScope::AllInterfaces => 1,
        BindScope::SpecificInterface => 2,
    }
}

fn group_entries(entries: &[PortEntry]) -> Vec<DisplayEntry> {
    type GroupKey = (bool, u16, u8, Vec<u32>, u32);
    let mut grouped: Vec<(GroupKey, DisplayEntry)> = Vec::new();

    for entry in entries {
        let key: GroupKey = if entry.processes.is_empty() {
            (
                false,
                entry.socket.port,
                scope_tag(entry.socket.bind_scope),
                Vec::new(),
                entry.socket.uid,
            )
        } else {
            let mut pids: Vec<u32> = entry.processes.iter().map(|p| p.pid).collect();
            pids.sort_unstable();
            pids.dedup();
            (
                true,
                entry.socket.port,
                scope_tag(entry.socket.bind_scope),
                pids,
                0,
            )
        };

        if let Some((_, existing)) = grouped.iter_mut().find(|(k, _)| *k == key) {
            existing.sockets.push(entry.socket.clone());
        } else {
            grouped.push((
                key,
                DisplayEntry {
                    sockets: vec![entry.socket.clone()],
                    processes: entry.processes.clone(),
                },
            ));
        }
    }

    grouped.into_iter().map(|(_, d)| d).collect()
}

const EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

type SocketKey = (u8, IpAddr, u16, u64, Vec<u32>);

fn protocol_tag(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp4 => 4,
        Protocol::Tcp6 => 6,
    }
}

fn snapshot_keys(entries: &[PortEntry]) -> HashSet<SocketKey> {
    entries
        .iter()
        .map(|e| {
            (
                protocol_tag(e.socket.protocol),
                e.socket.local_addr,
                e.socket.port,
                e.socket.inode,
                e.processes.iter().map(|p| p.pid).collect(),
            )
        })
        .collect()
}

fn is_user_socket(uid: u32, my_uid: u32) -> bool {
    uid == my_uid
}

fn current_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(1000)
}

fn resolve_cli_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("portwatch-cli");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from("/usr/local/bin/portwatch-cli")
}

fn build_privileged_kill_args(target: &VerifiedTarget, signal: TerminationSignal) -> Vec<String> {
    let mut args = vec![
        "kill".to_string(),
        target.pid.to_string(),
        "--start-time".to_string(),
        target.start_time.to_string(),
        "--inode".to_string(),
        target.inode.to_string(),
    ];
    if signal == TerminationSignal::Kill {
        args.push("--force".to_string());
    }
    args
}

fn scan_ports_privileged() -> io::Result<ScanSnapshot> {
    let cli_path = resolve_cli_path();
    let output = Command::new("pkexec")
        .arg(&cli_path)
        .args(["list", "--json"])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            if stderr.is_empty() {
                "Polkit authorization canceled or failed".to_string()
            } else {
                stderr
            },
        ));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

mod imp {
    use super::*;

    #[derive(gtk::CompositeTemplate)]
    #[template(resource = "/me/yashgaurkar/PortWatch/window.ui")]
    pub struct PortwatchWindow {
        #[template_child]
        pub refresh_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub search_bar: TemplateChild<gtk::SearchBar>,
        #[template_child]
        pub search_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub privilege_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub filter_all_btn: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub filter_exposed_btn: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub filter_local_btn: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub user_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub system_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub status_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub status_page: TemplateChild<adw::StatusPage>,

        pub user_rows: RefCell<Vec<adw::ActionRow>>,
        pub system_rows: RefCell<Vec<adw::ActionRow>>,
        pub entries: RefCell<Vec<PortEntry>>,
        pub scan_error: RefCell<Option<String>>,
        pub timer_source: RefCell<Option<glib::SourceId>>,
        pub scan_in_flight: Arc<AtomicBool>,
        pub elevated_helper: Cell<bool>,
    }

    impl Default for PortwatchWindow {
        fn default() -> Self {
            Self {
                refresh_button: TemplateChild::default(),
                search_bar: TemplateChild::default(),
                search_entry: TemplateChild::default(),
                privilege_banner: TemplateChild::default(),
                filter_all_btn: TemplateChild::default(),
                filter_exposed_btn: TemplateChild::default(),
                filter_local_btn: TemplateChild::default(),
                toast_overlay: TemplateChild::default(),
                user_group: TemplateChild::default(),
                system_group: TemplateChild::default(),
                status_group: TemplateChild::default(),
                status_page: TemplateChild::default(),
                user_rows: RefCell::new(Vec::new()),
                system_rows: RefCell::new(Vec::new()),
                entries: RefCell::new(Vec::new()),
                scan_error: RefCell::new(None),
                timer_source: RefCell::new(None),
                scan_in_flight: Arc::new(AtomicBool::new(false)),
                elevated_helper: Cell::new(false),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PortwatchWindow {
        const NAME: &'static str = "PortwatchWindow";
        type Type = super::PortwatchWindow;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PortwatchWindow {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.search_bar.connect_entry(&*self.search_entry);
            self.search_bar.set_key_capture_widget(Some(&*obj));

            self.refresh_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    obj.reload_ports_with_options(true);
                }
            ));

            let auto_refresh_action =
                gio::SimpleAction::new_stateful("auto-refresh", None, &false.to_variant());
            auto_refresh_action.connect_change_state(glib::clone!(
                #[weak]
                obj,
                move |action, state| {
                    let enabled = state.and_then(|s| s.get::<bool>()).unwrap_or(false);
                    action.set_state(&enabled.to_variant());
                    obj.set_auto_refresh(enabled);
                }
            ));
            obj.add_action(&auto_refresh_action);

            self.privilege_banner.connect_button_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    obj.enable_elevated_helper();
                }
            ));

            self.search_entry.connect_search_changed(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    obj.render_filtered_rows();
                }
            ));

            for btn in [
                &*self.filter_all_btn,
                &*self.filter_exposed_btn,
                &*self.filter_local_btn,
            ] {
                btn.connect_toggled(glib::clone!(
                    #[weak]
                    obj,
                    move |b| {
                        if b.is_active() {
                            obj.render_filtered_rows();
                        }
                    }
                ));
            }

            obj.reload_ports_with_options(true);
        }

        fn dispose(&self) {
            if let Some(source_id) = self.timer_source.borrow_mut().take() {
                source_id.remove();
            }
        }
    }

    impl WidgetImpl for PortwatchWindow {}
    impl WindowImpl for PortwatchWindow {}
    impl ApplicationWindowImpl for PortwatchWindow {}
    impl AdwApplicationWindowImpl for PortwatchWindow {}
}

glib::wrapper! {
    pub struct PortwatchWindow(ObjectSubclass<imp::PortwatchWindow>)
        @extends gtk::Widget, gtk::Window, gtk::ApplicationWindow, adw::ApplicationWindow,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl PortwatchWindow {
    pub fn new<P: IsA<gtk::Application>>(application: &P) -> Self {
        glib::Object::builder()
            .property("application", application)
            .build()
    }

    fn set_auto_refresh(&self, enabled: bool) {
        let imp = self.imp();
        if let Some(source_id) = imp.timer_source.borrow_mut().take() {
            source_id.remove();
        }

        if enabled {
            let window = self.clone();
            let source_id = glib::timeout_add_local(Duration::from_secs(2), move || {
                window.reload_ports_with_options(false);
                glib::ControlFlow::Continue
            });
            *imp.timer_source.borrow_mut() = Some(source_id);
            imp.toast_overlay
                .add_toast(adw::Toast::new("Auto-refresh enabled (every 2s)"));
        } else {
            imp.toast_overlay
                .add_toast(adw::Toast::new("Auto-refresh paused"));
        }
    }

    fn enable_elevated_helper(&self) {
        self.imp().elevated_helper.set(true);
        self.reload_ports_with_options(true);
    }

    pub fn reload_ports(&self) {
        self.reload_ports_with_options(true);
    }

    fn reload_ports_with_options(&self, force_render: bool) {
        let in_flight = self.imp().scan_in_flight.clone();
        if in_flight.swap(true, Ordering::SeqCst) {
            return;
        }

        let use_privileged = self.imp().elevated_helper.get();
        let window = self.clone();
        let handle = gio::spawn_blocking(move || {
            if use_privileged {
                scan_ports_privileged()
            } else {
                scan_listening_ports()
            }
        });

        glib::spawn_future_local(async move {
            let joined = handle.await;
            in_flight.store(false, Ordering::SeqCst);

            let Ok(result) = joined else {
                return;
            };

            let imp = window.imp();
            match result {
                Ok(snapshot) => {
                    *imp.scan_error.borrow_mut() = None;
                    imp.privilege_banner
                        .set_revealed(snapshot.has_unowned_sockets && !use_privileged);

                    let old_keys = {
                        let current = imp.entries.borrow();
                        snapshot_keys(&current)
                    };
                    let new_keys = snapshot_keys(&snapshot.entries);
                    let changed = old_keys != new_keys;

                    *imp.entries.borrow_mut() = snapshot.entries;

                    if force_render || changed {
                        window.render_filtered_rows();
                    }
                }
                Err(err) => {
                    if use_privileged {
                        imp.elevated_helper.set(false);
                        let msg = if err.to_string().contains("dismissed") {
                            "Authorization canceled — showing your processes only".to_string()
                        } else {
                            format!("Privileged scan failed: {err}")
                        };
                        imp.toast_overlay.add_toast(adw::Toast::new(&msg));
                    } else {
                        *imp.scan_error.borrow_mut() = Some(err.to_string());
                        window.render_filtered_rows();
                    }
                }
            }
        });
    }

    fn render_filtered_rows(&self) {
        let imp = self.imp();
        let query = imp.search_entry.text().trim().to_lowercase();
        let scope_mode = if imp.filter_exposed_btn.is_active() {
            "exposed"
        } else if imp.filter_local_btn.is_active() {
            "local"
        } else {
            "all"
        };

        for row in imp.user_rows.borrow_mut().drain(..) {
            imp.user_group.remove(&row);
        }
        for row in imp.system_rows.borrow_mut().drain(..) {
            imp.system_group.remove(&row);
        }

        if let Some(err_msg) = imp.scan_error.borrow().as_ref() {
            imp.user_group.set_visible(false);
            imp.system_group.set_visible(false);
            imp.status_page.set_icon_name(Some("dialog-error-symbolic"));
            imp.status_page.set_title("Scan Failed");
            imp.status_page.set_description(Some(err_msg));
            let retry_btn = gtk::Button::builder()
                .label("Retry")
                .halign(gtk::Align::Center)
                .build();
            retry_btn.add_css_class("suggested-action");
            retry_btn.add_css_class("pill");
            let window = self.clone();
            retry_btn.connect_clicked(move |_| {
                window.reload_ports_with_options(true);
            });
            imp.status_page.set_child(Some(&retry_btn));
            imp.status_group.set_visible(true);
            return;
        }

        let my_uid = current_uid();
        let entries = imp.entries.borrow();
        let display_entries = group_entries(&entries);
        let mut user_count = 0usize;
        let mut system_count = 0usize;

        for entry in &display_entries {
            if !Self::matches_scope(entry, scope_mode) || !Self::matches_query(entry, &query) {
                continue;
            }
            let row = self.build_entry_row(entry);
            if is_user_socket(entry.primary_uid(), my_uid) {
                user_count += 1;
                imp.user_group.add(&row);
                imp.user_rows.borrow_mut().push(row);
            } else {
                system_count += 1;
                imp.system_group.add(&row);
                imp.system_rows.borrow_mut().push(row);
            }
        }

        imp.user_group.set_visible(user_count > 0);
        imp.system_group.set_visible(system_count > 0);

        if user_count == 0 && system_count == 0 {
            imp.status_page.set_icon_name(Some("edit-find-symbolic"));
            imp.status_page.set_title("No Matching Sockets");
            imp.status_page
                .set_description(Some("Try adjusting your search or scope filter."));
            imp.status_page.set_child(gtk::Widget::NONE);
            imp.status_group.set_visible(true);
        } else {
            imp.status_group.set_visible(false);
        }
    }

    fn matches_scope(entry: &DisplayEntry, scope_mode: &str) -> bool {
        match scope_mode {
            "exposed" => matches!(
                entry.bind_scope(),
                BindScope::AllInterfaces | BindScope::SpecificInterface
            ),
            "local" => entry.bind_scope() == BindScope::Loopback,
            _ => true,
        }
    }

    fn matches_query(entry: &DisplayEntry, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        if entry.port().to_string().contains(query)
            || entry
                .sockets
                .iter()
                .any(|s| s.local_addr.to_string().to_lowercase().contains(query))
        {
            return true;
        }
        for proc in &entry.processes {
            if proc.comm.to_lowercase().contains(query)
                || proc.cmdline.to_lowercase().contains(query)
                || proc.pid.to_string().contains(query)
            {
                return true;
            }
            if let Some(unit) = &proc.systemd_unit {
                if unit.to_lowercase().contains(query) {
                    return true;
                }
            }
        }
        false
    }

    fn build_entry_row(&self, entry: &DisplayEntry) -> adw::ActionRow {
        let title = match entry.processes.as_slice() {
            [] => "System listener".to_string(),
            [p] => p.comm.clone(),
            many => {
                let mut names: Vec<&str> = many.iter().map(|p| p.comm.as_str()).collect();
                names.dedup();
                if names.len() == 1 {
                    format!("{} ({} processes)", names[0], many.len())
                } else {
                    format!("{} processes", many.len())
                }
            }
        };

        let subtitle = match entry.processes.as_slice() {
            [] => format!("UID {}", entry.primary_uid()),
            [p] => row_subtitle_for_process(p),
            many => {
                let pids = many
                    .iter()
                    .map(|p| p.pid.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("PIDs {pids}")
            }
        };

        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(subtitle)
            .subtitle_lines(1)
            .use_markup(false)
            .activatable(true)
            .build();

        let port_label = gtk::Label::builder()
            .label(entry.port().to_string())
            .width_chars(5)
            .xalign(1.0)
            .valign(gtk::Align::Center)
            .margin_end(8)
            .build();
        port_label.add_css_class("numeric");
        port_label.add_css_class("heading");
        port_label.add_css_class("port-number");
        row.add_prefix(&port_label);

        let (scope_label, css_class) = match entry.bind_scope() {
            BindScope::Loopback => ("Local", "success"),
            BindScope::AllInterfaces => ("Exposed", "warning"),
            BindScope::SpecificInterface => ("LAN", "accent"),
        };

        let badge = gtk::Label::new(Some(scope_label));
        badge.add_css_class("caption-heading");
        badge.add_css_class("scope-badge");
        badge.add_css_class(css_class);
        badge.set_valign(gtk::Align::Center);
        badge.set_margin_end(6);
        row.add_suffix(&badge);

        let chevron = gtk::Image::from_icon_name("go-next-symbolic");
        chevron.add_css_class("dim-label");
        row.add_suffix(&chevron);

        let entry_clone = entry.clone();
        let window = self.clone();
        row.connect_activated(move |_| {
            window.show_inspector_dialog(&entry_clone);
        });

        row
    }

    fn show_inspector_dialog(&self, entry: &DisplayEntry) {
        let primary = entry.primary_socket();
        let scope = match entry.bind_scope() {
            BindScope::Loopback => "Loopback (Local Only)",
            BindScope::AllInterfaces => "All Interfaces (Network Exposed)",
            BindScope::SpecificInterface => "Specific LAN Interface",
        };

        let dialog = adw::Dialog::builder()
            .title(format!("Port :{} Inspector", entry.port()))
            .content_width(540)
            .content_height(560)
            .build();

        let toolbar = adw::ToolbarView::new();
        let header = adw::HeaderBar::new();
        toolbar.add_top_bar(&header);

        let page = adw::PreferencesPage::new();
        let browser_url = browser_url_for_entry(entry);

        if entry.processes.is_empty() {
            let hero_group = adw::PreferencesGroup::new();
            let hero = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(6)
                .halign(gtk::Align::Center)
                .build();
            hero.add_css_class("inspector-hero");

            let port_pill = gtk::Label::new(Some(&format!(":{}", entry.port())));
            port_pill.set_halign(gtk::Align::Center);
            port_pill.add_css_class("inspector-port-pill");
            port_pill.add_css_class("numeric");
            hero.append(&port_pill);

            let name_label = gtk::Label::new(Some("System listener"));
            name_label.add_css_class("title-2");
            hero.append(&name_label);

            let sub_label = gtk::Label::new(Some(&format!("UID {} • {}", entry.primary_uid(), scope)));
            sub_label.add_css_class("dim-label");
            hero.append(&sub_label);

            if let Some(url) = &browser_url {
                let open_btn = self.make_open_browser_button(url);
                open_btn.set_halign(gtk::Align::Center);
                open_btn.add_css_class("pill");
                open_btn.add_css_class("inspector-actions");
                hero.append(&open_btn);
            }
            hero_group.add(&hero);
            page.add(&hero_group);

            let restricted_group = adw::PreferencesGroup::builder()
                .title("Owning Process")
                .build();
            restricted_group.add(&Self::detail_row(
                "Restricted Process",
                "Owned by another user. Click 'Show System Processes' on the main banner to inspect via PolicyKit.",
            ));
            page.add(&restricted_group);
        } else {
            for (idx, proc) in entry.processes.iter().enumerate() {
                // Hero header + always-visible action buttons in their own group
                let hero_group = adw::PreferencesGroup::new();
                let hero = gtk::Box::builder()
                    .orientation(gtk::Orientation::Vertical)
                    .spacing(6)
                    .halign(gtk::Align::Center)
                    .build();
                hero.add_css_class("inspector-hero");

                if idx == 0 {
                    let port_pill = gtk::Label::new(Some(&format!(":{}", entry.port())));
                    port_pill.set_halign(gtk::Align::Center);
                    port_pill.add_css_class("inspector-port-pill");
                    port_pill.add_css_class("numeric");
                    hero.append(&port_pill);
                }

                let name_label = gtk::Label::new(Some(&proc.comm));
                name_label.add_css_class("title-2");
                hero.append(&name_label);

                let subtitle_text = if let Some(unit) = &proc.systemd_unit {
                    format!("PID {} • {}", proc.pid, unit)
                } else {
                    format!("PID {} • {}", proc.pid, row_subtitle_for_process(proc))
                };
                let sub_label = gtk::Label::new(Some(&subtitle_text));
                sub_label.add_css_class("dim-label");
                hero.append(&sub_label);

                let btn_box = gtk::Box::builder()
                    .orientation(gtk::Orientation::Horizontal)
                    .spacing(10)
                    .halign(gtk::Align::Center)
                    .build();
                btn_box.add_css_class("inspector-actions");

                if let Some(url) = &browser_url {
                    let open_btn = self.make_open_browser_button(url);
                    open_btn.add_css_class("pill");
                    btn_box.append(&open_btn);
                }

                let term_label = if entry.processes.len() > 1 {
                    format!("Stop PID {}", proc.pid)
                } else {
                    "Stop Process".to_string()
                };
                let term_btn = gtk::Button::builder()
                    .label(&term_label)
                    .tooltip_text("Send SIGTERM via pidfd with identity check")
                    .build();
                term_btn.add_css_class("destructive-action");
                term_btn.add_css_class("pill");

                let kill_btn = gtk::Button::builder()
                    .label("Force Kill")
                    .tooltip_text("Send SIGKILL via pidfd with identity check")
                    .build();
                kill_btn.add_css_class("pill");

                let port = primary.port;
                let inode = primary.inode;
                let socket_uid = primary.uid;
                let proc_term = proc.clone();
                let win_term = self.clone();
                let dlg_term = dialog.clone();
                term_btn.connect_clicked(move |_| {
                    dlg_term.close();
                    win_term.confirm_and_terminate(
                        port,
                        inode,
                        socket_uid,
                        &proc_term,
                        TerminationSignal::Term,
                    );
                });

                let proc_kill = proc.clone();
                let win_kill = self.clone();
                let dlg_kill = dialog.clone();
                kill_btn.connect_clicked(move |_| {
                    dlg_kill.close();
                    win_kill.confirm_and_terminate(
                        port,
                        inode,
                        socket_uid,
                        &proc_kill,
                        TerminationSignal::Kill,
                    );
                });

                btn_box.append(&term_btn);
                btn_box.append(&kill_btn);
                hero.append(&btn_box);
                hero_group.add(&hero);
                page.add(&hero_group);

                let details_title = if entry.processes.len() > 1 {
                    format!("Process Details (PID {})", proc.pid)
                } else {
                    "Details".to_string()
                };
                let details_group = adw::PreferencesGroup::builder()
                    .title(details_title)
                    .build();

                details_group.add(&self.copy_detail_row(
                    "Process / PID",
                    &format!("{} (PID {})", proc.comm, proc.pid),
                    &proc.pid.to_string(),
                    "Copy PID",
                ));
                if let Some(unit) = &proc.systemd_unit {
                    details_group.add(&Self::detail_row("Systemd Unit", unit));
                }
                if let Some(cwd) = &proc.cwd {
                    let cwd_str = cwd.display().to_string();
                    details_group.add(&self.copy_detail_row(
                        "Folder",
                        &cwd_str,
                        &cwd_str,
                        "Copy folder path",
                    ));
                }
                if !proc.parent_chain.is_empty() {
                    details_group.add(&Self::detail_row(
                        "Parent Process Tree",
                        &proc.parent_chain.join(" → "),
                    ));
                }

                // Tuck long executable path and command line into a collapsed expander
                let cmd_expander = adw::ExpanderRow::builder()
                    .title("Command & Executable")
                    .subtitle("Full launch arguments and binary path")
                    .use_markup(false)
                    .expanded(false)
                    .build();
                if let Some(exe) = &proc.exe {
                    let exe_str = exe.display().to_string();
                    cmd_expander.add_row(&self.copy_detail_row(
                        "Executable",
                        &exe_str,
                        &exe_str,
                        "Copy executable path",
                    ));
                }
                cmd_expander.add_row(&self.copy_detail_row(
                    "Command Line",
                    &proc.cmdline,
                    &proc.cmdline,
                    "Copy command line",
                ));
                details_group.add(&cmd_expander);
                page.add(&details_group);
            }
        }

        let sock_group = adw::PreferencesGroup::builder()
            .title("Network")
            .build();
        sock_group.add(&Self::detail_row("Exposure Scope", scope));

        let expander = adw::ExpanderRow::builder()
            .title("Socket Details (Inode & UID)")
            .subtitle(format!(
                "{} listening endpoint{}",
                entry.sockets.len(),
                if entry.sockets.len() == 1 { "" } else { "s" }
            ))
            .use_markup(false)
            .expanded(false)
            .build();
        for sock in &entry.sockets {
            let proto = match sock.protocol {
                Protocol::Tcp4 => "TCP4",
                Protocol::Tcp6 => "TCP6",
            };
            expander.add_row(&Self::detail_row(
                &format!("{} {}:{}", proto, sock.local_addr, sock.port),
                &format!("inode {} • uid {}", sock.inode, sock.uid),
            ));
        }
        sock_group.add(&expander);
        page.add(&sock_group);

        toolbar.set_content(Some(&page));
        dialog.set_child(Some(&toolbar));
        dialog.present(Some(self));
    }

    fn make_open_browser_button(&self, url: &str) -> gtk::Button {
        let btn = gtk::Button::builder()
            .label("Open in Browser")
            .tooltip_text(url)
            .build();
        let url_owned = url.to_string();
        let window = self.clone();
        btn.connect_clicked(move |_| {
            if let Err(err) = gio::AppInfo::launch_default_for_uri(&url_owned, gio::AppLaunchContext::NONE) {
                window
                    .imp()
                    .toast_overlay
                    .add_toast(adw::Toast::new(&format!("Failed to open browser: {err}")));
            }
        });
        btn
    }

    fn copy_detail_row(
        &self,
        title: &str,
        value: &str,
        copy_value: &str,
        tooltip: &str,
    ) -> adw::ActionRow {
        let row = Self::detail_row(title, value);
        let copy_btn = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text(tooltip)
            .valign(gtk::Align::Center)
            .build();
        copy_btn.add_css_class("flat");
        let text = copy_value.to_string();
        let label = title.to_string();
        let window = self.clone();
        copy_btn.connect_clicked(move |_| {
            window.clipboard().set_text(&text);
            window
                .imp()
                .toast_overlay
                .add_toast(adw::Toast::new(&format!("Copied {label}")));
        });
        row.add_suffix(&copy_btn);
        row
    }

    fn detail_row(title: &str, value: &str) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(value)
            .use_markup(false)
            .subtitle_selectable(true)
            .build();
        row.add_css_class("property");
        row
    }

    fn confirm_and_terminate(
        &self,
        port: u16,
        inode: u64,
        socket_uid: u32,
        proc_info: &ProcessInfo,
        signal: TerminationSignal,
    ) {
        let Some(start_time) = proc_info.start_time else {
            self.imp().toast_overlay.add_toast(adw::Toast::new(&format!(
                "Cannot verify identity for {} (PID {}): missing start_time",
                proc_info.comm, proc_info.pid
            )));
            return;
        };

        let is_other_user = socket_uid != current_uid();
        let sig_name = match signal {
            TerminationSignal::Term => "SIGTERM",
            TerminationSignal::Kill => "SIGKILL",
        };

        let unit_warning = proc_info
            .systemd_unit
            .as_deref()
            .map(|u| {
                format!(
                    "\n\nWarning: Managed by systemd unit '{u}' — systemd may automatically restart it."
                )
            })
            .unwrap_or_default();

        let extra_guard = if is_other_user {
            format!("\n\nThis listener belongs to UID {socket_uid}. Type {port} below to confirm.")
        } else {
            String::new()
        };

        let body = format!(
            "Send {sig_name} via pidfd to {} (PID {}) listening on port :{}?\n\nCommand: {}{}{}",
            proc_info.comm, proc_info.pid, port, proc_info.cmdline, unit_warning, extra_guard
        );

        let dialog = adw::AlertDialog::builder()
            .heading(&format!("Send {sig_name}?"))
            .body(&body)
            .build();

        dialog.add_response("cancel", "Cancel");
        dialog.add_response("terminate", &format!("Send {sig_name}"));
        dialog.set_response_appearance("terminate", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");

        if is_other_user {
            let port_entry = adw::EntryRow::builder()
                .title(&format!("Type {port} to unlock"))
                .build();
            let list_box = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .build();
            list_box.add_css_class("boxed-list");
            list_box.append(&port_entry);
            dialog.set_extra_child(Some(&list_box));
            dialog.set_response_enabled("terminate", false);

            let expected = port.to_string();
            let dlg_ref = dialog.clone();
            port_entry.connect_changed(move |entry| {
                dlg_ref.set_response_enabled("terminate", entry.text().trim() == expected);
            });
        }

        let target = VerifiedTarget {
            pid: proc_info.pid,
            start_time,
            inode,
            systemd_unit: proc_info.systemd_unit.clone(),
        };
        let comm = proc_info.comm.clone();
        let window = self.clone();

        dialog.connect_response(None, move |_, response| {
            if response != "terminate" {
                return;
            }

            let pid = target.pid;
            let comm_stop = comm.clone();
            window.imp().toast_overlay.add_toast(adw::Toast::new(&format!(
                "Stop requested for {comm_stop} (PID {pid})…"
            )));

            let win_done = window.clone();
            let comm_done = comm.clone();
            let target_for_exit = target.clone();
            let handle = gio::spawn_blocking(move || {
                if is_other_user {
                    let cli_path = resolve_cli_path();
                    let args = build_privileged_kill_args(&target_for_exit, signal);
                    let mut cmd = Command::new("pkexec");
                    cmd.arg(&cli_path).args(&args);
                    match cmd.output() {
                        Ok(out) if out.status.success() => ExitConfirmation::Exited,
                        Ok(out) => {
                            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            if err.contains("still running") {
                                ExitConfirmation::StillRunning
                            } else if err.contains("identity mismatch") {
                                ExitConfirmation::IdentityMismatch(
                                    "privileged helper identity verification failed",
                                )
                            } else if err.contains("Blocked") {
                                ExitConfirmation::Blocked("blocked by privileged helper guard")
                            } else {
                                ExitConfirmation::PermissionDenied
                            }
                        }
                        Err(_) => ExitConfirmation::PermissionDenied,
                    }
                } else {
                    terminate_and_confirm_exit(&target_for_exit, signal, EXIT_WAIT_TIMEOUT)
                }
            });

            glib::spawn_future_local(async move {
                let Ok(status) = handle.await else {
                    return;
                };

                let msg = match status {
                    ExitConfirmation::Exited => {
                        win_done.reload_ports_with_options(true);
                        format!("Confirmed exited: {comm_done} (PID {pid})")
                    }
                    ExitConfirmation::StillRunning => format!(
                        "Still running: {comm_done} (PID {pid}) — open inspector for Force Kill (SIGKILL)"
                    ),
                    ExitConfirmation::AlreadyGone => {
                        win_done.reload_ports_with_options(true);
                        format!("{comm_done} (PID {pid}) already exited")
                    }
                    ExitConfirmation::PermissionDenied => {
                        format!("Permission denied signaling PID {pid}")
                    }
                    ExitConfirmation::IdentityMismatch(reason) => {
                        format!("Aborted signaling PID {pid}: identity mismatch ({reason})")
                    }
                    ExitConfirmation::Blocked(reason) => {
                        format!("Blocked signaling PID {pid}: {reason}")
                    }
                    ExitConfirmation::Failed(err) => {
                        format!("Failed to signal PID {pid} (errno {err})")
                    }
                };

                win_done.imp().toast_overlay.add_toast(adw::Toast::new(&msg));
            });
        });

        dialog.present(Some(self));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_kill_args_pass_identity_and_never_port() {
        let target = VerifiedTarget {
            pid: 5150,
            start_time: 123456,
            inode: 7890,
            systemd_unit: None,
        };
        let term_args = build_privileged_kill_args(&target, TerminationSignal::Term);
        assert_eq!(
            term_args,
            vec!["kill", "5150", "--start-time", "123456", "--inode", "7890"]
        );
        assert!(!term_args.iter().any(|a| a == "--port" || a == "-p"));

        let kill_args = build_privileged_kill_args(&target, TerminationSignal::Kill);
        assert_eq!(
            kill_args,
            vec![
                "kill",
                "5150",
                "--start-time",
                "123456",
                "--inode",
                "7890",
                "--force"
            ]
        );
    }

    #[test]
    fn classifies_user_vs_system_sockets_by_uid() {
        assert!(is_user_socket(1000, 1000));
        assert!(!is_user_socket(0, 1000));
        assert!(!is_user_socket(999, 1000));
    }

    fn make_entry(
        protocol: Protocol,
        port: u16,
        uid: u32,
        inode: u64,
        scope: BindScope,
        pids: &[u32],
    ) -> PortEntry {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let local_addr = match (protocol, scope) {
            (Protocol::Tcp4, BindScope::Loopback) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            (Protocol::Tcp6, BindScope::Loopback) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            (Protocol::Tcp4, _) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            (Protocol::Tcp6, _) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let processes = pids
            .iter()
            .map(|&pid| ProcessInfo {
                pid,
                comm: format!("proc-{pid}"),
                cmdline: format!("proc-{pid}"),
                exe: None,
                cwd: None,
                parent_chain: vec![],
                systemd_unit: None,
                start_time: Some(100),
            })
            .collect();
        PortEntry {
            socket: ListenerSocket {
                protocol,
                local_addr,
                port,
                uid,
                inode,
                bind_scope: scope,
            },
            processes,
        }
    }

    #[test]
    fn group_entries_merges_only_when_all_criteria_match() {
        let entries = vec![
            // Same port, PID, scope -> merge
            make_entry(Protocol::Tcp4, 3000, 1000, 1, BindScope::Loopback, &[10]),
            make_entry(Protocol::Tcp6, 3000, 1000, 2, BindScope::Loopback, &[10]),
            // Same port, PID, different scope -> do NOT merge
            make_entry(Protocol::Tcp4, 3000, 1000, 3, BindScope::AllInterfaces, &[10]),
            // Same port, scope, different PID -> do NOT merge
            make_entry(Protocol::Tcp4, 3000, 1000, 4, BindScope::Loopback, &[20]),
            // Unreadable same port, UID, scope -> merge
            make_entry(Protocol::Tcp4, 53, 0, 5, BindScope::AllInterfaces, &[]),
            make_entry(Protocol::Tcp6, 53, 0, 6, BindScope::AllInterfaces, &[]),
            // Unreadable different UID -> do NOT merge
            make_entry(Protocol::Tcp4, 53, 999, 7, BindScope::AllInterfaces, &[]),
        ];

        let grouped = group_entries(&entries);
        assert_eq!(grouped.len(), 5);
        assert_eq!(grouped[0].sockets.len(), 2);
        assert_eq!(grouped[1].sockets.len(), 1);
        assert_eq!(grouped[2].sockets.len(), 1);
        assert_eq!(grouped[3].sockets.len(), 2);
        assert_eq!(grouped[4].sockets.len(), 1);
    }

    #[test]
    fn row_subtitle_prefers_unit_then_folder_name_then_cmdline() {
        let mut p = ProcessInfo {
            pid: 1,
            comm: "node".to_string(),
            cmdline: "node server.js".to_string(),
            exe: None,
            cwd: Some(PathBuf::from("/home/yash/Projects/myapp")),
            parent_chain: vec![],
            systemd_unit: None,
            start_time: Some(1),
        };
        assert_eq!(row_subtitle_for_process(&p), "myapp");

        p.systemd_unit = Some("myapp.service".to_string());
        assert_eq!(row_subtitle_for_process(&p), "myapp.service");

        p.systemd_unit = None;
        p.cwd = None;
        assert_eq!(row_subtitle_for_process(&p), "node server.js");
    }

    #[test]
    fn browser_url_only_for_loopback_or_all_interfaces() {
        let local_v4 = DisplayEntry {
            sockets: vec![
                make_entry(Protocol::Tcp4, 5173, 1000, 1, BindScope::Loopback, &[1]).socket,
            ],
            processes: vec![],
        };
        assert_eq!(
            browser_url_for_entry(&local_v4),
            Some("http://127.0.0.1:5173".to_string())
        );

        let local_v6 = DisplayEntry {
            sockets: vec![
                make_entry(Protocol::Tcp6, 5173, 1000, 1, BindScope::Loopback, &[1]).socket,
            ],
            processes: vec![],
        };
        assert_eq!(
            browser_url_for_entry(&local_v6),
            Some("http://[::1]:5173".to_string())
        );

        let all_if = DisplayEntry {
            sockets: vec![
                make_entry(Protocol::Tcp4, 8080, 1000, 1, BindScope::AllInterfaces, &[1]).socket,
            ],
            processes: vec![],
        };
        assert_eq!(
            browser_url_for_entry(&all_if),
            Some("http://127.0.0.1:8080".to_string())
        );

        let lan_only = DisplayEntry {
            sockets: vec![
                make_entry(
                    Protocol::Tcp4,
                    8080,
                    1000,
                    1,
                    BindScope::SpecificInterface,
                    &[1],
                )
                .socket,
            ],
            processes: vec![],
        };
        assert_eq!(browser_url_for_entry(&lan_only), None);
    }
}
