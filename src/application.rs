/* application.rs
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

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config::VERSION;
use crate::PortwatchWindow;

mod imp {
    use super::*;

    #[derive(Debug, Default)]
    pub struct PortwatchApplication {}

    #[glib::object_subclass]
    impl ObjectSubclass for PortwatchApplication {
        const NAME: &'static str = "PortwatchApplication";
        type Type = super::PortwatchApplication;
        type ParentType = adw::Application;
    }

    impl ObjectImpl for PortwatchApplication {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            obj.setup_gactions();
            obj.set_accels_for_action("app.quit", &["<control>q"]);
            obj.set_accels_for_action("app.preferences", &["<control>comma"]);
        }
    }

    impl ApplicationImpl for PortwatchApplication {
        fn startup(&self) {
            self.parent_startup();
            let obj = self.obj();
            obj.load_css();
            obj.apply_saved_theme();
        }

        // We connect to the activate callback to create a window when the application
        // has been launched. Additionally, this callback notifies us when the user
        // tries to launch a "second instance" of the application. When they try
        // to do that, we'll just present any existing window.
        fn activate(&self) {
            let application = self.obj();
            // Get the current window or create one if necessary
            let window = application.active_window().unwrap_or_else(|| {
                let window = PortwatchWindow::new(&*application);
                window.upcast()
            });

            // Ask the window manager/compositor to present the window
            window.present();
        }
    }

    impl GtkApplicationImpl for PortwatchApplication {}
    impl AdwApplicationImpl for PortwatchApplication {}
}

glib::wrapper! {
    pub struct PortwatchApplication(ObjectSubclass<imp::PortwatchApplication>)
        @extends gio::Application, gtk::Application, adw::Application,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl PortwatchApplication {
    pub fn new(application_id: &str, flags: &gio::ApplicationFlags) -> Self {
        glib::Object::builder()
            .property("application-id", application_id)
            .property("flags", flags)
            .property("resource-base-path", "/me/yashgaurkar/PortWatch")
            .build()
    }

    fn setup_gactions(&self) {
        let quit_action = gio::ActionEntry::builder("quit")
            .activate(move |app: &Self, _, _| app.quit())
            .build();
        let preferences_action = gio::ActionEntry::builder("preferences")
            .activate(move |app: &Self, _, _| app.show_preferences())
            .build();
        let about_action = gio::ActionEntry::builder("about")
            .activate(move |app: &Self, _, _| app.show_about())
            .build();
        self.add_action_entries([quit_action, preferences_action, about_action]);
    }

    fn load_css(&self) {
        let Some(display) = gtk::gdk::Display::default() else {
            return;
        };

        let base_provider = gtk::CssProvider::new();
        base_provider.load_from_resource("/me/yashgaurkar/PortWatch/style.css");
        gtk::style_context_add_provider_for_display(
            &display,
            &base_provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );

        let tone_provider = gtk::CssProvider::new();
        gtk::style_context_add_provider_for_display(
            &display,
            &tone_provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
        );

        let style_mgr = adw::StyleManager::default();
        let apply_tone = move |mgr: &adw::StyleManager| {
            let accent = if mgr.is_dark() { "#ffa348" } else { "#c64600" };
            tone_provider.load_from_string(&format!(
                ":root {{ --accent-color: {accent}; }} .port-number {{ color: {accent}; }}"
            ));
        };
        apply_tone(&style_mgr);
        style_mgr.connect_dark_notify(apply_tone);
    }

    fn settings_with_theme_key(&self) -> Option<gio::Settings> {
        let schema = gio::SettingsSchemaSource::default()?.lookup("me.yashgaurkar.PortWatch", true)?;
        schema
            .has_key("color-scheme")
            .then(|| gio::Settings::new("me.yashgaurkar.PortWatch"))
    }

    fn read_saved_theme(&self) -> String {
        self.settings_with_theme_key()
            .map(|s| normalize_theme_key(&s.string("color-scheme")).to_string())
            .unwrap_or_else(|| "system".to_string())
    }

    fn save_theme(&self, value: &str) {
        if let Some(settings) = self.settings_with_theme_key() {
            let _ = settings.set_string("color-scheme", value);
        }
    }

    fn apply_saved_theme(&self) {
        let value = self.read_saved_theme();
        self.apply_theme(&value);
    }

    fn apply_theme(&self, value: &str) {
        adw::StyleManager::default().set_color_scheme(parse_color_scheme(value));
    }

    fn show_preferences(&self) {
        let Some(window) = self.active_window() else {
            return;
        };

        let dialog = adw::PreferencesDialog::builder()
            .title("Preferences")
            .content_width(420)
            .content_height(260)
            .build();

        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::builder()
            .title("Appearance")
            .description("Choose how PortWatch looks across light and dark styles")
            .build();

        let selector = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(16)
            .halign(gtk::Align::Center)
            .build();
        selector.add_css_class("theme-selector");

        let saved = self.read_saved_theme();
        let mut first_btn: Option<gtk::ToggleButton> = None;

        for (key, label, preview_class) in [
            ("system", "System", "theme-preview-system"),
            ("light", "Light", "theme-preview-light"),
            ("dark", "Dark", "theme-preview-dark"),
        ] {
            let preview = gtk::Box::new(gtk::Orientation::Vertical, 0);
            preview.add_css_class("theme-preview");
            preview.add_css_class(preview_class);

            let check = gtk::Image::from_icon_name("object-select-symbolic");
            check.set_pixel_size(12);
            check.set_halign(gtk::Align::End);
            check.set_valign(gtk::Align::End);
            check.add_css_class("theme-check");

            let overlay = gtk::Overlay::builder().child(&preview).build();
            overlay.add_overlay(&check);

            let caption = gtk::Label::new(Some(label));
            caption.add_css_class("caption");
            caption.set_margin_top(6);

            let inner = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .halign(gtk::Align::Center)
                .build();
            inner.append(&overlay);
            inner.append(&caption);

            let btn = gtk::ToggleButton::builder()
                .child(&inner)
                .active(saved == key)
                .tooltip_text(format!("Use {label} theme"))
                .build();
            btn.add_css_class("theme-card");

            if let Some(first) = &first_btn {
                btn.set_group(Some(first));
            } else {
                first_btn = Some(btn.clone());
            }

            btn.connect_toggled(glib::clone!(
                #[weak(rename_to = app)]
                self,
                move |b| {
                    if b.is_active() {
                        app.apply_theme(key);
                        app.save_theme(key);
                    }
                }
            ));

            selector.append(&btn);
        }

        group.add(&selector);
        page.add(&group);
        dialog.add(&page);
        dialog.present(Some(&window));
    }

    fn show_about(&self) {
        let window = self.active_window().unwrap();
        let about = adw::AboutDialog::builder()
            .application_name("PortWatch")
            .application_icon("me.yashgaurkar.PortWatch")
            .developer_name("Yash Gaurkar")
            .version(VERSION)
            .developers(vec!["Yash Gaurkar"])
            // Translators: Replace "translator-credits" with your name/username, and optionally an email or URL.
            .translator_credits(gettext("translator-credits"))
            .copyright("© 2026 Yash Gaurkar")
            .build();

        about.present(Some(&window));
    }
}

fn normalize_theme_key(value: &str) -> &'static str {
    match value {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

fn parse_color_scheme(value: &str) -> adw::ColorScheme {
    match normalize_theme_key(value) {
        "light" => adw::ColorScheme::ForceLight,
        "dark" => adw::ColorScheme::ForceDark,
        _ => adw::ColorScheme::Default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_theme_keys_to_adw_color_schemes() {
        assert_eq!(parse_color_scheme("light"), adw::ColorScheme::ForceLight);
        assert_eq!(parse_color_scheme("dark"), adw::ColorScheme::ForceDark);
        assert_eq!(parse_color_scheme("system"), adw::ColorScheme::Default);
        assert_eq!(parse_color_scheme("unknown"), adw::ColorScheme::Default);
    }
}
