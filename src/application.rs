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
        if let Some(display) = gtk::gdk::Display::default() {
            let provider = gtk::CssProvider::new();
            provider.load_from_resource("/me/yashgaurkar/PortWatch/style.css");
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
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
            .build();

        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::builder()
            .title("Appearance")
            .build();

        let model = gtk::StringList::new(&["Follow System", "Light", "Dark"]);
        let theme_row = adw::ComboRow::builder()
            .title("Theme")
            .subtitle("Choose light, dark, or follow your system style")
            .model(&model)
            .selected(theme_key_to_index(&self.read_saved_theme()))
            .build();

        theme_row.connect_selected_notify(glib::clone!(
            #[weak(rename_to = app)]
            self,
            move |row| {
                let key = index_to_theme_key(row.selected());
                app.apply_theme(key);
                app.save_theme(key);
            }
        ));

        group.add(&theme_row);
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

fn theme_key_to_index(value: &str) -> u32 {
    match normalize_theme_key(value) {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    }
}

fn index_to_theme_key(index: u32) -> &'static str {
    match index {
        1 => "light",
        2 => "dark",
        _ => "system",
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

    #[test]
    fn round_trips_theme_combo_indices() {
        for key in ["system", "light", "dark"] {
            assert_eq!(index_to_theme_key(theme_key_to_index(key)), key);
        }
        assert_eq!(index_to_theme_key(99), "system");
    }
}
