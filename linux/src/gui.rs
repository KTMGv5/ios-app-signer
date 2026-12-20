use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Application, ApplicationWindow, Box as GtkBox, Button, CheckButton, DropDown,
    DropTarget, Entry, Expander, FileChooserAction, FileChooserNative, FileFilter, Grid, HeaderBar,
    Label, Orientation, PasswordEntry, ProgressBar, ScrolledWindow, StringList, TextView, Window,
    WrapMode,
};
use ios_app_signer::cert::{inspect_certificate, load_credentials, CertificateSource};
use ios_app_signer::config::{self, AppConfig};
use ios_app_signer::profile::{discover_profiles, ProvisioningProfile};
use ios_app_signer::signer::{sign_app, ProgressEvent, SigningOptions, SigningReport};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const APP_ID: &str = "io.github.dantheman827.ios-app-signer";
const APP_TITLE: &str = "iOS App Signer";

enum WorkerMessage {
    Event(ProgressEvent),
    Finished(Result<SigningReport, String>),
}

#[derive(Clone)]
struct UiState {
    window: ApplicationWindow,
    #[allow(deprecated)]
    active_dialog: Rc<RefCell<Option<FileChooserNative>>>,
    config: Rc<RefCell<AppConfig>>,
    stored_certs: Rc<RefCell<Vec<PathBuf>>>,
    profiles: Rc<RefCell<Vec<ProvisioningProfile>>>,
    custom_cert_path: Rc<RefCell<Option<PathBuf>>>,
    custom_key_path: Rc<RefCell<Option<PathBuf>>>,
    custom_profile_path: Rc<RefCell<Option<PathBuf>>>,
    last_output_path: Rc<RefCell<Option<PathBuf>>>,
    busy: Rc<RefCell<bool>>,
    suppress_signals: Rc<RefCell<bool>>,

    input_entry: Entry,
    browse_file_btn: Button,
    browse_folder_btn: Button,

    cert_dropdown: DropDown,
    cert_browse_btn: Button,
    cert_password_row: GtkBox,
    cert_password_entry: PasswordEntry,
    pem_key_row: GtkBox,
    pem_key_entry: Entry,
    pem_key_browse_btn: Button,
    cert_info_label: Label,

    profile_dropdown: DropDown,
    profile_info_label: Label,

    app_id_entry: Entry,
    display_name_entry: Entry,
    short_version_entry: Entry,
    build_version_entry: Entry,
    entitlements_entry: Entry,
    entitlements_browse_btn: Button,
    ignore_plugins_check: CheckButton,
    skip_get_task_allow_check: CheckButton,

    progress_bar: ProgressBar,
    status_label: Label,
    open_output_btn: Button,
    log_view: TextView,
    start_btn: Button,
}

pub fn run(initial_file: Option<PathBuf>) -> ExitCode {
    let _ = config::ensure_dirs();
    let app = Application::builder().application_id(APP_ID).build();

    let initial = Rc::new(RefCell::new(initial_file));
    app.connect_activate(move |application| {
        if let Some(existing) = application.active_window() {
            existing.present();
            return;
        }
        let init_path = initial.borrow_mut().take();
        build_ui(application, init_path);
    });

    // Pass empty argv so GTK does not reject clap subcommands/flags like `gui <file>`.
    let status = app.run_with_args::<&str>(&[]);
    if status == glib::ExitCode::SUCCESS {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn build_ui(app: &Application, initial_file: Option<PathBuf>) {
    install_css();

    let cfg = AppConfig::load();
    let window = ApplicationWindow::builder()
        .application(app)
        .title(APP_TITLE)
        .default_width(660)
        .default_height(640)
        .resizable(true)
        .build();

    let header = HeaderBar::new();
    let title_label = Label::new(Some(APP_TITLE));
    title_label.add_css_class("title");
    header.set_title_widget(Some(&title_label));

    let import_cert_btn = Button::with_label("Import Cert");
    let import_profile_btn = Button::with_label("Import Profile");
    let log_btn = Button::with_label("Log");
    let about_btn = Button::with_label("About");

    header.pack_start(&import_cert_btn);
    header.pack_start(&import_profile_btn);
    header.pack_end(&about_btn);
    header.pack_end(&log_btn);
    window.set_titlebar(Some(&header));

    let root = GtkBox::new(Orientation::Vertical, 12);
    root.add_css_class("signer-root");
    root.set_margin_top(14);
    root.set_margin_bottom(14);
    root.set_margin_start(16);
    root.set_margin_end(16);

    // Input file / URL section
    let input_heading = section_label("Input File or URL");
    root.append(&input_heading);

    let input_row = GtkBox::new(Orientation::Horizontal, 6);
    let input_entry = Entry::new();
    input_entry.set_placeholder_text(Some(
        "Drop or select .ipa, .deb, .app, .appex, .xcarchive, or http(s):// URL",
    ));
    input_entry.set_hexpand(true);
    let browse_file_btn = Button::with_label("Browse File…");
    let browse_folder_btn = Button::with_label("Browse Folder…");
    input_row.append(&input_entry);
    input_row.append(&browse_file_btn);
    input_row.append(&browse_folder_btn);
    root.append(&input_row);

    // Signing certificate section
    root.append(&section_label("Signing Certificate"));

    let cert_row = GtkBox::new(Orientation::Horizontal, 6);
    let cert_dropdown = DropDown::new(Some(StringList::new(&[])), gtk4::Expression::NONE);
    cert_dropdown.set_hexpand(true);
    let cert_browse_btn = Button::with_label("Browse…");
    cert_row.append(&cert_dropdown);
    cert_row.append(&cert_browse_btn);
    root.append(&cert_row);

    let cert_password_row = GtkBox::new(Orientation::Horizontal, 6);
    let pw_label = Label::new(Some("PKCS#12 Password:"));
    pw_label.set_width_chars(18);
    pw_label.set_xalign(0.0);
    let cert_password_entry = PasswordEntry::new();
    cert_password_entry.set_show_peek_icon(true);
    cert_password_entry.set_hexpand(true);
    cert_password_row.append(&pw_label);
    cert_password_row.append(&cert_password_entry);
    root.append(&cert_password_row);

    let pem_key_row = GtkBox::new(Orientation::Horizontal, 6);
    let key_label = Label::new(Some("PEM Private Key:"));
    key_label.set_width_chars(18);
    key_label.set_xalign(0.0);
    let pem_key_entry = Entry::new();
    pem_key_entry.set_placeholder_text(Some("Unencrypted PKCS#8 .pem private key"));
    pem_key_entry.set_hexpand(true);
    let pem_key_browse_btn = Button::with_label("Browse…");
    pem_key_row.append(&key_label);
    pem_key_row.append(&pem_key_entry);
    pem_key_row.append(&pem_key_browse_btn);
    pem_key_row.set_visible(false);
    root.append(&pem_key_row);

    let cert_info_label = Label::new(Some(""));
    cert_info_label.set_xalign(0.0);
    cert_info_label.set_wrap(true);
    cert_info_label.add_css_class("dim-label");
    cert_info_label.add_css_class("caption");
    root.append(&cert_info_label);

    // Provisioning profile section
    root.append(&section_label("Provisioning Profile"));

    let profile_dropdown = DropDown::new(Some(StringList::new(&[])), gtk4::Expression::NONE);
    profile_dropdown.set_hexpand(true);
    root.append(&profile_dropdown);

    let profile_info_label = Label::new(Some(""));
    profile_info_label.set_xalign(0.0);
    profile_info_label.set_wrap(true);
    profile_info_label.add_css_class("dim-label");
    profile_info_label.add_css_class("caption");
    root.append(&profile_info_label);

    // App customization grid
    root.append(&section_label("App Customization"));

    let grid = Grid::builder().row_spacing(6).column_spacing(10).build();

    let app_id_entry = Entry::new();
    app_id_entry.set_placeholder_text(Some("Optional new CFBundleIdentifier"));
    app_id_entry.set_hexpand(true);
    attach_grid_row(&grid, 0, "New Application ID:", &app_id_entry);

    let display_name_entry = Entry::new();
    display_name_entry.set_placeholder_text(Some("Optional CFBundleDisplayName"));
    display_name_entry.set_hexpand(true);
    attach_grid_row(&grid, 1, "App Display Name:", &display_name_entry);

    let short_version_entry = Entry::new();
    short_version_entry.set_placeholder_text(Some("Optional CFBundleShortVersionString"));
    short_version_entry.set_hexpand(true);
    attach_grid_row(&grid, 2, "Short Version:", &short_version_entry);

    let build_version_entry = Entry::new();
    build_version_entry.set_placeholder_text(Some("Optional CFBundleVersion"));
    build_version_entry.set_hexpand(true);
    attach_grid_row(&grid, 3, "Build Version:", &build_version_entry);

    let ent_row = GtkBox::new(Orientation::Horizontal, 6);
    let entitlements_entry = Entry::new();
    entitlements_entry.set_placeholder_text(Some("Optional custom entitlements .plist"));
    entitlements_entry.set_hexpand(true);
    let entitlements_browse_btn = Button::with_label("Browse…");
    ent_row.append(&entitlements_entry);
    ent_row.append(&entitlements_browse_btn);
    attach_grid_row(&grid, 4, "Entitlements (.plist):", &ent_row);

    root.append(&grid);

    let checks_row = GtkBox::new(Orientation::Horizontal, 16);
    let ignore_plugins_check = CheckButton::with_label("Ignore PlugIns Bundle IDs");
    ignore_plugins_check.set_active(cfg.ignore_plugins);
    let skip_get_task_allow_check = CheckButton::with_label("Skip get-task-allow Entitlement");
    skip_get_task_allow_check.set_active(cfg.skip_get_task_allow);
    checks_row.append(&ignore_plugins_check);
    checks_row.append(&skip_get_task_allow_check);
    root.append(&checks_row);

    // Log expander
    let log_view = TextView::new();
    log_view.set_editable(false);
    log_view.set_cursor_visible(false);
    log_view.set_monospace(true);
    log_view.set_wrap_mode(WrapMode::WordChar);
    let log_scroll = ScrolledWindow::builder()
        .min_content_height(110)
        .vexpand(true)
        .child(&log_view)
        .build();
    let log_expander = Expander::new(Some("Details & Log"));
    log_expander.set_child(Some(&log_scroll));
    log_expander.set_vexpand(true);
    root.append(&log_expander);

    // Progress & status area
    let progress_bar = ProgressBar::new();
    progress_bar.set_fraction(0.0);
    progress_bar.set_visible(false);
    root.append(&progress_bar);

    let bottom_row = GtkBox::new(Orientation::Horizontal, 8);
    let status_label = Label::new(Some("Ready"));
    status_label.set_xalign(0.0);
    status_label.set_hexpand(true);
    status_label.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let open_output_btn = Button::with_label("Open Output Folder");
    open_output_btn.set_sensitive(false);

    let start_btn = Button::with_label("Start Signing");
    start_btn.add_css_class("suggested-action");
    start_btn.set_halign(Align::End);

    bottom_row.append(&status_label);
    bottom_row.append(&open_output_btn);
    bottom_row.append(&start_btn);
    root.append(&bottom_row);

    let scroller = ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .child(&root)
        .build();
    window.set_child(Some(&scroller));

    let state = UiState {
        window: window.clone(),
        active_dialog: Rc::new(RefCell::new(None)),
        config: Rc::new(RefCell::new(cfg)),
        stored_certs: Rc::new(RefCell::new(Vec::new())),
        profiles: Rc::new(RefCell::new(Vec::new())),
        custom_cert_path: Rc::new(RefCell::new(None)),
        custom_key_path: Rc::new(RefCell::new(None)),
        custom_profile_path: Rc::new(RefCell::new(None)),
        last_output_path: Rc::new(RefCell::new(None)),
        busy: Rc::new(RefCell::new(false)),
        suppress_signals: Rc::new(RefCell::new(false)),
        input_entry,
        browse_file_btn,
        browse_folder_btn,
        cert_dropdown,
        cert_browse_btn,
        cert_password_row,
        cert_password_entry,
        pem_key_row,
        pem_key_entry,
        pem_key_browse_btn,
        cert_info_label,
        profile_dropdown,
        profile_info_label,
        app_id_entry,
        display_name_entry,
        short_version_entry,
        build_version_entry,
        entitlements_entry,
        entitlements_browse_btn,
        ignore_plugins_check,
        skip_get_task_allow_check,
        progress_bar,
        status_label,
        open_output_btn,
        log_view,
        start_btn,
    };

    refresh_certs(&state, true);
    refresh_profiles(&state, true);
    update_cert_controls(&state);
    update_profile_controls(&state);

    if let Some(ref key_path) = state.config.borrow().last_key_path {
        if key_path.is_file() {
            state
                .pem_key_entry
                .set_text(&key_path.display().to_string());
        }
    }

    if let Some(path) = initial_file {
        apply_dropped_path(&state, &path);
    }

    connect_signals(
        &state,
        &import_cert_btn,
        &import_profile_btn,
        &log_btn,
        &about_btn,
    );
    setup_drag_and_drop(&state);

    window.present();
}

fn connect_signals(
    state: &UiState,
    import_cert_btn: &Button,
    import_profile_btn: &Button,
    log_btn: &Button,
    about_btn: &Button,
) {
    // HeaderBar actions
    {
        let st = state.clone();
        import_cert_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Import Signing Certificate",
                &["p12", "pfx", "pem", "crt", "cer", "key"],
                FileChooserAction::Open,
                move |st, path| match config::import_cert(&path) {
                    Ok(dest) => {
                        append_log(st, &format!("Imported certificate: {}", dest.display()));
                        st.config.borrow_mut().last_cert_path = Some(dest.clone());
                        let _ = st.config.borrow().save();
                        refresh_certs(st, false);
                        select_cert_path(st, &dest);
                        set_status(st, &format!("Imported {}", file_name_str(&dest)));
                    }
                    Err(e) => show_error_dialog(&st.window, "Import Failed", &e.to_string()),
                },
            );
        });
    }

    {
        let st = state.clone();
        import_profile_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Import Provisioning Profile",
                &["mobileprovision"],
                FileChooserAction::Open,
                move |st, path| match config::import_profile(&path) {
                    Ok(dest) => match ProvisioningProfile::from_file(&dest) {
                        Ok(prof) => {
                            append_log(
                                st,
                                &format!("Imported profile: {} ({})", prof.name, prof.app_id),
                            );
                            st.config.borrow_mut().last_profile_path = Some(dest.clone());
                            let _ = st.config.borrow().save();
                            refresh_profiles(st, false);
                            select_profile_path(st, &dest);
                            set_status(st, &format!("Imported profile {}", prof.name));
                        }
                        Err(e) => {
                            show_error_dialog(
                                &st.window,
                                "Invalid Provisioning Profile",
                                &e.to_string(),
                            );
                        }
                    },
                    Err(e) => show_error_dialog(&st.window, "Import Failed", &e.to_string()),
                },
            );
        });
    }

    {
        let st = state.clone();
        log_btn.connect_clicked(move |_| {
            let log_path = config::session_log_path();
            config::write_log("Opened session log");
            let _ = Command::new("xdg-open").arg(log_path).spawn();
            set_status(&st, &format!("Log: {}", log_path.display()));
        });
    }

    {
        let win = state.window.clone();
        about_btn.connect_clicked(move |_| {
            show_about_dialog(&win);
        });
    }

    // Input browse buttons
    {
        let st = state.clone();
        state.browse_file_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Select IPA or DEB File",
                &["ipa", "deb"],
                FileChooserAction::Open,
                move |st, path| {
                    st.input_entry.set_text(&path.display().to_string());
                },
            );
        });
    }

    {
        let st = state.clone();
        state.browse_folder_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Select .app, .appex, or .xcarchive Folder",
                &[],
                FileChooserAction::SelectFolder,
                move |st, path| {
                    st.input_entry.set_text(&path.display().to_string());
                },
            );
        });
    }

    // Certificate dropdown + browse
    {
        let st = state.clone();
        state.cert_dropdown.connect_selected_notify(move |_| {
            if *st.suppress_signals.borrow() {
                return;
            }
            let idx = st.cert_dropdown.selected() as usize;
            let stored_len = st.stored_certs.borrow().len();
            if idx == stored_len {
                // "Choose Custom File..."
                let st_inner = st.clone();
                show_open_file_dialog(
                    &st,
                    "Select Signing Certificate",
                    &["p12", "pfx", "pem", "crt"],
                    FileChooserAction::Open,
                    move |st2, path| {
                        *st2.custom_cert_path.borrow_mut() = Some(path.clone());
                        st2.config.borrow_mut().last_cert_path = Some(path);
                        let _ = st2.config.borrow().save();
                        update_cert_controls(st2);
                    },
                );
                update_cert_controls(&st_inner);
            } else {
                update_cert_controls(&st);
            }
        });
    }

    {
        let st = state.clone();
        state.cert_browse_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Select Signing Certificate (.p12 / .pfx / .pem)",
                &["p12", "pfx", "pem", "crt"],
                FileChooserAction::Open,
                move |st, path| {
                    *st.custom_cert_path.borrow_mut() = Some(path.clone());
                    let stored_len = st.stored_certs.borrow().len();
                    *st.suppress_signals.borrow_mut() = true;
                    st.cert_dropdown.set_selected(stored_len as u32);
                    *st.suppress_signals.borrow_mut() = false;
                    st.config.borrow_mut().last_cert_path = Some(path);
                    let _ = st.config.borrow().save();
                    update_cert_controls(st);
                },
            );
        });
    }

    {
        let st = state.clone();
        state.pem_key_browse_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Select Unencrypted PEM Private Key",
                &["pem", "key"],
                FileChooserAction::Open,
                move |st, path| {
                    *st.custom_key_path.borrow_mut() = Some(path.clone());
                    st.pem_key_entry.set_text(&path.display().to_string());
                    st.config.borrow_mut().last_key_path = Some(path);
                    let _ = st.config.borrow().save();
                    update_cert_controls(st);
                },
            );
        });
    }

    {
        let st = state.clone();
        state.cert_password_entry.connect_changed(move |_| {
            update_cert_info_preview(&st);
        });
    }

    // Provisioning profile dropdown
    {
        let st = state.clone();
        state.profile_dropdown.connect_selected_notify(move |_| {
            if *st.suppress_signals.borrow() {
                return;
            }
            let idx = st.profile_dropdown.selected() as usize;
            if idx == 1 {
                show_open_file_dialog(
                    &st,
                    "Select Provisioning Profile",
                    &["mobileprovision"],
                    FileChooserAction::Open,
                    move |st2, path| match ProvisioningProfile::from_file(&path) {
                        Ok(prof) => {
                            if prof.is_expired() {
                                show_error_dialog(
                                    &st2.window,
                                    "Profile Expired",
                                    &format!(
                                        "Provisioning profile '{}' expired on {}.",
                                        prof.name,
                                        prof.expires.format("%Y-%m-%d")
                                    ),
                                );
                            }
                            *st2.custom_profile_path.borrow_mut() = Some(path.clone());
                            st2.config.borrow_mut().last_profile_path = Some(path);
                            let _ = st2.config.borrow().save();
                            update_profile_controls(st2);
                        }
                        Err(e) => {
                            show_error_dialog(
                                &st2.window,
                                "Invalid Provisioning Profile",
                                &e.to_string(),
                            );
                            *st2.custom_profile_path.borrow_mut() = None;
                            *st2.suppress_signals.borrow_mut() = true;
                            st2.profile_dropdown.set_selected(0);
                            *st2.suppress_signals.borrow_mut() = false;
                            update_profile_controls(st2);
                        }
                    },
                );
            } else {
                update_profile_controls(&st);
            }
        });
    }

    // Custom entitlements browse
    {
        let st = state.clone();
        state.entitlements_browse_btn.connect_clicked(move |_| {
            show_open_file_dialog(
                &st,
                "Select Entitlements Plist",
                &["plist"],
                FileChooserAction::Open,
                move |st, path| {
                    st.entitlements_entry.set_text(&path.display().to_string());
                },
            );
        });
    }

    // Checkboxes persist config
    {
        let st = state.clone();
        state.ignore_plugins_check.connect_toggled(move |chk| {
            st.config.borrow_mut().ignore_plugins = chk.is_active();
            let _ = st.config.borrow().save();
        });
    }
    {
        let st = state.clone();
        state.skip_get_task_allow_check.connect_toggled(move |chk| {
            st.config.borrow_mut().skip_get_task_allow = chk.is_active();
            let _ = st.config.borrow().save();
        });
    }

    // Open output folder button (prefers Nemo via D-Bus FileManager1)
    {
        let st = state.clone();
        state.open_output_btn.connect_clicked(move |_| {
            if let Some(ref out_path) = *st.last_output_path.borrow() {
                reveal_file_in_file_manager(out_path);
            }
        });
    }

    // Start Signing button
    {
        let st = state.clone();
        state.start_btn.connect_clicked(move |_| {
            start_signing_clicked(&st);
        });
    }
}

fn setup_drag_and_drop(state: &UiState) {
    let file_target = DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let st = state.clone();
        file_target.connect_drop(move |_, value, _, _| {
            if *st.busy.borrow() {
                return false;
            }
            if let Ok(file_list) = value.get::<gdk::FileList>() {
                if let Some(file) = file_list.files().first() {
                    if let Some(path) = file.path() {
                        apply_dropped_path(&st, &path);
                        return true;
                    }
                }
            }
            false
        });
    }
    state.window.add_controller(file_target);

    let text_target = DropTarget::new(String::static_type(), gdk::DragAction::COPY);
    {
        let st = state.clone();
        text_target.connect_drop(move |_, value, _, _| {
            if *st.busy.borrow() {
                return false;
            }
            if let Ok(text) = value.get::<String>() {
                let trimmed = text.lines().next().unwrap_or("").trim();
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    st.input_entry.set_text(trimmed);
                    set_status(&st, "Loaded dropped URL");
                    return true;
                }
                if let Some(path_str) = trimmed.strip_prefix("file://") {
                    let path = PathBuf::from(path_str);
                    apply_dropped_path(&st, &path);
                    return true;
                }
            }
            false
        });
    }
    state.window.add_controller(text_target);
}

fn apply_dropped_path(state: &UiState, path: &Path) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "ipa" | "deb" | "app" | "appex" | "xcarchive" => {
            state.input_entry.set_text(&path.display().to_string());
            set_status(state, &format!("Selected {}", file_name_str(path)));
        }
        "mobileprovision" => match ProvisioningProfile::from_file(path) {
            Ok(prof) => {
                *state.custom_profile_path.borrow_mut() = Some(path.to_path_buf());
                *state.suppress_signals.borrow_mut() = true;
                state.profile_dropdown.set_selected(1);
                *state.suppress_signals.borrow_mut() = false;
                update_profile_controls(state);
                set_status(state, &format!("Selected profile {}", prof.name));
            }
            Err(e) => show_error_dialog(
                &state.window,
                "Invalid Provisioning Profile",
                &e.to_string(),
            ),
        },
        "p12" | "pfx" | "pem" | "crt" => {
            *state.custom_cert_path.borrow_mut() = Some(path.to_path_buf());
            let stored_len = state.stored_certs.borrow().len();
            *state.suppress_signals.borrow_mut() = true;
            state.cert_dropdown.set_selected(stored_len as u32);
            *state.suppress_signals.borrow_mut() = false;
            update_cert_controls(state);
            set_status(
                state,
                &format!("Selected certificate {}", file_name_str(path)),
            );
        }
        _ => {}
    }
}

fn refresh_certs(state: &UiState, restore_last: bool) {
    let certs = config::list_stored_certs();
    let mut items: Vec<String> = certs.iter().map(|p| file_name_str(p)).collect();
    items.push("Choose Custom File…".to_string());
    items.push("Ad-Hoc (No Certificate)".to_string());

    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let model = StringList::new(&refs);

    *state.suppress_signals.borrow_mut() = true;
    state.cert_dropdown.set_model(Some(&model));
    let mut selected_idx = 0usize;
    if restore_last {
        if let Some(ref last) = state.config.borrow().last_cert_path {
            if let Some(pos) = certs.iter().position(|p| p == last) {
                selected_idx = pos;
            } else if last.is_file() {
                *state.custom_cert_path.borrow_mut() = Some(last.clone());
                selected_idx = certs.len();
            }
        } else if certs.is_empty() {
            selected_idx = certs.len() + 1; // Ad-Hoc when no cert stored yet
        }
    }
    state.cert_dropdown.set_selected(selected_idx as u32);
    *state.suppress_signals.borrow_mut() = false;

    *state.stored_certs.borrow_mut() = certs;
}

fn select_cert_path(state: &UiState, target: &Path) {
    if let Some(pos) = state.stored_certs.borrow().iter().position(|p| p == target) {
        *state.suppress_signals.borrow_mut() = true;
        state.cert_dropdown.set_selected(pos as u32);
        *state.suppress_signals.borrow_mut() = false;
        update_cert_controls(state);
    }
}

fn refresh_profiles(state: &UiState, restore_last: bool) {
    let valid_profiles: Vec<ProvisioningProfile> = discover_profiles()
        .into_iter()
        .filter(|p| !p.is_expired())
        .collect();

    let mut items = vec![
        "Re-Sign Only".to_string(),
        "Choose Custom File…".to_string(),
    ];
    for p in &valid_profiles {
        items.push(format!("{} ({})", p.name, p.team_id));
    }

    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let model = StringList::new(&refs);

    *state.suppress_signals.borrow_mut() = true;
    state.profile_dropdown.set_model(Some(&model));
    let mut selected_idx = 0usize;
    if restore_last {
        if let Some(ref last) = state.config.borrow().last_profile_path {
            if let Some(pos) = valid_profiles.iter().position(|p| &p.filename == last) {
                selected_idx = pos + 2;
            } else if last.is_file() {
                *state.custom_profile_path.borrow_mut() = Some(last.clone());
                selected_idx = 1;
            }
        }
    }
    state.profile_dropdown.set_selected(selected_idx as u32);
    *state.suppress_signals.borrow_mut() = false;

    *state.profiles.borrow_mut() = valid_profiles;
}

fn select_profile_path(state: &UiState, target: &Path) {
    if let Some(pos) = state
        .profiles
        .borrow()
        .iter()
        .position(|p| p.filename == target)
    {
        *state.suppress_signals.borrow_mut() = true;
        state.profile_dropdown.set_selected((pos + 2) as u32);
        *state.suppress_signals.borrow_mut() = false;
        update_profile_controls(state);
    }
}

fn selected_cert_path(state: &UiState) -> SelectedCert {
    let idx = state.cert_dropdown.selected() as usize;
    let stored = state.stored_certs.borrow();
    if idx < stored.len() {
        SelectedCert::File(stored[idx].clone())
    } else if idx == stored.len() {
        match state.custom_cert_path.borrow().clone() {
            Some(p) => SelectedCert::File(p),
            None => SelectedCert::NoneSelected,
        }
    } else {
        SelectedCert::AdHoc
    }
}

enum SelectedCert {
    File(PathBuf),
    AdHoc,
    NoneSelected,
}

fn update_cert_controls(state: &UiState) {
    match selected_cert_path(state) {
        SelectedCert::AdHoc => {
            state.cert_password_row.set_visible(false);
            state.pem_key_row.set_visible(false);
            state
                .cert_info_label
                .set_text("Ad-hoc signing: no certificate or CMS signature embedded.");
        }
        SelectedCert::NoneSelected => {
            state.cert_password_row.set_visible(false);
            state.pem_key_row.set_visible(false);
            state
                .cert_info_label
                .set_text("Select a .p12/.pfx or .pem signing certificate.");
        }
        SelectedCert::File(path) => {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            let is_pem = matches!(ext.as_str(), "pem" | "crt" | "cer");
            state.cert_password_row.set_visible(!is_pem);
            state.pem_key_row.set_visible(is_pem);
            update_cert_info_preview(state);
        }
    }
}

fn update_cert_info_preview(state: &UiState) {
    let source = build_cert_source(state);
    match source {
        Ok(CertificateSource::AdHoc) => {
            state
                .cert_info_label
                .set_text("Ad-hoc signing (no identity).");
        }
        Ok(src) => match load_credentials(&src) {
            Ok(Some(creds)) => {
                let info = inspect_certificate(&creds, None);
                let cn = info.common_name.as_deref().unwrap_or("(unnamed)");
                let team = info.team_id.as_deref().unwrap_or("-");
                let status = if info.is_expired { "EXPIRED" } else { "Valid" };
                state.cert_info_label.set_text(&format!(
                    "{cn} • Team: {team} • Expires: {} ({status})",
                    info.not_after.format("%Y-%m-%d")
                ));
            }
            Ok(None) => state.cert_info_label.set_text(""),
            Err(e) => {
                state
                    .cert_info_label
                    .set_text(&format!("Not unlocked: {e}"));
            }
        },
        Err(msg) => {
            state.cert_info_label.set_text(&msg);
        }
    }
}

fn update_profile_controls(state: &UiState) {
    let idx = state.profile_dropdown.selected() as usize;
    let active_profile: Option<ProvisioningProfile> = if idx == 0 {
        None
    } else if idx == 1 {
        state
            .custom_profile_path
            .borrow()
            .as_ref()
            .and_then(|p| ProvisioningProfile::from_file(p).ok())
    } else {
        state.profiles.borrow().get(idx - 2).cloned()
    };

    if let Some(prof) = active_profile {
        let info = format!(
            "App ID: {} • Team: {} • Created: {} • Expires: {}",
            prof.app_id,
            prof.team_id,
            prof.created.format("%Y-%m-%d"),
            prof.expires.format("%Y-%m-%d")
        );
        state.profile_info_label.set_text(&info);
        state.profile_dropdown.set_tooltip_text(Some(&info));

        if prof.is_wildcard() {
            if !state.app_id_entry.is_sensitive() {
                state.app_id_entry.set_text("");
                state.app_id_entry.set_sensitive(true);
            }
        } else {
            state.app_id_entry.set_text(&prof.app_id);
            state.app_id_entry.set_sensitive(false);
        }
    } else {
        state
            .profile_info_label
            .set_text("Re-sign using the bundle's existing embedded.mobileprovision (if any).");
        state.profile_dropdown.set_tooltip_text(None);
        state.app_id_entry.set_sensitive(true);
    }
}

fn build_cert_source(state: &UiState) -> Result<CertificateSource, String> {
    match selected_cert_path(state) {
        SelectedCert::AdHoc => Ok(CertificateSource::AdHoc),
        SelectedCert::NoneSelected => Err("Please select a signing certificate.".into()),
        SelectedCert::File(path) => {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(ext.as_str(), "pem" | "crt" | "cer") {
                let key_text = state.pem_key_entry.text().to_string();
                let key_trimmed = key_text.trim();
                if key_trimmed.is_empty() {
                    return Err("Select the matching unencrypted PEM private key.".into());
                }
                Ok(CertificateSource::Pem {
                    cert_path: path,
                    key_path: PathBuf::from(key_trimmed),
                })
            } else {
                Ok(CertificateSource::Pkcs12 {
                    path,
                    password: state.cert_password_entry.text().to_string(),
                })
            }
        }
    }
}

fn start_signing_clicked(state: &UiState) {
    let input_str = state.input_entry.text().trim().to_string();
    if input_str.is_empty() {
        show_error_dialog(
            &state.window,
            "Missing Input",
            "Please select an input file or URL.",
        );
        return;
    }

    let ent_str = state.entitlements_entry.text().trim().to_string();
    if !ent_str.is_empty() && !Path::new(&ent_str).is_file() {
        show_error_dialog(
            &state.window,
            "Entitlements Not Found",
            "Please enter a valid path to an entitlements .plist file.",
        );
        return;
    }

    let certificate = match build_cert_source(state) {
        Ok(c) => c,
        Err(msg) => {
            show_error_dialog(&state.window, "Certificate Required", &msg);
            return;
        }
    };

    let idx = state.profile_dropdown.selected() as usize;
    let provisioning_profile = if idx == 0 {
        None
    } else if idx == 1 {
        state.custom_profile_path.borrow().clone()
    } else {
        state
            .profiles
            .borrow()
            .get(idx - 2)
            .map(|p| p.filename.clone())
    };

    let input_lower = input_str.to_ascii_lowercase();
    if input_lower.ends_with(".appex") && !input_lower.starts_with("http") {
        let output_path = PathBuf::from(&input_str);
        run_signing_worker(
            state,
            input_str,
            output_path,
            certificate,
            provisioning_profile,
            ent_str,
        );
        return;
    }

    let suggested_stem = Path::new(&input_str)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("signed");
    let suggested_name = format!("{suggested_stem}-signed.ipa");

    let st_after = state.clone();
    show_save_ipa_dialog(state, &suggested_name, move |output_path| {
        run_signing_worker(
            &st_after,
            input_str.clone(),
            output_path,
            certificate.clone(),
            provisioning_profile.clone(),
            ent_str.clone(),
        );
    });
}

fn run_signing_worker(
    state: &UiState,
    input: String,
    output: PathBuf,
    certificate: CertificateSource,
    provisioning_profile: Option<PathBuf>,
    entitlements_str: String,
) {
    let mut options = SigningOptions::with_defaults(input, output, certificate);
    options.provisioning_profile = provisioning_profile;
    options.new_app_id = opt_text(&state.app_id_entry);
    options.new_display_name = opt_text(&state.display_name_entry);
    options.new_short_version = opt_text(&state.short_version_entry);
    options.new_version = opt_text(&state.build_version_entry);
    if !entitlements_str.is_empty() {
        options.custom_entitlements = Some(PathBuf::from(entitlements_str));
    }
    options.ignore_plugins = state.ignore_plugins_check.is_active();
    options.skip_get_task_allow = state.skip_get_task_allow_check.is_active();
    options.compression_level = state.config.borrow().compression_level;

    set_busy(state, true);
    state.open_output_btn.set_sensitive(false);
    state.progress_bar.set_visible(true);
    state.progress_bar.set_fraction(0.0);
    clear_log(state);
    set_status(state, "Starting signing pipeline…");

    let (tx, rx) = mpsc::channel::<WorkerMessage>();
    thread::spawn(move || {
        let result = sign_app(&options, |event| {
            let _ = tx.send(WorkerMessage::Event(event));
        })
        .map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::Finished(result));
    });

    let st = state.clone();
    glib::timeout_add_local(Duration::from_millis(50), move || {
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMessage::Event(ProgressEvent::Status(s)) => set_status(&st, &s),
                WorkerMessage::Event(ProgressEvent::Log(line)) => append_log(&st, &line),
                WorkerMessage::Event(ProgressEvent::DownloadProgress { downloaded, total }) => {
                    if let Some(t) = total.filter(|&v| v > 0) {
                        st.progress_bar
                            .set_fraction((downloaded as f64 / t as f64).clamp(0.0, 1.0));
                        set_status(&st, &format!("Downloading… {downloaded}/{t} bytes"));
                    } else {
                        st.progress_bar.pulse();
                        set_status(&st, &format!("Downloading… {downloaded} bytes"));
                    }
                }
                WorkerMessage::Event(ProgressEvent::StepProgress(frac)) => {
                    st.progress_bar.set_fraction(frac.clamp(0.0, 1.0));
                }
                WorkerMessage::Finished(Ok(report)) => {
                    set_busy(&st, false);
                    st.progress_bar.set_fraction(1.0);
                    st.progress_bar.set_visible(false);
                    *st.last_output_path.borrow_mut() = Some(report.output_path.clone());
                    st.open_output_btn.set_sensitive(true);
                    let msg = format!(
                        "Done! Signed {} bundle(s) -> {}",
                        report.signed_bundles.len(),
                        report.output_path.display()
                    );
                    set_status(&st, &msg);
                    append_log(&st, &msg);
                    return glib::ControlFlow::Break;
                }
                WorkerMessage::Finished(Err(err)) => {
                    set_busy(&st, false);
                    st.progress_bar.set_visible(false);
                    set_status(&st, "Signing failed");
                    append_log(&st, &format!("ERROR: {err}"));
                    show_error_dialog(&st.window, "Signing Failed", &err);
                    return glib::ControlFlow::Break;
                }
            }
        }
        glib::ControlFlow::Continue
    });
}

fn set_busy(state: &UiState, busy: bool) {
    *state.busy.borrow_mut() = busy;
    let enabled = !busy;
    state.input_entry.set_sensitive(enabled);
    state.browse_file_btn.set_sensitive(enabled);
    state.browse_folder_btn.set_sensitive(enabled);
    state.cert_dropdown.set_sensitive(enabled);
    state.cert_browse_btn.set_sensitive(enabled);
    state.cert_password_entry.set_sensitive(enabled);
    state.pem_key_entry.set_sensitive(enabled);
    state.pem_key_browse_btn.set_sensitive(enabled);
    state.profile_dropdown.set_sensitive(enabled);
    state.display_name_entry.set_sensitive(enabled);
    state.short_version_entry.set_sensitive(enabled);
    state.build_version_entry.set_sensitive(enabled);
    state.entitlements_entry.set_sensitive(enabled);
    state.entitlements_browse_btn.set_sensitive(enabled);
    state.ignore_plugins_check.set_sensitive(enabled);
    state.skip_get_task_allow_check.set_sensitive(enabled);
    state.start_btn.set_sensitive(enabled);
    if enabled {
        update_profile_controls(state);
    } else {
        state.app_id_entry.set_sensitive(false);
    }
}

fn set_status(state: &UiState, text: &str) {
    state.status_label.set_text(text);
}

fn append_log(state: &UiState, line: &str) {
    let buffer = state.log_view.buffer();
    let mut end = buffer.end_iter();
    buffer.insert(&mut end, &format!("{line}\n"));
}

fn clear_log(state: &UiState) {
    state.log_view.buffer().set_text("");
}

fn opt_text(entry: &Entry) -> Option<String> {
    let s = entry.text().trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn file_name_str(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| path.display().to_string())
}

fn section_label(text: &str) -> Label {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.add_css_class("heading");
    label.set_margin_top(4);
    label
}

fn attach_grid_row(grid: &Grid, row: i32, caption: &str, widget: &impl IsA<gtk4::Widget>) {
    let label = Label::new(Some(caption));
    label.set_xalign(0.0);
    label.set_width_chars(20);
    grid.attach(&label, 0, row, 1, 1);
    grid.attach(widget, 1, row, 1, 1);
}

fn install_css() {
    let provider = gtk4::CssProvider::new();
    provider.load_from_data(
        ".signer-root .heading { font-weight: 600; opacity: 0.9; }
         .signer-root .caption { font-size: 0.85em; }",
    );
    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

#[allow(deprecated)]
fn show_open_file_dialog<F>(
    state: &UiState,
    title: &str,
    extensions: &[&str],
    action: FileChooserAction,
    on_selected: F,
) where
    F: Fn(&UiState, PathBuf) + 'static,
{
    let dialog = FileChooserNative::new(
        Some(title),
        Some(&state.window),
        action,
        Some("Select"),
        Some("Cancel"),
    );

    if action == FileChooserAction::Open && !extensions.is_empty() {
        let filter = FileFilter::new();
        filter.set_name(Some(&extensions.join(", ")));
        for ext in extensions {
            filter.add_pattern(&format!("*.{ext}"));
            filter.add_pattern(&format!("*.{}", ext.to_ascii_uppercase()));
        }
        dialog.add_filter(&filter);
    }

    let st = state.clone();
    dialog.connect_response(move |dlg, response| {
        if response == gtk4::ResponseType::Accept {
            if let Some(file) = dlg.file() {
                if let Some(path) = file.path() {
                    on_selected(&st, path);
                }
            }
        }
        *st.active_dialog.borrow_mut() = None;
    });

    *state.active_dialog.borrow_mut() = Some(dialog.clone());
    dialog.show();
}

#[allow(deprecated)]
fn show_save_ipa_dialog<F>(state: &UiState, suggested_name: &str, on_selected: F)
where
    F: Fn(PathBuf) + 'static,
{
    let dialog = FileChooserNative::new(
        Some("Save Signed IPA"),
        Some(&state.window),
        FileChooserAction::Save,
        Some("Save"),
        Some("Cancel"),
    );
    dialog.set_current_name(suggested_name);
    let filter = FileFilter::new();
    filter.set_name(Some("IPA Archive (*.ipa)"));
    filter.add_pattern("*.ipa");
    dialog.add_filter(&filter);

    let active_holder = state.active_dialog.clone();
    dialog.connect_response(move |dlg, response| {
        if response == gtk4::ResponseType::Accept {
            if let Some(file) = dlg.file() {
                if let Some(mut path) = file.path() {
                    if path.extension().is_none() {
                        path.set_extension("ipa");
                    }
                    on_selected(path);
                }
            }
        }
        *active_holder.borrow_mut() = None;
    });

    *state.active_dialog.borrow_mut() = Some(dialog.clone());
    dialog.show();
}

fn show_error_dialog(parent: &ApplicationWindow, title: &str, message: &str) {
    let win = Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(title)
        .default_width(420)
        .resizable(false)
        .build();

    let vbox = GtkBox::new(Orientation::Vertical, 12);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let heading = Label::new(Some(title));
    heading.add_css_class("heading");
    heading.set_xalign(0.0);

    let body = Label::new(Some(message));
    body.set_wrap(true);
    body.set_xalign(0.0);
    body.set_selectable(true);

    let ok_btn = Button::with_label("OK");
    ok_btn.set_halign(Align::End);
    ok_btn.add_css_class("suggested-action");
    let win_close = win.clone();
    ok_btn.connect_clicked(move |_| win_close.close());

    vbox.append(&heading);
    vbox.append(&body);
    vbox.append(&ok_btn);
    win.set_child(Some(&vbox));
    win.present();
}

fn show_about_dialog(parent: &ApplicationWindow) {
    let msg = format!(
        "iOS App Signer v{} (Linux Mint port)\n\n\
         Re-sign .ipa, .deb, .app, .appex, and .xcarchive packages natively on Linux using Rust, zsign-rs, and GTK 4.\n\n\
         Certs store: {}\n\
         Profiles store: {}",
        env!("CARGO_PKG_VERSION"),
        config::certs_dir().display(),
        config::profiles_dir().display()
    );
    show_error_dialog(parent, "About iOS App Signer", &msg);
}

fn reveal_file_in_file_manager(path: &Path) {
    let uri = gio::File::for_path(path).uri();
    let arg = format!("['{uri}']");
    let dbus_ok = Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.FileManager1",
            "--object-path",
            "/org/freedesktop/FileManager1",
            "--method",
            "org.freedesktop.FileManager1.ShowItems",
            &arg,
            "",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !dbus_ok {
        let dir = path.parent().unwrap_or(path);
        let _ = Command::new("xdg-open").arg(dir).spawn();
    }
}
