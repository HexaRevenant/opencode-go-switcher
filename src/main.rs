#![cfg_attr(windows, windows_subsystem = "windows")]

//! Native OpenCode Go Switcher desktop entry point.

#[cfg(windows)]
fn main() {
    if let Err(message) = opencode_go_switcher::windows_desktop::run() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    gtk::init().expect("failed to initialize GTK 3");
    let app = opencode_go_switcher::desktop::SwitcherApp::new();
    app.show();
    gtk::main();
}
