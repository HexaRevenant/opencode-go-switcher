#![cfg_attr(windows, windows_subsystem = "windows")]

//! Native OpenCode Go Switcher desktop entry point.

#[cfg(windows)]
fn main() {
    if let Err(message) = opencode_go_switcher::windows_desktop::run() {
        show_startup_error(&message);
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn show_startup_error(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let text: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let title: Vec<u16> = "OpenCode Go Switcher"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn main() {
    gtk::init().expect("failed to initialize GTK 3");
    let app = opencode_go_switcher::desktop::SwitcherApp::new();
    app.show();
    gtk::main();
}
