//! Native OpenCode Go Switcher desktop entry point.

fn main() {
    gtk::init().expect("failed to initialize GTK 3");
    let app = opencode_go_switcher::desktop::SwitcherApp::new();
    app.show();
    gtk::main();
}
