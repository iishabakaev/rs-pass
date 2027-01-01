// Release builds on Windows: no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    rs_pass_desktop::run();
}
