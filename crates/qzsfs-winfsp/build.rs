// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

fn main() {
    #[cfg(windows)]
    {
        winfsp::build::winfsp_link_delayload();
        println!("cargo:rustc-link-arg=/IGNORE:4199");
    }
}
