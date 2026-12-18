// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Only the installed desktop executable embeds dist. The UI harness
    // serves these same files directly from the selected checkout.
    #[cfg(not(mobile))]
    monerousd_wallet_v2_lib::run_with_context(|| tauri::generate_context!());
    #[cfg(mobile)]
    monerousd_wallet_v2_lib::run()
}
