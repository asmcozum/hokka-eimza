// SPDX-License-Identifier: GPL-3.0-or-later
//! PIN sürücü kitaplığına verilir; yalnızca güvenilir bir kopya yüklenir.
pub mod download;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::signer;
#[cfg(windows)]
pub use windows::{is_trusted, open_verified};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{is_trusted, open_verified};
