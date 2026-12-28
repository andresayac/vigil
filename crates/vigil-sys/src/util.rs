//! Small helpers: UTF-16 strings, times and registry values.

use std::time::{SystemTime, UNIX_EPOCH};

use windows::Win32::Foundation::{ERROR_MORE_DATA, FILETIME, SYSTEMTIME};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, REG_ROUTINE_FLAGS, REG_VALUE_TYPE, RRF_NOEXPAND,
    RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows::core::PCWSTR;

/// 1970-01-01 in 100 ns units since 1601 (the FILETIME epoch).
pub(crate) const EPOCH_AS_FILETIME: i64 = 116_444_736_000_000_000;

/// A NUL-terminated UTF-16 copy of `text` for Win32 calls.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 up to the first NUL (or the whole slice), lossy.
pub(crate) fn from_wide(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// FILETIME (100 ns since 1601) to milliseconds since the Unix epoch; 0 stays 0.
pub(crate) fn filetime_to_unix_ms(raw: i64) -> i64 {
    if raw <= 0 {
        0
    } else {
        (raw - EPOCH_AS_FILETIME) / 10_000
    }
}

/// A FILETIME (100 ns since 1601, as a number) in this computer's local time.
pub(crate) fn local_filetime(raw: i64) -> Option<SYSTEMTIME> {
    if raw <= 0 {
        return None;
    }
    let time = FILETIME {
        dwLowDateTime: raw as u32,
        dwHighDateTime: (raw >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: plain conversions between valid structures; no pointers are kept.
    unsafe {
        FileTimeToSystemTime(&time, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
    }
    Some(local)
}

/// `2026-01-01T10:05:00`.
pub(crate) fn iso(time: &SYSTEMTIME) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    )
}

/// A FILETIME as local ISO time.
pub(crate) fn local_iso(raw: i64) -> Option<String> {
    local_filetime(raw).map(|time| iso(&time))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A time in Unix ms as local ISO time.
pub(crate) fn local_iso_ms(unix_ms: i64) -> Option<String> {
    local_iso(unix_ms.saturating_mul(10_000).saturating_add(EPOCH_AS_FILETIME))
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn reg_get(key: HKEY, subkey: &str, value: &str, flags: REG_ROUTINE_FLAGS, data: &mut [u8]) -> Option<usize> {
    let subkey = wide(subkey);
    let value = wide(value);
    let mut size = data.len() as u32;
    // SAFETY: the strings are NUL-terminated and outlive the call; `data` is writable for `size` bytes.
    let status = unsafe {
        RegGetValueW(
            key,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value.as_ptr()),
            flags,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    status.is_ok().then_some(size as usize)
}

/// A string value under HKEY_LOCAL_MACHINE, trimmed and expanded ("" when missing).
pub(crate) fn hklm_string(subkey: &str, value: &str) -> String {
    reg_string(HKEY_LOCAL_MACHINE, subkey, value)
}

/// A string value under HKEY_CURRENT_USER, trimmed and expanded ("" when missing).
pub(crate) fn hkcu_string(subkey: &str, value: &str) -> String {
    reg_string(HKEY_CURRENT_USER, subkey, value)
}

/// Registry strings longer than this are not read.
const MAX_STRING_BYTES: usize = 1024 * 1024;

fn reg_string(key: HKEY, subkey: &str, value: &str) -> String {
    let subkey = wide(subkey);
    let value = wide(value);
    let mut data = vec![0u8; 1024];
    loop {
        let mut size = data.len() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        // SAFETY: the strings are NUL-terminated and outlive the call; `data` is writable for `size` bytes.
        let status = unsafe {
            RegGetValueW(
                key,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                Some(&mut kind),
                Some(data.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        let size = size as usize;
        if status == ERROR_MORE_DATA && size > data.len() && size <= MAX_STRING_BYTES {
            data = vec![0u8; size];
            continue;
        }
        if status.is_err() {
            return String::new();
        }
        let units: Vec<u16> = data[..size.min(data.len())]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let text = from_wide(&units).trim().to_string();
        // Expanded with Windows' own folders, never with this process's environment, which the
        // user's own environment can change.
        return if kind == REG_EXPAND_SZ {
            crate::paths::expand_known(&text).0
        } else {
            text
        };
    }
}

/// A REG_DWORD value under HKEY_LOCAL_MACHINE.
pub(crate) fn hklm_dword(subkey: &str, value: &str) -> Option<u32> {
    let mut data = [0u8; 4];
    reg_get(HKEY_LOCAL_MACHINE, subkey, value, RRF_RT_REG_DWORD, &mut data)
        .filter(|&size| size == 4)
        .map(|_| u32::from_le_bytes(data))
}

/// A REG_DWORD value under HKEY_CURRENT_USER.
pub(crate) fn hkcu_dword(subkey: &str, value: &str) -> Option<u32> {
    let mut data = [0u8; 4];
    reg_get(HKEY_CURRENT_USER, subkey, value, RRF_RT_REG_DWORD, &mut data)
        .filter(|&size| size == 4)
        .map(|_| u32::from_le_bytes(data))
}

/// Number of logical processors in every processor group.
pub(crate) fn logical_processors() -> u32 {
    const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;
    // SAFETY: no pointers are involved.
    let count = unsafe { windows::Win32::System::Threading::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    count.max(1)
}

/// Tests that write under `HKCU\Software\VigilTests` take this lock for as long as their scratch key
/// lives: one test deleting the empty parent while another creates its key would break both.
#[cfg(test)]
pub(crate) static TEST_REGISTRY: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_round_trip() {
        let units = wide("C:\\Windows");
        assert_eq!(units.last(), Some(&0));
        assert_eq!(from_wide(&units), "C:\\Windows");
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_unix_ms(0), 0);
        assert_eq!(filetime_to_unix_ms(EPOCH_AS_FILETIME), 0);
        assert_eq!(filetime_to_unix_ms(EPOCH_AS_FILETIME + 10_000_000), 1_000);
    }

    #[test]
    fn cpu_registry_values_are_readable() {
        let key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
        assert!(!hklm_string(key, "ProcessorNameString").is_empty());
        assert!(hklm_dword(key, "~MHz").unwrap_or(0) > 0);
        assert!(hklm_string(key, "NoSuchValue").is_empty());
    }
}
