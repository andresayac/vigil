//! Reads WMI classes, as the current user. Every caller runs on a thread with COM initialized
//! (`worker::Com`) and a time limit of its own.

use std::collections::HashMap;
use vigil_i18n::tr;

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_I1, VT_I2, VT_I4, VT_I8, VT_INT, VT_UI1, VT_UI2, VT_UI4, VT_UI8, VT_UINT,
    VariantClear,
};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WbemLocator,
};
use windows::core::{BSTR, HSTRING, PCWSTR};

use crate::SysError;
use crate::util::{days_from_civil, local_iso_ms};

/// One enumeration step (milliseconds).
const STEP_MS: i32 = 15_000;

/// A WMI property value.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<String>),
}

/// One WMI object: property name -> value.
pub type Row = HashMap<String, Val>;

fn get<'a>(row: &'a Row, name: &str) -> &'a Val {
    row.get(name).unwrap_or(&Val::Null)
}

pub fn text(row: &Row, name: &str) -> String {
    match get(row, name) {
        Val::Text(s) => s.trim().to_string(),
        Val::Int(n) => n.to_string(),
        Val::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

pub fn int(row: &Row, name: &str) -> Option<i64> {
    match get(row, name) {
        Val::Int(n) => Some(*n),
        Val::Bool(b) => Some(i64::from(*b)),
        Val::Text(s) => s.trim().parse().ok(),
        _ => None,
    }
}

pub fn boolean(row: &Row, name: &str) -> Option<bool> {
    match get(row, name) {
        Val::Bool(b) => Some(*b),
        Val::Int(n) => Some(*n != 0),
        _ => None,
    }
}

pub fn list(row: &Row, name: &str) -> Vec<String> {
    match get(row, name) {
        Val::List(items) => items
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Val::Text(s) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

/// A CIM datetime (`yyyymmddHHMMSS.mmmmmmsUUU`, UUU = minutes from UTC) as Unix ms; 0 when empty
/// or before 1971 (Defender writes year 1601 for "never").
pub fn cim_time_ms(text: &str) -> i64 {
    let t = text.trim();
    let digits = |range: std::ops::Range<usize>| t.get(range).and_then(|s| s.parse::<i64>().ok());
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0..4),
        digits(4..6),
        digits(6..8),
        digits(8..10),
        digits(10..12),
        digits(12..14),
    ) else {
        return 0;
    };
    if year < 1971 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    let micros = digits(15..21).unwrap_or(0);
    let offset = match (t.get(21..22), digits(22..25)) {
        (Some("-"), Some(m)) => -m,
        (Some("+"), Some(m)) => m,
        _ => 0,
    };
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset * 60;
    seconds * 1000 + micros / 1000
}

/// A CIM datetime property as local ISO time; `None` when it has none.
pub fn local_time(row: &Row, name: &str) -> Option<String> {
    let ms = cim_time_ms(&text(row, name));
    (ms > 0).then(|| local_iso_ms(ms)).flatten()
}

/// Connects to a WMI namespace as the current user (COM must be initialized on this thread).
pub(crate) fn connect(namespace: &str) -> Result<IWbemServices, SysError> {
    // SAFETY: creates the in-process WMI locator; released when dropped.
    let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| SysError::from_windows(&tr!("WMI is not available"), &e))?;
    // SAFETY: plain call on a valid interface; the BSTRs outlive it. Empty user and password
    // connect as the current user.
    let services = unsafe {
        locator.ConnectServer(
            &BSTR::from(namespace),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        )
    }
    .map_err(|e| SysError::from_windows(&tr!("could not open {0}", namespace), &e))?;
    // SAFETY: sets the proxy's security on a valid interface (RPC_C_AUTHN_WINNT = 10,
    // RPC_C_AUTHZ_NONE = 0); a failure leaves the defaults, which work for local reads.
    let _ = unsafe {
        CoSetProxyBlanket(
            &services,
            10,
            0,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    };
    Ok(services)
}

/// `SELECT props FROM class` (`class` may end with a `WHERE` clause), at most `max` rows. Fails when
/// the class has no property of one of those names.
pub(crate) fn query(services: &IWbemServices, class: &str, props: &[&str], max: usize) -> Result<Vec<Row>, SysError> {
    select(services, class, &props.join(", "), props, max)
}

/// [`query`] for properties that not every version, or not every subclass, has: the missing ones
/// are null.
pub(crate) fn query_any(
    services: &IWbemServices,
    class: &str,
    props: &[&str],
    max: usize,
) -> Result<Vec<Row>, SysError> {
    select(services, class, "*", props, max)
}

fn select(
    services: &IWbemServices,
    class: &str,
    columns: &str,
    props: &[&str],
    max: usize,
) -> Result<Vec<Row>, SysError> {
    let wql = format!("SELECT {columns} FROM {class}");
    // SAFETY: plain call on a valid interface; the BSTRs outlive it.
    let rows: IEnumWbemClassObject = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(wql.as_str()),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|e| SysError::from_windows(&tr!("could not read {0}", class), &e))?;
    let mut out = Vec::new();
    while out.len() < max {
        let mut objects: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0u32;
        // SAFETY: one slot to fill and a valid counter.
        let hr = unsafe { rows.Next(STEP_MS, &mut objects, &mut returned) };
        if hr.is_err() && returned == 0 {
            if out.is_empty() {
                return Err(SysError::new(tr!("could not read {0}", class), hr.0));
            }
            break;
        }
        let Some(object) = objects[0].take().filter(|_| returned > 0) else {
            break;
        };
        let mut row = Row::new();
        for name in props {
            row.insert((*name).to_string(), property(&object, name));
        }
        out.push(row);
    }
    Ok(out)
}

/// CIM type of unsigned 32-bit integers, which WMI hands over as VT_I4.
const CIM_UINT32: i32 = 19;

fn property(object: &IWbemClassObject, name: &str) -> Val {
    let mut value = VARIANT::default();
    let mut cim_type = 0i32;
    // SAFETY: valid interface and out pointers; the VARIANT is cleared below.
    let got = unsafe { object.Get(&HSTRING::from(name), 0, &mut value, Some(&mut cim_type), None) };
    if got.is_err() {
        return Val::Null;
    }
    // SAFETY: the VARIANT was just filled by WMI; its tag says which member is active.
    let result = unsafe { convert(&value, cim_type) };
    // SAFETY: releases what the VARIANT owns (BSTR, SAFEARRAY).
    let _ = unsafe { VariantClear(&mut value) };
    result
}

/// # Safety
/// `value` must be a VARIANT filled by WMI, whose tag matches its active member.
unsafe fn convert(value: &VARIANT, cim_type: i32) -> Val {
    // SAFETY: reading the tag and the member it names (caller's contract).
    unsafe {
        let inner = &*value.Anonymous.Anonymous;
        let data = &inner.Anonymous;
        match inner.vt {
            VT_BOOL => Val::Bool(data.boolVal.0 != 0),
            VT_BSTR => Val::Text(data.bstrVal.to_string()),
            VT_I4 | VT_INT if cim_type == CIM_UINT32 => Val::Int(i64::from(data.lVal as u32)),
            VT_I4 | VT_INT => Val::Int(i64::from(data.lVal)),
            VT_UI4 | VT_UINT => Val::Int(i64::from(data.ulVal)),
            VT_UI1 => Val::Int(i64::from(data.bVal)),
            VT_I1 => Val::Int(i64::from(data.cVal)),
            VT_I2 => Val::Int(i64::from(data.iVal)),
            VT_UI2 => Val::Int(i64::from(data.uiVal)),
            VT_I8 => Val::Int(data.llVal),
            VT_UI8 => Val::Int(i64::try_from(data.ullVal).unwrap_or(i64::MAX)),
            vt if vt.0 == (VT_ARRAY.0 | VT_BSTR.0) => Val::List(strings(data.parray)),
            // Arrays of integers (Win32_DeviceGuard's service lists) as their decimal text.
            vt if vt.0 == (VT_ARRAY.0 | VT_I4.0) || vt.0 == (VT_ARRAY.0 | VT_UI4.0) => {
                Val::List(integers::<i32>(data.parray))
            }
            vt if vt.0 == (VT_ARRAY.0 | VT_UI1.0) => Val::List(integers::<u8>(data.parray)),
            _ => Val::Null,
        }
    }
}

/// The strings of a one-dimensional SAFEARRAY of BSTR.
fn strings(array: *mut SAFEARRAY) -> Vec<String> {
    if array.is_null() {
        return Vec::new();
    }
    // SAFETY: a valid one-dimensional array owned by the VARIANT being read.
    let (Ok(low), Ok(high)) = (unsafe { SafeArrayGetLBound(array, 1) }, unsafe {
        SafeArrayGetUBound(array, 1)
    }) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for index in low..=high.min(low.saturating_add(4096)) {
        let mut item = BSTR::new();
        // SAFETY: the index is within the bounds; the element is copied into `item`, which frees it.
        if unsafe { SafeArrayGetElement(array, &index, (&raw mut item).cast()) }.is_ok() {
            out.push(item.to_string());
        }
    }
    out
}

/// The values of a one-dimensional SAFEARRAY of integers of type `T`, as decimal text.
fn integers<T: Default + ToString>(array: *mut SAFEARRAY) -> Vec<String> {
    if array.is_null() {
        return Vec::new();
    }
    // SAFETY: a valid one-dimensional array owned by the VARIANT being read.
    let (Ok(low), Ok(high)) = (unsafe { SafeArrayGetLBound(array, 1) }, unsafe {
        SafeArrayGetUBound(array, 1)
    }) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for index in low..=high.min(low.saturating_add(4096)) {
        let mut item = T::default();
        // SAFETY: the index is within the bounds; the array's elements are `T`s (its type tag says so),
        // and one is copied into `item`.
        if unsafe { SafeArrayGetElement(array, &index, (&raw mut item).cast()) }.is_ok() {
            out.push(item.to_string());
        }
    }
    out
}
