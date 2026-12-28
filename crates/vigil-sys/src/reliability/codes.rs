//! What the codes mean: stop errors, exceptions and graphics drivers.

/// Common stop codes: (code, name, family). Families: "memory", "graphics", "hardware", "storage",
/// "driver", "system" and "manual" (started on purpose).
const STOP_CODES: &[(u32, &str, &str)] = &[
    (0x0A, "IRQL_NOT_LESS_OR_EQUAL", "driver"),
    (0x19, "BAD_POOL_HEADER", "driver"),
    (0x1A, "MEMORY_MANAGEMENT", "memory"),
    (0x1E, "KMODE_EXCEPTION_NOT_HANDLED", "driver"),
    (0x24, "NTFS_FILE_SYSTEM", "storage"),
    (0x3B, "SYSTEM_SERVICE_EXCEPTION", "driver"),
    (0x4E, "PFN_LIST_CORRUPT", "memory"),
    (0x50, "PAGE_FAULT_IN_NONPAGED_AREA", "memory"),
    (0x77, "KERNEL_STACK_INPAGE_ERROR", "storage"),
    (0x7A, "KERNEL_DATA_INPAGE_ERROR", "storage"),
    (0x7B, "INACCESSIBLE_BOOT_DEVICE", "storage"),
    (0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "driver"),
    (0x7F, "UNEXPECTED_KERNEL_MODE_TRAP", "driver"),
    (0x8E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED", "driver"),
    (0x9F, "DRIVER_POWER_STATE_FAILURE", "driver"),
    (0xA0, "INTERNAL_POWER_ERROR", "driver"),
    (0xC2, "BAD_POOL_CALLER", "driver"),
    (0xC4, "DRIVER_VERIFIER_DETECTED_VIOLATION", "driver"),
    (0xC5, "DRIVER_CORRUPTED_EXPOOL", "driver"),
    (0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "driver"),
    (0xD5, "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", "driver"),
    (0xE2, "MANUALLY_INITIATED_CRASH", "manual"),
    (0xED, "UNMOUNTABLE_BOOT_VOLUME", "storage"),
    (0xEF, "CRITICAL_PROCESS_DIED", "system"),
    (0xF4, "CRITICAL_OBJECT_TERMINATION", "system"),
    (0xFC, "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "driver"),
    (0x101, "CLOCK_WATCHDOG_TIMEOUT", "hardware"),
    (0x109, "CRITICAL_STRUCTURE_CORRUPTION", "system"),
    (0x10E, "VIDEO_MEMORY_MANAGEMENT_INTERNAL", "graphics"),
    (0x116, "VIDEO_TDR_FAILURE", "graphics"),
    (0x117, "VIDEO_TDR_TIMEOUT_DETECTED", "graphics"),
    (0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", "graphics"),
    (0x124, "WHEA_UNCORRECTABLE_ERROR", "hardware"),
    (0x12B, "FAULTY_HARDWARE_CORRUPTED_PAGE", "memory"),
    (0x133, "DPC_WATCHDOG_VIOLATION", "driver"),
    (0x139, "KERNEL_SECURITY_CHECK_FAILURE", "driver"),
    (0x13A, "KERNEL_MODE_HEAP_CORRUPTION", "driver"),
    (0x144, "BUGCODE_USB3_DRIVER", "driver"),
    (0x154, "UNEXPECTED_STORE_EXCEPTION", "storage"),
    (0x1C7, "STORE_DATA_STRUCTURE_CORRUPTION", "memory"),
    (0x1C8, "MANUALLY_INITIATED_POWER_BUTTON_HOLD", "manual"),
    (0xDEAD_DEAD, "MANUALLY_INITIATED_CRASH1", "manual"),
];

/// The name and family of a stop code ("" for both when it is not in the table). The `0x1000xxxx`
/// variants (the same stop with extra flags) share the name of the base code.
pub fn stop_code(code: u32) -> (&'static str, &'static str) {
    let lookup = |value: u32| STOP_CODES.iter().find(|(c, _, _)| *c == value);
    lookup(code)
        .or_else(|| {
            (code & 0xF000_0000 == 0x1000_0000)
                .then(|| lookup(code & 0x0FFF_FFFF))
                .flatten()
        })
        .map_or(("", ""), |(_, name, family)| (*name, *family))
}

/// Common exception codes of application crashes.
const EXCEPTIONS: &[(u32, &str)] = &[
    (0x4000_0015, "FATAL_APP_EXIT"),
    (0x8000_0003, "BREAKPOINT"),
    (0xC000_0005, "ACCESS_VIOLATION"),
    (0xC000_0006, "IN_PAGE_ERROR"),
    (0xC000_001D, "ILLEGAL_INSTRUCTION"),
    (0xC000_0025, "NONCONTINUABLE_EXCEPTION"),
    (0xC000_0094, "INTEGER_DIVIDE_BY_ZERO"),
    (0xC000_0096, "PRIVILEGED_INSTRUCTION"),
    (0xC000_00FD, "STACK_OVERFLOW"),
    (0xC000_0142, "DLL_INIT_FAILED"),
    (0xC000_0194, "POSSIBLE_DEADLOCK"),
    (0xC000_0374, "HEAP_CORRUPTION"),
    (0xC000_0409, "STACK_BUFFER_OVERRUN"),
    (0xC000_041D, "FATAL_USER_CALLBACK_EXCEPTION"),
    (0xC000_0420, "ASSERTION_FAILURE"),
    (0xC000_0602, "FAIL_FAST_EXCEPTION"),
    (0xC06D_007E, "MODULE_NOT_FOUND"),
    (0xC06D_007F, "PROCEDURE_NOT_FOUND"),
    (0xE043_4352, "CLR_EXCEPTION"),
    (0xE06D_7363, "CPP_EXCEPTION"),
];

pub fn exception_name(code: u32) -> &'static str {
    EXCEPTIONS.iter().find(|(c, _)| *c == code).map_or("", |(_, name)| name)
}

/// Graphics driver modules (lower case, prefixes): crashes in them point to the display driver.
const GPU_MODULES: [&str; 22] = [
    "nvlddmkm",
    "nvwgf2um",
    "nvoglv",
    "nvd3dum",
    "nvcuda",
    "nvapi",
    "nvgpucomp",
    "amdkmdag",
    "atikmpag",
    "atikmdag",
    "atidxx",
    "amdxx",
    "atiumd",
    "aticfx",
    "amdvlk",
    "amdihk",
    "igdkmd",
    "igd10iumd",
    "igd12umd",
    "igdumdim",
    "igc64",
    "ig9icd",
];

pub fn is_gpu_module(module: &str) -> bool {
    let lower = module.to_ascii_lowercase();
    GPU_MODULES.iter().any(|m| lower.starts_with(m))
}

/// Modules every crash passes through: naming them as "the cause" would mislead.
pub(super) fn generic_module(module: &str) -> bool {
    let lower = module.to_ascii_lowercase();
    lower.is_empty()
        || lower == "unknown"
        || lower.starts_with("stackhash")
        || [
            "ntdll.dll",
            "kernelbase.dll",
            "kernel32.dll",
            "ucrtbase.dll",
            "msvcrt.dll",
            "combase.dll",
            "user32.dll",
            "win32u.dll",
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
            "coreclr.dll",
            "clr.dll",
            "kernel.appcore.dll",
            "rpcrt4.dll",
        ]
        .contains(&lower.as_str())
}

/// `0x0000009f`, `9f`, `159` (decimal, as Kernel-Power writes it) to a number.
pub(super) fn parse_code(text: &str, decimal: bool) -> Option<u32> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().map(|v| v as u32);
    }
    if decimal {
        text.parse::<u64>().ok().map(|v| v as u32)
    } else {
        u64::from_str_radix(text, 16).ok().map(|v| v as u32)
    }
}

pub(super) fn hex8(code: u32) -> String {
    format!("0x{code:08X}")
}
