//! Which rights matter, and to whom.

/// The groups every standard user's token holds: Everyone, Authenticated Users, Users, INTERACTIVE.
pub const STANDARD_USERS: [&str; 4] = ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4"];

pub(super) const READ_CONTROL: u32 = 0x0002_0000;

pub(super) const WRITE_DAC: u32 = 0x0004_0000;

pub(super) const WRITE_OWNER: u32 = 0x0008_0000;

pub(super) const GENERIC_ALL: u32 = 0x1000_0000;

const GENERIC_EXECUTE: u32 = 0x2000_0000;

const GENERIC_WRITE: u32 = 0x4000_0000;

const GENERIC_READ: u32 = 0x8000_0000;

/// Files: write data (folders: add a file).
pub(super) const FILE_WRITE_DATA: u32 = 0x0002;

/// Files: append data (folders: add a subfolder).
const FILE_APPEND_DATA: u32 = 0x0004;

/// Folders: delete any file inside, whatever its own permissions.
pub(super) const FILE_DELETE_CHILD: u32 = 0x0040;

const KEY_SET_VALUE: u32 = 0x0002;

const KEY_CREATE_SUB_KEY: u32 = 0x0004;

const SERVICE_QUERY_CONFIG: u32 = 0x0001;

pub(super) const SERVICE_CHANGE_CONFIG: u32 = 0x0002;

const SERVICE_QUERY_STATUS_RIGHT: u32 = 0x0004;

pub(super) const INHERIT_ONLY_ACE: u8 = 0x08;

/// What a security descriptor protects: the generic rights map differently for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    File,
    Folder,
    Key,
    Service,
}

impl Object {
    /// GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE and GENERIC_ALL, as Windows maps them.
    fn generic(self) -> [u32; 4] {
        match self {
            Object::File | Object::Folder => [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF],
            Object::Key => [0x0002_0019, 0x0002_0006, 0x0002_0019, 0x000F_003F],
            Object::Service => [0x0002_008D, 0x0002_0002, 0x0002_0170, 0x000F_01FF],
        }
    }

    /// The rights that let a standard user take over what runs.
    pub fn risky(self) -> u32 {
        match self {
            // Overwrite the program, or replace its permissions or owner. Deleting it alone is
            // not enough: putting a new file there needs the folder.
            Object::File => FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER,
            // Put a file next to the program (a DLL it loads, or a new copy after deleting the
            // old one) or take the folder over.
            Object::Folder => FILE_WRITE_DATA | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER,
            // Change ImagePath, ServiceDll or the account, or add a Parameters/Performance subkey.
            Object::Key => KEY_SET_VALUE | KEY_CREATE_SUB_KEY | WRITE_DAC | WRITE_OWNER,
            // Point the service at another program.
            Object::Service => SERVICE_CHANGE_CONFIG | WRITE_DAC | WRITE_OWNER,
        }
    }
}

/// One access control entry, as far as this module needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub allow: bool,
    /// The SID in string form ("S-1-5-32-545").
    pub sid: String,
    pub mask: u32,
    /// Applies only to objects created inside (folders, keys), not to this object.
    pub inherit_only: bool,
}

/// A discretionary ACL. `Null` means no DACL at all: everyone has full access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dacl {
    Null,
    Aces(Vec<Ace>),
}

/// A mask with its generic rights replaced by the specific rights they stand for.
pub fn map_generic(mask: u32, object: Object) -> u32 {
    let [read, write, execute, all] = object.generic();
    let mut out = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if mask & GENERIC_READ != 0 {
        out |= read;
    }
    if mask & GENERIC_WRITE != 0 {
        out |= write;
    }
    if mask & GENERIC_EXECUTE != 0 {
        out |= execute;
    }
    if mask & GENERIC_ALL != 0 {
        out |= all;
    }
    out
}

/// The rights a token holding `sids` gets from `dacl`, walked in order like Windows' access check:
/// a right denied before it is granted stays denied. The owner's implicit rights are left out.
pub fn granted(dacl: &Dacl, sids: &[&str], object: Object) -> u32 {
    let aces = match dacl {
        Dacl::Null => return object.generic()[3],
        Dacl::Aces(aces) => aces,
    };
    let (mut allowed, mut denied) = (0u32, 0u32);
    for ace in aces.iter().filter(|a| !a.inherit_only) {
        if !sids.iter().any(|s| s.eq_ignore_ascii_case(&ace.sid)) {
            continue;
        }
        let bits = map_generic(ace.mask, object);
        if ace.allow {
            allowed |= bits & !denied;
        } else {
            denied |= bits & !allowed;
        }
    }
    allowed
}

/// The risky rights standard users hold on an object.
pub fn risky_rights(dacl: &Dacl, object: Object) -> u32 {
    granted(dacl, &STANDARD_USERS, object) & object.risky()
}

/// Readable names of the risky rights in a mask (stable keys, translated by the scan).
pub fn right_names(mask: u32, object: Object) -> Vec<&'static str> {
    let mut out = Vec::new();
    let named: &[(u32, &'static str)] = match object {
        Object::File => &[(FILE_WRITE_DATA, "write"), (FILE_APPEND_DATA, "append")],
        Object::Folder => &[(FILE_WRITE_DATA, "add_file"), (FILE_DELETE_CHILD, "delete_child")],
        Object::Key => &[(KEY_SET_VALUE, "set_value"), (KEY_CREATE_SUB_KEY, "create_subkey")],
        Object::Service => &[(SERVICE_CHANGE_CONFIG, "change_config")],
    };
    for (bit, name) in named {
        if mask & bit != 0 {
            out.push(*name);
        }
    }
    if mask & WRITE_DAC != 0 {
        out.push("change_permissions");
    }
    if mask & WRITE_OWNER != 0 {
        out.push("take_ownership");
    }
    out
}

/// Whether a service's DACL denies reading it (its status, configuration or permissions) to
/// Everyone, Administrators, SYSTEM or interactive users: the way to hide a service from `sc
/// query`, Services and every tool that lists them.
pub fn denies_query(dacl: &Dacl) -> bool {
    const WHO: [&str; 6] = [
        "S-1-1-0",
        "S-1-5-32-544",
        "S-1-5-18",
        "S-1-5-4",
        "S-1-5-11",
        "S-1-5-32-545",
    ];
    let Dacl::Aces(aces) = dacl else { return false };
    aces.iter().any(|a| {
        !a.allow
            && !a.inherit_only
            && WHO.iter().any(|w| w.eq_ignore_ascii_case(&a.sid))
            && map_generic(a.mask, Object::Service) & (SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS_RIGHT | READ_CONTROL)
                != 0
    })
}
