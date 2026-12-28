use std::path::Path;

use super::drivers::*;
use super::hashes::*;
use super::policy::*;

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
    out.extend(std::iter::repeat_n(0u8, (4 - bytes.len() % 4) % 4));
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A synthetic SIPolicy with the layout of the real one: a SHA-1 and a SHA-256 deny rule, a
/// deny-by-name rule for every version, one for some versions, an allow rule and a file
/// attribute.
fn synthetic(sha1: [u8; 20], sha256: [u8; 32]) -> Vec<u8> {
    let mut p = Vec::new();
    put_u32(&mut p, 11); // format
    p.extend_from_slice(&[0x11; 32]); // GUIDs
    put_u32(&mut p, 0x8088_0000); // options
    put_u32(&mut p, 0); // EKUs
    put_u32(&mut p, 6); // file rules
    put_u32(&mut p, 2); // signers
    put_u32(&mut p, 2); // scenarios
    for part in [4u16, 3, 2, 1] {
        p.extend_from_slice(&part.to_le_bytes()); // version 1.2.3.4
    }
    put_u32(&mut p, 64);
    let mut rule = |kind: u32, name: &str, hash: &[u8], version: [u8; 8]| {
        put_u32(&mut p, kind);
        put_padded(&mut p, &utf16(name));
        put_u32(&mut p, 0);
        p.extend_from_slice(&version);
        put_padded(&mut p, hash);
    };
    let every = [0xff; 8];
    rule(0, "", &sha1, every);
    rule(0, "", &sha256, every);
    rule(0, "Contoso.sys", &[], every);
    // Version 3.2.1.0: some versions only.
    rule(0, "Tailspin.sys", &[], [0, 0, 1, 0, 2, 0, 3, 0]);
    rule(1, "*", &[], every);
    rule(2, "fabrikam.sys", &[], every);
    p
}

#[test]
fn a_synthetic_policy_is_parsed() {
    let rules = parse_policy(&synthetic([1; 20], [2; 32])).expect("parsed");
    assert_eq!(rules.format, 11);
    assert_eq!(rules.version, "1.2.3.4");
    assert_eq!(rules.file_rules, 6);
    assert_eq!(rules.hash_rules, 2);
    assert_eq!(rules.name_rules, 1);
    assert_eq!(rules.versioned_name_rules, 1);
    assert_eq!(rules.attribute_rules, 1);
    assert_eq!(rules.signer_rules, 2);
    let by_sha256 = AuthHashes {
        sha1: [9; 20],
        sha256: [2; 32],
    };
    assert_eq!(rules.check(&by_sha256, None), Some(Hit::Hash));
    let by_sha1 = AuthHashes {
        sha1: [1; 20],
        sha256: [9; 32],
    };
    assert_eq!(rules.check(&by_sha1, None), Some(Hit::Hash));
    let other = AuthHashes {
        sha1: [9; 20],
        sha256: [9; 32],
    };
    assert_eq!(rules.check(&other, Some("CONTOSO.SYS")), Some(Hit::Name));
    assert_eq!(
        rules.check(&other, Some("fabrikam.sys")),
        None,
        "attribute rules are not checked"
    );
    assert_eq!(
        rules.check(&other, Some("Tailspin.sys")),
        None,
        "a name rule for some versions only never accuses a driver"
    );
    assert_eq!(rules.check(&other, None), None);
}

#[test]
fn broken_policies_are_refused() {
    let good = synthetic([1; 20], [2; 32]);
    assert!(parse_policy(&good[..good.len() - 3]).is_none(), "truncated");
    assert!(parse_policy(&[]).is_none());
    let mut bad_format = good.clone();
    bad_format[..4].copy_from_slice(&999u32.to_le_bytes());
    assert!(parse_policy(&bad_format).is_none());
    let mut huge = good.clone();
    huge[44..48].copy_from_slice(&u32::MAX.to_le_bytes()); // file rule count
    assert!(parse_policy(&huge).is_none());
    let mut odd_hash = good;
    // The first rule's hash length (after kind, name length, reserved and version).
    let at = 68 + 4 + 4 + 4 + 8;
    odd_hash[at..at + 4].copy_from_slice(&7u32.to_le_bytes());
    assert!(parse_policy(&odd_hash).is_none());
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let len = (content.len() as u32).to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&len[skip..]);
    }
    out.extend_from_slice(content);
    out
}

#[test]
fn the_content_of_a_signed_message_is_found() {
    let policy = synthetic([1; 20], [2; 32]);
    let econtent = [der(0x06, &[0x2b, 0x06, 0x01]), der(0xa0, &der(0x04, &policy))].concat();
    let signed = [
        der(0x02, &[1]),
        der(0x31, &der(0x30, &[])),
        der(0x30, &econtent),
        der(0x31, &[]),
    ]
    .concat();
    let message = der(
        0x30,
        &[der(0x06, &SIGNED_DATA), der(0xa0, &der(0x30, &signed))].concat(),
    );
    assert_eq!(pkcs7_content(&message), Some(policy.as_slice()));
    assert!(pkcs7_content(&message[..message.len() - 1]).is_none(), "truncated");
    let mut wrong_oid = message.clone();
    let at = wrong_oid.iter().position(|b| *b == 0x2a).expect("oid");
    wrong_oid[at] = 0x2b;
    assert!(pkcs7_content(&wrong_oid).is_none());
    // The signature check refuses a message nobody signed.
    assert_eq!(signature(&message).state, "invalid");
}

/// A minimal PE32+ image with a certificate table at the end.
fn pe(with_certificate: bool) -> Vec<u8> {
    let mut image = vec![0u8; 0x400];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    let optional = 0x80 + 24;
    image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes()); // directories
    for (i, b) in image.iter_mut().enumerate().skip(0x300) {
        *b = (i % 251) as u8;
    }
    if with_certificate {
        let security = optional + 112 + 4 * 8;
        image[security..security + 4].copy_from_slice(&0x400u32.to_le_bytes());
        image[security + 4..security + 8].copy_from_slice(&16u32.to_le_bytes());
        image.extend_from_slice(&[0xee; 16]);
    }
    image
}

#[test]
fn authenticode_skips_the_checksum_and_the_signature() {
    let signed = pe(true);
    let base = authenticode(&signed).expect("hashed");
    // The checksum field does not count.
    let mut other_checksum = signed.clone();
    other_checksum[0x80 + 24 + 64] ^= 0xff;
    assert_eq!(authenticode(&other_checksum), Some(base));
    // Neither does the certificate table.
    let mut other_certificate = signed.clone();
    let last = other_certificate.len() - 1;
    other_certificate[last] ^= 0xff;
    assert_eq!(authenticode(&other_certificate), Some(base));
    // The code does.
    let mut other_code = signed;
    other_code[0x350] ^= 0xff;
    assert_ne!(authenticode(&other_code), Some(base));
    // Unsigned images hash to their end; anything else is not a PE file.
    assert!(authenticode(&pe(false)).is_some());
    assert!(authenticode(b"not a program").is_none());
    assert!(authenticode(&pe(true)[..0x90]).is_none());
}

const BLOCKED: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-CodeIntegrity"/><EventID>3077</EventID><Level>2</Level><TimeCreated SystemTime="2026-11-20T10:00:00.0000000Z"/><EventRecordID>42</EventRecordID><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel></System><EventData><Data Name="File Name">\Device\HarddiskVolume3\Users\jdoe\Downloads\contoso\RTCore64.sys</Data><Data Name="Process Name">System</Data><Data Name="PolicyName">Microsoft Windows Driver Policy</Data></EventData></Event>"#;

#[test]
fn blocked_driver_events_are_read() {
    let event = blocked_event(BLOCKED).expect("a driver event");
    assert_eq!(event.event_id, 3077);
    assert!(event.file.ends_with("RTCore64.sys"));
    assert_eq!(event.process, "System");
    assert_eq!(event.policy, "Microsoft Windows Driver Policy");
    assert!(!event.audit);
    let audit = BLOCKED.replace("<EventID>3077", "<EventID>3076");
    assert!(blocked_event(&audit).expect("audit").audit);
    // Events about other files (a DLL checked by a policy) are left out.
    let dll = BLOCKED.replace("RTCore64.sys", "contoso.dll");
    assert!(blocked_event(&dll).is_none());
}

/// Reads the real policy and checks the drivers on this computer; prints counts only.
#[test]
#[ignore = "reads this computer's code integrity policy and drivers"]
fn live_counts() {
    let started = std::time::Instant::now();
    let report = scan(30);
    if let Some(info) = &report.policy {
        println!(
            "policy format {} version {} signature {} (signer {}, root {}, reason {:?}), used {}: {} file rules ({} hash, {} name for every version, {} name for some versions, {} attribute), {} signers",
            info.format,
            info.version,
            info.signature.state,
            info.signature.signer,
            info.signature.root,
            info.signature.reason,
            info.used,
            info.file_rules,
            info.hash_rules,
            info.name_rules,
            info.versioned_name_rules,
            info.attribute_rules,
            info.signer_rules
        );
    } else {
        println!("no policy: {}", report.policy_error);
    }
    println!(
        "drivers checked {}, unreadable {}, loaded list {}, matches {}, events {} (readable {}), {:?}",
        report.checked,
        report.unreadable,
        report.loaded_known,
        report.matches.len(),
        report.events.len(),
        report.events_readable,
        started.elapsed()
    );
}
#[test]
fn only_a_chain_to_a_microsoft_product_root_is_trusted() {
    let ekus = vec![WINDOWS_COMPONENT_EKU.to_string(), "1.3.6.1.5.5.7.3.3".to_string()];
    let root = "3B1EFD3A66EA28B16697394703A72CA340A05BD5";
    // Windows' own list: complete, Microsoft root, Microsoft signer; expired and offline
    // revocation are tolerated (the real file's certificate has expired).
    assert_eq!(judge_chain("Microsoft Windows", &ekus, root, 0), Ok(()));
    assert_eq!(judge_chain("Microsoft Windows", &ekus, root, 0x0100_0041), Ok(()));
    // A self-signed or unknown root: refused, whatever the signer is called.
    assert!(
        judge_chain(
            "Microsoft Windows",
            &ekus,
            "1111111111111111111111111111111111111111",
            0x20
        )
        .is_err()
    );
    assert!(
        judge_chain(
            "Microsoft Windows",
            &ekus,
            "1111111111111111111111111111111111111111",
            0
        )
        .is_err()
    );
    // A chain that stops short, or whose signatures do not verify.
    assert!(judge_chain("Microsoft Windows", &ekus, root, 0x0001_0000).is_err());
    assert!(judge_chain("Microsoft Windows", &ekus, root, 0x08).is_err());
    // Microsoft's development root is not a product root.
    assert!(
        judge_chain(
            "Microsoft Windows",
            &ekus,
            "F8DB7E1C16F1FFD4AAAD4AAD8DFF0F2445184AEB",
            0
        )
        .is_err()
    );
    // Not Microsoft's signer, or a certificate not meant for Windows components.
    assert!(judge_chain("Contoso Ltd", &ekus, root, 0).is_err());
    assert!(judge_chain("Microsoft Windows", &["1.3.6.1.5.5.7.3.1".to_string()], root, 0).is_err());
}

#[test]
fn a_policy_nobody_signed_is_described_but_never_used() {
    let policy = synthetic([1; 20], [2; 32]);
    let econtent = [der(0x06, &[0x2b, 0x06, 0x01]), der(0xa0, &der(0x04, &policy))].concat();
    let signed = [
        der(0x02, &[1]),
        der(0x31, &der(0x30, &[])),
        der(0x30, &econtent),
        der(0x31, &[]),
    ]
    .concat();
    let message = der(
        0x30,
        &[der(0x06, &SIGNED_DATA), der(0xa0, &der(0x30, &signed))].concat(),
    );
    let found = policy_from(&message, Path::new("driversipolicy.p7b"), 0).expect("described");
    assert_eq!(found.info.signature.state, "invalid");
    assert!(!found.info.used);
    assert!(found.trusted_rules().is_none(), "an unsigned list accuses nothing");
    assert_eq!(found.info.hash_rules, 2, "its counts are still told");
    // The same rules, once the signature is Microsoft's (the test seam), are checked.
    let mut trusted = found;
    trusted.info.used = true;
    let rules = trusted.trusted_rules().expect("used");
    let hashes = AuthHashes {
        sha1: [9; 20],
        sha256: [2; 32],
    };
    assert_eq!(rules.check(&hashes, None), Some(Hit::Hash));
}

#[test]
fn an_element_may_not_reach_past_its_parent() {
    // An OCTET STRING that claims more bytes than its parent SEQUENCE holds.
    let inner = [0x04, 0x05, 1, 2, 3, 4, 5];
    let mut message = der(0x30, &inner);
    message[1] = 3; // the SEQUENCE now ends inside the OCTET STRING
    assert!(child(&message, 2, 2 + 3, 0x04).is_none());
    assert!(child(&message, 2, message.len(), 0x04).is_some());
}

#[test]
fn a_file_is_hashed_in_pieces_like_in_memory() {
    let dir = std::env::temp_dir().join(format!("vigil-drvblock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    for (name, image) in [("signed.sys", pe(true)), ("plain.sys", pe(false))] {
        let path = dir.join(name);
        std::fs::write(&path, &image).expect("write");
        assert_eq!(file_hashes(&path.display().to_string()), authenticode(&image), "{name}");
    }
    // Bigger than one piece.
    let mut big = pe(false);
    big.extend((0..(CHUNK_BYTES * 2 + 123)).map(|i| (i % 253) as u8));
    let path = dir.join("big.sys");
    std::fs::write(&path, &big).expect("write");
    assert_eq!(file_hashes(&path.display().to_string()), authenticode(&big));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_watch_waits_for_the_background_hashing() {
    let dir = std::env::temp_dir().join(format!("vigil-drvblock-watch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let listed = dir.join("listed.sys");
    let other = dir.join("other.sys");
    let mut image = pe(true);
    std::fs::write(&listed, &image).expect("write");
    image[0x360] ^= 0xff;
    std::fs::write(&other, &image).expect("write");
    let listed_hashes = file_hashes(&listed.display().to_string()).expect("hashed");
    let mut rules = parse_policy(&synthetic([1; 20], [2; 32])).expect("rules");
    rules.sha256.insert(listed_hashes.sha256);
    let paths = vec![
        listed.display().to_string(),
        other.display().to_string(),
        dir.join("missing.sys").display().to_string(),
    ];
    // The first call only starts the background thread.
    let mut hits = watch_hits(&rules, &paths);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while hits.is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
        hits = watch_hits(&rules, &paths);
    }
    assert_eq!(hits, Some(vec![Some(Hit::Hash), None, None]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The blocklist file and every driver file are hashed or parsed while elevated: random and
/// mutated input (bit flips, cuts, length fields set to extremes) must never panic or stall.
#[test]
fn the_parsers_survive_any_bytes() {
    use vigil_testkit::fuzz::{Rng, check};
    let mut rng = Rng::new(10);
    let policy = synthetic([1; 20], [2; 32]);
    let econtent = [der(0x06, &[0x2b, 0x06, 0x01]), der(0xa0, &der(0x04, &policy))].concat();
    let signed = [
        der(0x02, &[1]),
        der(0x31, &der(0x30, &[])),
        der(0x30, &econtent),
        der(0x31, &[]),
    ]
    .concat();
    let message = der(
        0x30,
        &[der(0x06, &SIGNED_DATA), der(0xa0, &der(0x30, &signed))].concat(),
    );
    let image = pe(true);
    // The samples themselves parse, so their mutations reach deep into each parser.
    assert!(parse_policy(&policy).is_some() && pkcs7_content(&message).is_some());
    assert!(authenticode(&image).is_some());
    for case in 0..3_000 {
        let input = match case % 4 {
            0 => rng.bytes(2_048),
            1 => rng.mutate(&policy),
            2 => rng.mutate(&message),
            _ => rng.mutate(&image),
        };
        check("blocklist parsers", &input, || {
            let _ = parse_policy(&input);
            let _ = pkcs7_content(&input);
            let _ = authenticode(&input);
        });
    }
    // The signature check goes through CryptoAPI: fewer cases, still garbage and near-misses.
    for case in 0..150 {
        let input = if case % 2 == 0 {
            rng.bytes(512)
        } else {
            rng.mutate(&message)
        };
        check("blocklist signature", &input, || {
            let _ = verify(&input);
        });
    }
}
