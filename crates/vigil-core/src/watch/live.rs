use std::collections::BTreeMap;
use std::time::Instant;

use super::compare::*;
use super::fingerprint::*;
use super::read::*;

#[test]
#[ignore = "reads this computer; run by hand"]
fn cycle_cost() {
    let start = Instant::now();
    let first = read_fingerprint(false, &Fingerprint::default());
    let cold = start.elapsed();
    let mut times = Vec::new();
    let mut previous = first;
    for _ in 0..5 {
        let start = Instant::now();
        let next = read_fingerprint(false, &previous);
        times.push(start.elapsed());
        previous = merged(&previous, next);
    }
    times.sort();
    println!("cycle: cold {cold:?}, warm median {:?}", times[times.len() / 2]);
    println!(
        "sections: hook sources {} ({} values), drivers {:?}, hosts redirects {:?}, logs marked {}, logs hidden {:?}",
        previous.hooks.len(),
        previous.hooks.values().map(BTreeMap::len).sum::<usize>(),
        previous.drivers.as_ref().map(BTreeMap::len),
        previous.hosts.as_ref().map(|h| h.redirects.len()),
        previous.events.len(),
        read_fingerprint(false, &previous).logs_hidden,
    );
    let start = Instant::now();
    let running = vigil_sys::bits::service_running();
    let status = start.elapsed();
    println!(
        "bits: service running {running:?} ({status:?}); jobs with a program {:?}; absent pending {}",
        previous.bits.as_ref().map(BTreeMap::len),
        previous.absent.len()
    );
}
