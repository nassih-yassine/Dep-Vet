//! Measure the typosquat signal on the pinned corpus for one seed file.
//! Usage: seed_eval <ecosystem> <seed.txt> <malicious.tsv> <benign.tsv>

use std::collections::HashSet;

fn rows(path: &str) -> Vec<(String, String)> {
    let body = std::fs::read_to_string(path).expect("read tsv");
    body.lines()
        .filter(|line| {
            !line.is_empty() && !line.starts_with('#') && !line.starts_with("ecosystem\t")
        })
        .filter_map(|line| {
            let mut fields = line.split('\t');
            Some((fields.next()?.to_string(), fields.next()?.to_string()))
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: seed_eval <ecosystem> <seed.txt> <malicious.tsv> <benign.tsv>");
        std::process::exit(2);
    }
    let ecosystem = &args[1];
    let seed_text = std::fs::read_to_string(&args[2]).expect("read seed");
    let seed: Vec<&str> = seed_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let malicious: Vec<_> = rows(&args[3])
        .into_iter()
        .filter(|(eco, _)| eco == ecosystem)
        .collect();
    let benign: Vec<_> = rows(&args[4])
        .into_iter()
        .filter(|(eco, _)| eco == ecosystem)
        .collect();
    let mut seen = HashSet::new();
    let mut caught = 0;
    for (_, name) in &malicious {
        if !seen.insert(name) {
            continue;
        }
        if dep_vet::typosquat::closest(name, &seed, &[]).is_some() {
            caught += 1;
        }
    }
    let total_malicious = seen.len();
    seen.clear();
    let mut false_alarms = 0;
    for (_, name) in &benign {
        if !seen.insert(name) {
            continue;
        }
        if dep_vet::typosquat::closest(name, &seed, &[]).is_some() {
            false_alarms += 1;
        }
    }
    let total_benign = seen.len();
    println!(
        "{{\"seed\":{},\"malicious_caught\":{},\"malicious_total\":{},\"benign_flagged\":{},\"benign_total\":{}}}",
        seed.len(),
        caught,
        total_malicious,
        false_alarms,
        total_benign
    );
}
