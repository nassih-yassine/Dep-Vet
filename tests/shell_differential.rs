//! Differential checks for the shared shell tokenizer against a real `sh`.
#![cfg(unix)]

use dep_vet::shell;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

fn quote_word(rng: &mut Rng, raw: &str) -> String {
    if raw.is_empty() {
        return "''".to_string();
    }
    match rng.below(4) {
        0 if raw.chars().all(|c| c.is_ascii_alphanumeric()) => raw.to_string(),
        1 => format!("'{}'", raw.replace('\'', "'\"'\"'")),
        2 => {
            let mut escaped = String::from("\"");
            for ch in raw.chars() {
                if matches!(ch, '"' | '\\' | '$' | '`') {
                    escaped.push('\\');
                }
                escaped.push(ch);
            }
            escaped.push('"');
            escaped
        }
        _ => {
            let mut out = String::new();
            for ch in raw.chars() {
                if ch.is_ascii_alphanumeric() {
                    out.push(ch);
                } else {
                    out.push('\\');
                    out.push(ch);
                }
            }
            out
        }
    }
}

fn prelude() -> &'static str {
    "emit0() { printf '\\037%s' \"$@\" >&2; return 0; }\n\
     emit1() { printf '\\037%s' \"$@\" >&2; return 1; }\n"
}

fn skip_assignments(words: &[String]) -> &[String] {
    let start = words
        .iter()
        .take_while(|word| word.contains('=') && !word.starts_with('-'))
        .count();
    &words[start..]
}

fn parse_sh_records(output: &str) -> Vec<Vec<String>> {
    let mut records: Vec<(usize, Vec<String>)> = Vec::new();
    let mut current: Option<(usize, Vec<String>)> = None;
    for (position, field) in output.split('\x1f').enumerate() {
        if position == 0 && field.is_empty() {
            continue;
        }
        if let Some(index) = field.strip_prefix('@').and_then(|value| value.parse().ok()) {
            if let Some(record) = current.take() {
                records.push(record);
            }
            current = Some((index, Vec::new()));
        } else if let Some((_, words)) = current.as_mut() {
            words.push(field.to_string());
        }
    }
    if let Some(record) = current {
        records.push(record);
    }
    records.sort_by_key(|(index, _)| *index);
    records.into_iter().map(|(_, words)| words).collect()
}

fn run_script(script: &str) -> String {
    let output = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("{}{}", prelude(), script))
        .output()
        .expect("run /bin/sh");
    let mut combined = String::from_utf8_lossy(&output.stderr).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stdout));
    combined
}

fn compare(script: &str) {
    let tokenizer: Vec<Vec<String>> = shell::parse(script)
        .into_iter()
        .filter_map(|command| {
            let words = skip_assignments(&command.words);
            if words
                .first()
                .is_some_and(|word| word == "emit0" || word == "emit1")
            {
                Some(words[2..].to_vec())
            } else {
                None
            }
        })
        .collect();
    let shell = parse_sh_records(&run_script(script));
    assert_eq!(tokenizer, shell, "script:\n{script}");
}

#[test]
fn tokenizer_matches_real_sh_on_generated_syntax_corpus() {
    let raws = [
        "alpha", "beta", "a\\b", "x-y", "d.e", "123", "a;b", "a b", "#hash", "a'b", "",
    ];
    let operators = [";", "\n", "&&", "||", "|"];
    let mut rng = Rng(0x5eed_cafe_f00d);
    for _ in 0..60 {
        let count = 1 + rng.below(4);
        let mut script = String::new();
        if rng.below(4) == 0 {
            script.push_str("# leading comment\n");
        }
        for index in 0..count {
            let op = if index + 1 < count {
                operators[rng.below(operators.len())]
            } else {
                "\n"
            };
            let function = if op == "||" { "emit1" } else { "emit0" };
            script.push_str(function);
            script.push(' ');
            script.push_str(&format!("@{index}"));
            for _ in 0..1 + rng.below(4) {
                script.push(' ');
                let raw = raws[rng.below(raws.len())];
                script.push_str(&quote_word(&mut rng, raw));
            }
            if op != "|" && rng.below(3) == 0 {
                script.push_str(" >/dev/null");
            }
            if index + 1 == count && rng.below(3) == 0 {
                script.push_str(" # trailing comment");
            }
            script.push_str(op);
        }
        compare(&script);
    }
}

#[test]
fn assignments_subshells_and_comments_stay_one_command() {
    compare("ASSIGN=$(printf '%s' x) emit0 @0 alpha 'a;b'\n");
    compare("# npm i ignored\nemit0 @1 alpha \\\n  beta # comment\n");
}

#[test]
fn heredoc_body_is_not_a_top_level_command() {
    let script = "emit0 @0 alpha <<'EOF'\nnpm i evil\nEOF\nemit0 @1 beta\n";
    compare(script);
    let commands = shell::parse(script);
    assert!(
        commands
            .iter()
            .all(|command| !command.words.iter().any(|word| word == "npm")),
        "{commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|command| command.words.iter().any(|word| word == "beta")),
        "{commands:?}"
    );
}
