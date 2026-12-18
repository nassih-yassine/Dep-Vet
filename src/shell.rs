//! One best-effort POSIX shell tokenizer shared by intent, hooks, and MCP
//! config scanning. Pure: no execution, expansion, or I/O.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Separator {
    Start,
    Semicolon,
    Newline,
    And,
    Or,
    Pipe,
    Background,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Trimmed source text of the simple command, quotes and escapes intact.
    pub source: String,
    pub words: Vec<String>,
    pub nested: Vec<Command>,
}

pub fn parse(input: &str) -> Vec<Command> {
    parse_depth(input, 0)
}

fn parse_depth(input: &str, depth: u8) -> Vec<Command> {
    split_commands(input)
        .into_iter()
        .map(|source| {
            let words = words(&source);
            let nested = if depth < 4 {
                subshell_bodies(&source)
                    .into_iter()
                    .flat_map(|body| parse_depth(&body, depth + 1))
                    .collect()
            } else {
                Vec::new()
            };
            Command {
                source,
                words,
                nested,
            }
        })
        .collect()
}

fn push_segment(out: &mut Vec<String>, current: &mut String) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    current.clear();
}

fn read_word(chars: &[char], index: &mut usize) -> String {
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while *index < chars.len() {
        let ch = chars[*index];
        if let Some(open) = quote {
            if open == '\'' {
                if ch == '\'' {
                    quote = None;
                } else {
                    word.push(ch);
                }
                *index += 1;
                continue;
            }
            if escaped {
                match ch {
                    '$' | '`' | '"' | '\\' => word.push(ch),
                    '\n' => {}
                    other => {
                        word.push('\\');
                        word.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            } else {
                word.push(ch);
            }
            *index += 1;
            continue;
        }
        if escaped {
            word.push(ch);
            escaped = false;
            *index += 1;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            *index += 1;
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '<' | '>' | '(' | ')') {
            break;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            *index += 1;
            continue;
        }
        word.push(ch);
        *index += 1;
    }
    word
}

fn split_commands(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut index = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    while index < chars.len() {
        let ch = chars[index];
        if let Some(open) = quote {
            current.push(ch);
            if open == '\'' {
                if ch == '\'' {
                    quote = None;
                }
            } else if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            index += 1;
            continue;
        }
        if escaped {
            if ch != '\n' {
                current.push(ch);
            }
            escaped = false;
            index += 1;
            continue;
        }
        if ch == '\\' {
            if chars.get(index + 1) == Some(&'\n') {
                index += 2;
                continue;
            }
            current.push(ch);
            escaped = true;
            index += 1;
            continue;
        }
        if paren_depth > 0 {
            match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '(' => {
                    paren_depth += 1;
                    current.push(ch);
                }
                ')' => {
                    paren_depth -= 1;
                    current.push(ch);
                }
                _ => current.push(ch),
            }
            index += 1;
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                current.push(ch);
                index += 1;
            }
            '`' => {
                current.push(ch);
                index += 1;
                while index < chars.len() {
                    let next = chars[index];
                    current.push(next);
                    index += 1;
                    if next == '\\' && index < chars.len() {
                        current.push(chars[index]);
                        index += 1;
                        continue;
                    }
                    if next == '`' {
                        break;
                    }
                }
            }
            '$' if chars.get(index + 1) == Some(&'(') => {
                current.push('$');
                current.push('(');
                index += 2;
                paren_depth = 1;
            }
            '(' => {
                current.push(ch);
                paren_depth = 1;
                index += 1;
            }
            '#' if current.is_empty()
                || current.chars().last().is_some_and(char::is_whitespace) =>
            {
                index += 1;
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            }
            ';' => {
                push_segment(&mut out, &mut current);
                index += 1;
            }
            '&' if chars.get(index + 1) == Some(&'&') => {
                push_segment(&mut out, &mut current);
                index += 2;
            }
            '&' => {
                push_segment(&mut out, &mut current);
                index += 1;
            }
            '|' => {
                push_segment(&mut out, &mut current);
                index += if chars.get(index + 1) == Some(&'|') {
                    2
                } else {
                    1
                };
            }
            '\n' => {
                push_segment(&mut out, &mut current);
                index += 1;
                for (delimiter, strip_tabs) in heredocs.drain(..) {
                    loop {
                        if index >= chars.len() {
                            break;
                        }
                        let mut line = String::new();
                        while index < chars.len() && chars[index] != '\n' {
                            line.push(chars[index]);
                            index += 1;
                        }
                        if index < chars.len() {
                            index += 1;
                        }
                        let candidate = if strip_tabs {
                            line.trim_start_matches('\t')
                        } else {
                            line.as_str()
                        };
                        if candidate == delimiter {
                            break;
                        }
                    }
                }
            }
            '<' | '>' => {
                let start = index;
                if ch == '<' && chars.get(index + 1) == Some(&'<') {
                    if chars.get(index + 2) == Some(&'<') {
                        index += 3;
                        while index < chars.len() && matches!(chars[index], ' ' | '\t') {
                            index += 1;
                        }
                        let _ = read_word(&chars, &mut index);
                        current.extend(chars[start..index].iter());
                        continue;
                    }
                    index += 2;
                    let strip_tabs = chars.get(index) == Some(&'-');
                    if strip_tabs {
                        index += 1;
                    }
                    while index < chars.len() && matches!(chars[index], ' ' | '\t') {
                        index += 1;
                    }
                    let had_delimiter = index < chars.len()
                        && !chars[index].is_whitespace()
                        && chars[index] != '\n';
                    let delimiter = read_word(&chars, &mut index);
                    if had_delimiter {
                        heredocs.push((delimiter, strip_tabs));
                    }
                    current.extend(chars[start..index].iter());
                    continue;
                }
                index += 1;
                while index < chars.len() && matches!(chars[index], '<' | '>' | '&') {
                    index += 1;
                }
                while index < chars.len() && chars[index].is_whitespace() {
                    index += 1;
                }
                let _ = read_word(&chars, &mut index);
                current.extend(chars[start..index].iter());
            }
            _ => {
                current.push(ch);
                index += 1;
            }
        }
    }
    push_segment(&mut out, &mut current);
    out
}

/// Split a command into shell words, removing quotes and escapes, dropping
/// redirection operators and their targets, and skipping comments/heredocs.
pub fn words(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut quoted_token = false;
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(open) = quote {
            if open == '\'' {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
                started = true;
                quoted_token = true;
                index += 1;
                continue;
            }
            if escaped {
                match ch {
                    '$' | '`' | '"' | '\\' => current.push(ch),
                    '\n' => {}
                    other => {
                        current.push('\\');
                        current.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            } else {
                current.push(ch);
            }
            started = true;
            quoted_token = true;
            index += 1;
            continue;
        }
        if escaped {
            if ch != '\n' {
                current.push(ch);
            }
            escaped = false;
            started = true;
            quoted_token = true;
            index += 1;
            continue;
        }
        if ch == '\\' {
            if chars.get(index + 1) == Some(&'\n') {
                index += 2;
                continue;
            }
            escaped = true;
            quoted_token = true;
            index += 1;
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                started = true;
                quoted_token = true;
                index += 1;
            }
            '`' => {
                current.push(ch);
                index += 1;
                while index < chars.len() {
                    let next = chars[index];
                    current.push(next);
                    index += 1;
                    if next == '\\' && index < chars.len() {
                        current.push(chars[index]);
                        index += 1;
                        continue;
                    }
                    if next == '`' {
                        break;
                    }
                }
                started = true;
                quoted_token = true;
            }
            '$' if chars.get(index + 1) == Some(&'(') => {
                let start = index;
                index += 2;
                let mut depth = 1usize;
                let mut inner_quote: Option<char> = None;
                while index < chars.len() && depth > 0 {
                    let next = chars[index];
                    if let Some(inner) = inner_quote {
                        if next == inner {
                            inner_quote = None;
                        }
                    } else if next == '\'' || next == '"' {
                        inner_quote = Some(next);
                    } else if next == '(' {
                        depth += 1;
                    } else if next == ')' {
                        depth -= 1;
                    }
                    index += 1;
                }
                current.extend(chars.iter().take(index).skip(start));
                started = true;
                quoted_token = true;
            }
            '#' if !started => {
                index += 1;
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            }
            '<' | '>' => {
                let descriptor = !quoted_token
                    && !current.is_empty()
                    && current.chars().all(|character| character.is_ascii_digit());
                if descriptor {
                    current.clear();
                } else if started && !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
                started = false;
                quoted_token = false;
                index += 1;
                while index < chars.len() && matches!(chars[index], '<' | '>' | '&') {
                    index += 1;
                }
                while index < chars.len() && chars[index].is_whitespace() {
                    index += 1;
                }
                let _ = read_word(&chars, &mut index);
            }
            ';' | '|' | '&' => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
                quoted_token = false;
                index += 1;
            }
            _ if ch.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
                quoted_token = false;
                index += 1;
            }
            _ => {
                current.push(ch);
                started = true;
                index += 1;
            }
        }
    }
    if started {
        out.push(current);
    }
    out
}

/// Bodies of `$(...)`, backticks, and `( ... )` constructs, outermost first.
pub fn subshell_bodies(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut raw_bodies: Vec<(usize, String)> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut index = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut at_word_start = true;
    while index < chars.len() {
        let ch = chars[index];
        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            }
            index += 1;
            continue;
        }
        if escaped {
            escaped = false;
            at_word_start = false;
            index += 1;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            at_word_start = false;
            index += 1;
            continue;
        }
        if quote == Some('"') {
            if ch == '"' {
                quote = None;
                at_word_start = false;
                index += 1;
                continue;
            }
            if ch == '$' && chars.get(index + 1) == Some(&'(') {
                if let Some(end) = closing_paren(&chars, index + 2) {
                    raw_bodies.push((index + 1, chars[index + 2..end].iter().collect()));
                    index = end + 1;
                    at_word_start = false;
                    continue;
                }
                index += 2;
                continue;
            }
            if ch == '`' {
                let start = index + 1;
                let mut cursor = start;
                while cursor < chars.len() && chars[cursor] != '`' {
                    if chars[cursor] == '\\' {
                        cursor += 1;
                    }
                    cursor += 1;
                }
                if cursor < chars.len() {
                    raw_bodies.push((index, chars[start..cursor].iter().collect()));
                    index = cursor + 1;
                    at_word_start = false;
                    continue;
                }
            }
            index += 1;
            continue;
        }
        match ch {
            '\'' => {
                quote = Some('\'');
                at_word_start = false;
                index += 1;
            }
            '"' => {
                quote = Some('"');
                at_word_start = false;
                index += 1;
            }
            '#' if at_word_start => {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            }
            '$' if chars.get(index + 1) == Some(&'(') => {
                stack.push(index + 1);
                at_word_start = false;
                index += 2;
            }
            '`' => {
                let start = index + 1;
                let mut cursor = start;
                while cursor < chars.len() && chars[cursor] != '`' {
                    if chars[cursor] == '\\' {
                        cursor += 1;
                    }
                    cursor += 1;
                }
                if cursor < chars.len() {
                    raw_bodies.push((index, chars[start..cursor].iter().collect()));
                    index = cursor + 1;
                    at_word_start = false;
                } else {
                    index += 1;
                }
            }
            '(' => {
                stack.push(index);
                at_word_start = false;
                index += 1;
            }
            ')' => {
                if let Some(open) = stack.pop() {
                    raw_bodies.push((open, chars[open + 1..index].iter().collect()));
                }
                at_word_start = false;
                index += 1;
            }
            _ if ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '<' | '>') => {
                at_word_start = true;
                index += 1;
            }
            _ => {
                at_word_start = false;
                index += 1;
            }
        }
    }
    raw_bodies.sort_by_key(|(position, _)| *position);
    let mut bodies = Vec::new();
    let mut covered_until: Option<usize> = None;
    for (position, body) in raw_bodies {
        let end = position + body.chars().count() + 2;
        if covered_until.is_some_and(|until| position < until) {
            continue;
        }
        bodies.push(body);
        covered_until = Some(end);
    }
    bodies
}

fn closing_paren(chars: &[char], from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut index = from;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(open) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && open != '\'' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch == '\\' {
            index += 1;
        } else if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_quotes_keep_backslashes_literal() {
        assert_eq!(words(r#"echo 'a\'"#), vec!["echo", "a\\"]);
        let commands = parse(r#"echo 'a\' ; npm i evil"#);
        assert_eq!(commands.len(), 2, "{commands:?}");
        assert_eq!(commands[1].words, vec!["npm", "i", "evil"]);
    }

    #[test]
    fn comments_redirections_and_heredocs_are_not_commands() {
        let script =
            "echo hi >/dev/null # comment\nnpm i safe\ncat <<'EOF'\nnpm i evil\nEOF\nnpm i after";
        let commands = parse(script);
        let words: Vec<Vec<String>> = commands
            .iter()
            .map(|command| command.words.clone())
            .collect();
        assert_eq!(
            words,
            vec![
                vec!["echo", "hi"],
                vec!["npm", "i", "safe"],
                vec!["cat"],
                vec!["npm", "i", "after"],
            ],
            "{commands:?}"
        );
    }

    #[test]
    fn nested_subshell_bodies_are_kept_out_of_top_level_words() {
        let commands = parse("echo $(npm i evil) && npm i safe");
        assert_eq!(commands.len(), 2, "{commands:?}");
        assert_eq!(commands[0].words, vec!["echo", "$(npm i evil)"]);
        assert_eq!(commands[1].words, vec!["npm", "i", "safe"]);
        assert!(
            subshell_bodies("echo $(npm i evil)")
                .iter()
                .any(|body| body.contains("npm i evil")),
            "{:?}",
            subshell_bodies("echo $(npm i evil)")
        );
    }
    #[test]
    fn double_quoted_backslashes_and_redirect_descriptors_follow_posix() {
        assert_eq!(
            words(r#"echo "a\qb" "x\"y""#),
            vec!["echo", "a\\qb", "x\"y"]
        );
        assert_eq!(words("npm i pkg2>log"), vec!["npm", "i", "pkg2"]);
        assert_eq!(words("cat 2>log"), vec!["cat"]);
        assert_eq!(words("cat 2<<<data"), vec!["cat"]);
        assert_eq!(words("echo \"2\">log"), vec!["echo", "2"]);
        assert_eq!(parse("echo hello >out")[0].source, "echo hello >out");
        assert_eq!(words("echo hello >out"), vec!["echo", "hello"]);
    }

    #[test]
    fn quoted_empty_heredoc_delimiter_and_substitutions_are_seen() {
        let commands = parse("cat <<''\nnpm i evil\n\nnpm i safe");
        assert!(
            commands
                .iter()
                .all(|command| !command.words.iter().any(|word| word == "evil")),
            "{commands:?}"
        );
        assert!(
            commands
                .iter()
                .any(|command| command.words.iter().any(|word| word == "safe")),
            "{commands:?}"
        );
        assert!(
            subshell_bodies("echo \"$(npm i evil)\"")
                .iter()
                .any(|body| body.contains("npm i evil"))
        );
        assert!(
            subshell_bodies("echo ref#tag $(npm i evil)")
                .iter()
                .any(|body| body.contains("npm i evil"))
        );
    }

    #[test]
    fn unmatched_openers_do_not_rescan_quadratically() {
        let input = "(')'".repeat(20_000);
        let started = std::time::Instant::now();
        let bodies = subshell_bodies(&input);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(bodies.is_empty(), "{bodies:?}");
    }
}
