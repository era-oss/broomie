//! Bounded pure-Rust Thompson NFA regex matcher for Rule Schema v2 `include_regex` / `exclude_regex`.
//!
//! Runs in `O(input_chars * state_count)` worst-case time (zero catastrophic backtracking / ReDoS)
//! with strict pattern length and state-count limits.

use std::collections::BTreeSet;

const MAX_PATTERN_BYTES: usize = 2048;
const MAX_NFA_STATES: usize = 512;
const MAX_QUANTIFIER_REPEAT: usize = 64;
const MAX_GROUP_DEPTH: usize = 32;

#[derive(Debug, Clone)]
enum CharMatcher {
    AnyNonNewline,
    Literal(char),
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        singles: Vec<char>,
        classes: Vec<CharClassShortcut>,
    },
}

#[derive(Debug, Clone, Copy)]
enum CharClassShortcut {
    Digit,
    Word,
    Space,
}

impl CharMatcher {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::AnyNonNewline => ch != '\n',
            Self::Literal(target) => chars_eq(ch, *target, case_insensitive),
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_whitespace(),
            Self::NonSpace => !ch.is_whitespace(),
            Self::Class {
                negated,
                ranges,
                singles,
                classes,
            } => {
                let mut hit = singles.iter().any(|&s| chars_eq(ch, s, case_insensitive))
                    || ranges
                        .iter()
                        .any(|&(lo, hi)| char_in_range(ch, lo, hi, case_insensitive))
                    || classes.iter().any(|c| match c {
                        CharClassShortcut::Digit => ch.is_ascii_digit(),
                        CharClassShortcut::Word => ch.is_ascii_alphanumeric() || ch == '_',
                        CharClassShortcut::Space => ch.is_whitespace(),
                    });
                if *negated {
                    hit = !hit;
                }
                hit
            }
        }
    }
}

fn chars_eq(a: char, b: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn char_in_range(ch: char, lo: char, hi: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        let c = ch.to_ascii_lowercase();
        let l = lo.to_ascii_lowercase();
        let h = hi.to_ascii_lowercase();
        c >= l && c <= h
    } else {
        ch >= lo && ch <= hi
    }
}

#[derive(Debug, Clone)]
enum State {
    Split(usize, usize),
    Match(CharMatcher, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Accept,
}

/// Compiled pure-Rust linear-time NFA regex matcher.
#[derive(Debug, Clone)]
pub(crate) struct SimpleRegex {
    states: Vec<State>,
    start: usize,
    case_insensitive: bool,
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Seq(Vec<Ast>),
    Alt(Vec<Ast>),
    Atom(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
    },
}

impl SimpleRegex {
    /// Parses and compiles `pattern`, returning `Err` on syntax errors or excessive complexity.
    pub(crate) fn compile(pattern: &str) -> Result<Self, String> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(format!(
                "regex pattern exceeds maximum length ({MAX_PATTERN_BYTES} bytes)"
            ));
        }

        let (case_insensitive, body) = if let Some(rest) = pattern.strip_prefix("(?i)") {
            (true, rest)
        } else {
            (false, pattern)
        };

        let mut parser = RegexParser {
            chars: body.chars().collect(),
            pos: 0,
            depth: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos < parser.chars.len() {
            return Err(format!(
                "unexpected trailing regex token '{}' at position {}",
                parser.chars[parser.pos], parser.pos
            ));
        }

        let mut builder = NfaBuilder { states: Vec::new() };
        let accept = builder.push(State::Accept)?;
        let start = builder.compile(&ast, accept)?;

        Ok(Self {
            states: builder.states,
            start,
            case_insensitive,
        })
    }

    /// Returns `true` if `input` matches anywhere (honoring `^`/`$` anchors if present).
    pub(crate) fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        for start_idx in 0..=chars.len() {
            if self.matches_at(&chars, start_idx) {
                return true;
            }
        }
        false
    }

    fn matches_at(&self, chars: &[char], start_idx: usize) -> bool {
        let mut current = BTreeSet::new();
        self.add_epsilon_closure(start_idx, chars.len(), self.start, &mut current);

        if current
            .iter()
            .any(|&s| matches!(self.states[s], State::Accept))
        {
            return true;
        }

        for (offset, &ch) in chars[start_idx..].iter().enumerate() {
            let next_pos = start_idx + offset + 1;
            let mut next_states = BTreeSet::new();
            for &s in &current {
                if let State::Match(matcher, out) = &self.states[s]
                    && matcher.matches(ch, self.case_insensitive)
                {
                    self.add_epsilon_closure(next_pos, chars.len(), *out, &mut next_states);
                }
            }
            if next_states.is_empty() {
                return false;
            }
            if next_states
                .iter()
                .any(|&s| matches!(self.states[s], State::Accept))
            {
                return true;
            }
            current = next_states;
        }

        false
    }

    fn add_epsilon_closure(
        &self,
        pos: usize,
        total_len: usize,
        entry: usize,
        visited: &mut BTreeSet<usize>,
    ) {
        let mut stack = vec![entry];
        while let Some(idx) = stack.pop() {
            if !visited.insert(idx) {
                continue;
            }
            match self.states[idx] {
                State::Split(a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
                State::AnchorStart(next) => {
                    if pos == 0 {
                        stack.push(next);
                    }
                }
                State::AnchorEnd(next) => {
                    if pos == total_len {
                        stack.push(next);
                    }
                }
                State::Match(_, _) | State::Accept => {}
            }
        }
    }
}

struct NfaBuilder {
    states: Vec<State>,
}

impl NfaBuilder {
    fn push(&mut self, state: State) -> Result<usize, String> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(format!(
                "compiled regex exceeds maximum NFA state limit ({MAX_NFA_STATES})"
            ));
        }
        let idx = self.states.len();
        self.states.push(state);
        Ok(idx)
    }

    fn compile(&mut self, ast: &Ast, next: usize) -> Result<usize, String> {
        match ast {
            Ast::Empty => Ok(next),
            Ast::Atom(m) => self.push(State::Match(m.clone(), next)),
            Ast::AnchorStart => self.push(State::AnchorStart(next)),
            Ast::AnchorEnd => self.push(State::AnchorEnd(next)),
            Ast::Seq(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile(item, cur)?;
                }
                Ok(cur)
            }
            Ast::Alt(branches) => {
                let Some((first, rest)) = branches.split_first() else {
                    return Ok(next);
                };
                if rest.is_empty() {
                    return self.compile(first, next);
                }
                let mut cur = self.compile(first, next)?;
                for branch in rest {
                    let b_entry = self.compile(branch, next)?;
                    cur = self.push(State::Split(cur, b_entry))?;
                }
                Ok(cur)
            }
            Ast::Repeat { inner, min, max } => {
                let mut tail = next;
                match max {
                    None => {
                        let split_idx = self.push(State::Split(next, next))?;
                        let body_entry = self.compile(inner, split_idx)?;
                        self.states[split_idx] = State::Split(body_entry, next);
                        tail = split_idx;
                    }
                    Some(max_val) => {
                        let optional_count = max_val.saturating_sub(*min);
                        for _ in 0..optional_count {
                            let opt_entry = self.compile(inner, tail)?;
                            tail = self.push(State::Split(opt_entry, tail))?;
                        }
                    }
                }
                for _ in 0..*min {
                    tail = self.compile(inner, tail)?;
                }
                Ok(tail)
            }
        }
    }
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl RegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self) -> Result<Ast, String> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        if items.is_empty() {
            Ok(Ast::Empty)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Seq(items))
        }
    }

    fn parse_atom(&mut self) -> Result<Ast, String> {
        let Some(ch) = self.peek() else {
            return Ok(Ast::Empty);
        };
        match ch {
            '^' => {
                self.pos += 1;
                Ok(Ast::AnchorStart)
            }
            '$' => {
                self.pos += 1;
                Ok(Ast::AnchorEnd)
            }
            '.' => {
                self.pos += 1;
                Ok(Ast::Atom(CharMatcher::AnyNonNewline))
            }
            '(' => {
                if self.depth >= MAX_GROUP_DEPTH {
                    return Err(format!(
                        "regex group nesting exceeds maximum ({MAX_GROUP_DEPTH})"
                    ));
                }
                self.pos += 1;
                if self.chars.get(self.pos..self.pos + 2) == Some(&['?', ':']) {
                    self.pos += 2;
                } else if self.peek() == Some('?') {
                    return Err("unsupported regex group modifier '(?...'".to_string());
                }
                self.depth += 1;
                let inner = self.parse_alt()?;
                self.depth -= 1;
                if self.peek() != Some(')') {
                    return Err("unclosed regex group '('".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape_atom(),
            '*' | '+' | '?' | '{' => Err(format!("dangling quantifier '{ch}' at {}", self.pos)),
            _ => {
                self.pos += 1;
                Ok(Ast::Atom(CharMatcher::Literal(ch)))
            }
        }
    }

    fn parse_escape_atom(&mut self) -> Result<Ast, String> {
        self.pos += 1; // consume '\'
        let Some(esc) = self.peek() else {
            return Err("trailing backslash in regex".to_string());
        };
        self.pos += 1;
        let matcher = match esc {
            'd' => CharMatcher::Digit,
            'D' => CharMatcher::NonDigit,
            'w' => CharMatcher::Word,
            'W' => CharMatcher::NonWord,
            's' => CharMatcher::Space,
            'S' => CharMatcher::NonSpace,
            'n' => CharMatcher::Literal('\n'),
            'r' => CharMatcher::Literal('\r'),
            't' => CharMatcher::Literal('\t'),
            other => CharMatcher::Literal(other),
        };
        Ok(Ast::Atom(matcher))
    }

    fn parse_char_class(&mut self) -> Result<Ast, String> {
        self.pos += 1; // consume '['
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut ranges = Vec::new();
        let mut singles = Vec::new();
        let mut classes = Vec::new();
        let mut first = true;

        while let Some(ch) = self.peek() {
            if ch == ']' && !first {
                self.pos += 1;
                return Ok(Ast::Atom(CharMatcher::Class {
                    negated,
                    ranges,
                    singles,
                    classes,
                }));
            }
            first = false;

            if ch == '\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err("unterminated escape in character class".to_string());
                };
                self.pos += 1;
                match esc {
                    'd' => classes.push(CharClassShortcut::Digit),
                    'w' => classes.push(CharClassShortcut::Word),
                    's' => classes.push(CharClassShortcut::Space),
                    'n' => singles.push('\n'),
                    'r' => singles.push('\r'),
                    't' => singles.push('\t'),
                    other => {
                        if self.peek() == Some('-')
                            && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']')
                        {
                            self.pos += 1;
                            let end_ch = self.read_class_char()?;
                            if other > end_ch {
                                return Err(format!("invalid character range '{other}-{end_ch}'"));
                            }
                            ranges.push((other, end_ch));
                        } else {
                            singles.push(other);
                        }
                    }
                }
                continue;
            }

            self.pos += 1;
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']') {
                self.pos += 1;
                let end_ch = self.read_class_char()?;
                if ch > end_ch {
                    return Err(format!("invalid character range '{ch}-{end_ch}'"));
                }
                ranges.push((ch, end_ch));
            } else {
                singles.push(ch);
            }
        }

        Err("unterminated character class '['".to_string())
    }

    fn read_class_char(&mut self) -> Result<char, String> {
        let Some(ch) = self.peek() else {
            return Err("unterminated character class range".to_string());
        };
        self.pos += 1;
        if ch == '\\' {
            let Some(esc) = self.peek() else {
                return Err("unterminated escape in character class range".to_string());
            };
            self.pos += 1;
            Ok(match esc {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            })
        } else {
            Ok(ch)
        }
    }

    fn parse_quantifier(&mut self, atom: Ast) -> Result<Ast, String> {
        let Some(ch) = self.peek() else {
            return Ok(atom);
        };
        let (min, max) = match ch {
            '*' => {
                self.pos += 1;
                (0, None)
            }
            '+' => {
                self.pos += 1;
                (1, None)
            }
            '?' => {
                self.pos += 1;
                (0, Some(1))
            }
            '{' => {
                self.pos += 1;
                let min_val = self.read_uint()?;
                let max_val = if self.peek() == Some(',') {
                    self.pos += 1;
                    if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.read_uint()?)
                    }
                } else {
                    Some(min_val)
                };
                if self.peek() != Some('}') {
                    return Err("unterminated '{m,n}' quantifier".to_string());
                }
                self.pos += 1;
                if min_val > MAX_QUANTIFIER_REPEAT
                    || max_val.is_some_and(|m| m > MAX_QUANTIFIER_REPEAT || m < min_val)
                {
                    return Err("invalid or oversized '{m,n}' quantifier bounds".to_string());
                }
                (min_val, max_val)
            }
            _ => return Ok(atom),
        };

        // Consume optional non-greedy '?' suffix (boolean match semantics are unchanged).
        if self.peek() == Some('?') {
            self.pos += 1;
        }

        Ok(Ast::Repeat {
            inner: Box::new(atom),
            min,
            max,
        })
    }

    fn read_uint(&mut self) -> Result<usize, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected integer in quantifier".to_string());
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>()
            .map_err(|_| "invalid quantifier integer".to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn simple_regex_supports_anchors_classes_alternation_and_quantifiers() {
        let re = SimpleRegex::compile(r"^cache_[0-9]{2,4}\.(log|tmp)$").unwrap();
        assert!(re.is_match("cache_12.log"));
        assert!(re.is_match("cache_9999.tmp"));
        assert!(!re.is_match("cache_1.log"));
        assert!(!re.is_match("prefix_cache_12.log"));
        assert!(!re.is_match("cache_12.log.bak"));

        let path_re = SimpleRegex::compile(r"(?i)/logs/.*\.(log|gz)$").unwrap();
        assert!(path_re.is_match("/var/Logs/access.LOG"));
        assert!(path_re.is_match("/var/logs/error.1.gz"));
        assert!(!path_re.is_match("/var/cache/access.log"));
    }

    #[test]
    fn simple_regex_rejects_malformed_or_excessive_patterns() {
        assert!(SimpleRegex::compile("[z-a]").is_err());
        assert!(SimpleRegex::compile("(unclosed").is_err());
        assert!(SimpleRegex::compile("*invalid").is_err());
        assert!(SimpleRegex::compile("a{500}").is_err());
    }
}
