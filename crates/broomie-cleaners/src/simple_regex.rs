//! Bounded pure-Rust Thompson NFA regex matcher for Rule Schema v2 `include_regex` / `exclude_regex`.
//!
//! Runs in `O(input_chars * state_count)` worst-case time (zero catastrophic backtracking / ReDoS)
//! with strict pattern length and state-count limits.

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
    anchored_start: bool,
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

        let anchored_start = ast_must_start_at_zero(&ast);
        let mut builder = NfaBuilder { states: Vec::new() };
        let accept = builder.push(State::Accept)?;
        let start = builder.compile(&ast, accept)?;

        Ok(Self {
            states: builder.states,
            start,
            case_insensitive,
            anchored_start,
        })
    }

    /// Returns `true` if `input` matches anywhere (honoring `^`/`$` anchors if present).
    pub(crate) fn is_match(&self, input: &str) -> bool {
        debug_assert!(self.states.len() <= MAX_NFA_STATES);
        let mut current = [0u16; MAX_NFA_STATES];
        let mut current_len = 0usize;
        let mut next_states = [0u16; MAX_NFA_STATES];
        let mut stack = [0u16; MAX_NFA_STATES];
        let mut stamps = [0u32; MAX_NFA_STATES];
        let mut stamp_gen: u32 = 1;

        let mut chars = input.chars().peekable();
        let initial_at_end = chars.peek().is_none();
        if self.add_epsilon_closure(
            self.start,
            true,
            initial_at_end,
            &mut current,
            &mut current_len,
            &mut stack,
            &mut stamps,
            stamp_gen,
        ) {
            return true;
        }
        if current_len == 0 && self.anchored_start {
            return false;
        }

        while let Some(ch) = chars.next() {
            let at_end = chars.peek().is_none();
            stamp_gen = stamp_gen.wrapping_add(1);
            if stamp_gen == 0 {
                stamps.fill(0);
                stamp_gen = 1;
            }
            let mut next_len = 0usize;
            for &state_idx in &current[..current_len] {
                if let State::Match(matcher, out) = &self.states[usize::from(state_idx)]
                    && matcher.matches(ch, self.case_insensitive)
                    && self.add_epsilon_closure(
                        *out,
                        false,
                        at_end,
                        &mut next_states,
                        &mut next_len,
                        &mut stack,
                        &mut stamps,
                        stamp_gen,
                    )
                {
                    return true;
                }
            }
            if !self.anchored_start
                && self.add_epsilon_closure(
                    self.start,
                    false,
                    at_end,
                    &mut next_states,
                    &mut next_len,
                    &mut stack,
                    &mut stamps,
                    stamp_gen,
                )
            {
                return true;
            }
            if next_len == 0 && self.anchored_start {
                return false;
            }
            std::mem::swap(&mut current, &mut next_states);
            current_len = next_len;
        }

        false
    }

    #[allow(clippy::too_many_arguments)]
    fn add_epsilon_closure(
        &self,
        entry: usize,
        at_start: bool,
        at_end: bool,
        out_states: &mut [u16; MAX_NFA_STATES],
        out_len: &mut usize,
        stack: &mut [u16; MAX_NFA_STATES],
        stamps: &mut [u32; MAX_NFA_STATES],
        stamp_gen: u32,
    ) -> bool {
        let mut sp = 0usize;
        if let Ok(entry_u16) = u16::try_from(entry)
            && stamps[entry] != stamp_gen
        {
            stamps[entry] = stamp_gen;
            stack[sp] = entry_u16;
            sp += 1;
        }
        while sp > 0 {
            sp -= 1;
            let idx = usize::from(stack[sp]);
            match self.states[idx] {
                State::Accept => return true,
                State::Match(_, _) => {
                    out_states[*out_len] = idx as u16;
                    *out_len += 1;
                }
                State::Split(a, b) => {
                    if stamps[a] != stamp_gen {
                        stamps[a] = stamp_gen;
                        stack[sp] = a as u16;
                        sp += 1;
                    }
                    if stamps[b] != stamp_gen {
                        stamps[b] = stamp_gen;
                        stack[sp] = b as u16;
                        sp += 1;
                    }
                }
                State::AnchorStart(next) => {
                    if at_start && stamps[next] != stamp_gen {
                        stamps[next] = stamp_gen;
                        stack[sp] = next as u16;
                        sp += 1;
                    }
                }
                State::AnchorEnd(next) => {
                    if at_end && stamps[next] != stamp_gen {
                        stamps[next] = stamp_gen;
                        stack[sp] = next as u16;
                        sp += 1;
                    }
                }
            }
        }
        false
    }
}

fn ast_must_start_at_zero(ast: &Ast) -> bool {
    match ast {
        Ast::AnchorStart => true,
        Ast::Seq(items) => {
            for item in items {
                if matches!(item, Ast::Empty) {
                    continue;
                }
                return ast_must_start_at_zero(item);
            }
            false
        }
        Ast::Alt(branches) => !branches.is_empty() && branches.iter().all(ast_must_start_at_zero),
        Ast::Repeat { inner, min, .. } => *min > 0 && ast_must_start_at_zero(inner),
        Ast::Empty | Ast::Atom(_) | Ast::AnchorEnd => false,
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

    #[test]
    fn simple_regex_handles_anchors_newlines_and_long_inputs() {
        let empty = SimpleRegex::compile("^$").unwrap();
        assert!(empty.is_match(""));
        assert!(!empty.is_match("a"));

        let end_only = SimpleRegex::compile("$").unwrap();
        assert!(end_only.is_match(""));
        assert!(end_only.is_match("abc"));

        let mixed_alt = SimpleRegex::compile("^alpha|omega$").unwrap();
        assert!(mixed_alt.is_match("alpha_tail"));
        assert!(mixed_alt.is_match("head_omega"));
        assert!(!mixed_alt.is_match("x_alpha_y"));
        assert!(!mixed_alt.is_match("omega_y"));

        let anchored_alt = SimpleRegex::compile("(^foo|^bar)$").unwrap();
        assert!(anchored_alt.is_match("foo"));
        assert!(anchored_alt.is_match("bar"));
        assert!(!anchored_alt.is_match("xfoo"));
        assert!(!anchored_alt.is_match("foox"));

        let unanchored = SimpleRegex::compile("needle").unwrap();
        assert!(unanchored.is_match("line1\nline2\nneedle\n"));
        assert!(!unanchored.is_match("line1\nline2\nhaystack\n"));

        // Long input against unanchored/anchored patterns must run linearly without allocation blowup.
        let long = "a".repeat(20_000);
        let suffix = SimpleRegex::compile("needle$").unwrap();
        assert!(!suffix.is_match(&long));
        let anchored = SimpleRegex::compile("^a+b$").unwrap();
        assert!(!anchored.is_match(&long));
    }
}
