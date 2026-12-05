//! Pure-Rust CommonMark/GFM subset parser and `rune` rich-text renderer for release
//! notes and changelogs (zero raw Markdown markers in the UI, wrap-safe, zero overflow).
//!
//! Supports:
//! - Headings (`#`..`######`)
//! - Paragraphs with hard line breaks
//! - Bullet (`-`, `*`, `+`), numbered (`1.`, `1)`), and GFM task (`- [ ]`, `- [x]`) lists,
//!   including nested sub-lists
//! - Fenced code blocks (```` ``` ```` / `~~~`)
//! - Blockquotes (`>`)
//! - Horizontal rules (`---`, `***`, `___`)
//! - Inline **bold**, *italic*, ***bold italic***, `` `inline code` ``, `~~strike~~`,
//!   `[label](url)` links, `![alt](url)` images, and `<https://...>` autolinks.

use rune::{El, Span, TextStyle, col, rich, row, rule, text};

use crate::theme::BroomieTheme;

/// Inline formatting flags attached to a byte range of [`ParsedInline::text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InlineStyle {
    pub bold: bool,
    pub italic: bool,
    pub code: bool,
    pub link: bool,
}

impl InlineStyle {
    fn merged(self, other: Self) -> Self {
        Self {
            bold: self.bold || other.bold,
            italic: self.italic || other.italic,
            code: self.code || other.code,
            link: self.link || other.link,
        }
    }
}

/// Styled UTF-8 byte range inside [`ParsedInline::text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineRun {
    pub start: usize,
    pub end: usize,
    pub style: InlineStyle,
}

/// Plain text and non-overlapping inline style runs produced from inline Markdown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedInline {
    pub text: String,
    pub runs: Vec<InlineRun>,
}

/// A single item inside an ordered or unordered Markdown list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdListItem {
    pub marker: String,
    pub checkbox: Option<bool>,
    pub blocks: Vec<MdBlock>,
}

/// Block-level AST node produced by [`parse_markdown_blocks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdBlock {
    Heading {
        level: u8,
        content: ParsedInline,
    },
    Paragraph(ParsedInline),
    List {
        ordered: bool,
        items: Vec<MdListItem>,
    },
    CodeBlock {
        lang: Option<String>,
        code: String,
    },
    Blockquote(Vec<MdBlock>),
    Rule,
}

/// Parses a Markdown document into [`MdBlock`] nodes.
pub fn parse_markdown_blocks(input: &str) -> Vec<MdBlock> {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    parse_lines(&lines, 0)
}

fn parse_lines(lines: &[&str], depth: usize) -> Vec<MdBlock> {
    if depth >= 16 {
        let joined = lines.join(" ").trim().to_string();
        return if joined.is_empty() {
            Vec::new()
        } else {
            vec![MdBlock::Paragraph(parse_inline_markdown(&joined))]
        };
    }

    let mut blocks = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }

        if let Some((fence_ch, fence_len, lang)) = parse_fence_open(line) {
            i += 1;
            let start = i;
            while i < lines.len() && !is_fence_close(lines[i], fence_ch, fence_len) {
                i += 1;
            }
            let code = lines[start..i].join("\n");
            if i < lines.len() {
                i += 1;
            }
            blocks.push(MdBlock::CodeBlock { lang, code });
            continue;
        }

        if let Some((level, heading_text)) = parse_atx_heading(line) {
            blocks.push(MdBlock::Heading {
                level,
                content: parse_inline_markdown(heading_text),
            });
            i += 1;
            continue;
        }

        if is_thematic_break(line) {
            blocks.push(MdBlock::Rule);
            i += 1;
            continue;
        }

        if strip_blockquote_prefix(line).is_some() {
            let mut inner = Vec::new();
            while i < lines.len() {
                if let Some(rest) = strip_blockquote_prefix(lines[i]) {
                    inner.push(rest);
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(MdBlock::Blockquote(parse_lines(&inner, depth + 1)));
            continue;
        }

        if let Some(first) = parse_list_marker(line) {
            let ordered = first.ordered;
            let base_indent = first.indent;
            let mut items = Vec::new();

            while i < lines.len() {
                let Some(head) = parse_list_marker(lines[i]) else {
                    break;
                };
                if head.ordered != ordered || head.indent > base_indent + 1 {
                    break;
                }

                let mut item_lines: Vec<String> = Vec::new();
                let mut first_body = head.body;
                let mut checkbox = None;
                if !ordered && let Some((checked, after_box)) = strip_task_prefix(first_body) {
                    checkbox = Some(checked);
                    first_body = after_box;
                }
                item_lines.push(first_body.to_string());
                i += 1;

                while i < lines.len() {
                    let next = lines[i];
                    if next.trim().is_empty() {
                        // Continue list item only if followed by an indented line.
                        if lines
                            .get(i + 1)
                            .is_some_and(|l| leading_spaces(l) >= head.content_indent.max(2))
                        {
                            item_lines.push(String::new());
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    let next_indent = leading_spaces(next);
                    if next_indent >= head.content_indent.max(base_indent + 2) {
                        let dedent = head.content_indent.min(next_indent);
                        item_lines.push(strip_leading_spaces(next, dedent).to_string());
                        i += 1;
                        continue;
                    }
                    if parse_list_marker(next).is_some()
                        || parse_fence_open(next).is_some()
                        || parse_atx_heading(next).is_some()
                        || is_thematic_break(next)
                        || strip_blockquote_prefix(next).is_some()
                    {
                        break;
                    }
                    // Lazy continuation of the current item line.
                    item_lines.push(next.trim_start().to_string());
                    i += 1;
                }

                let borrowed: Vec<&str> = item_lines.iter().map(String::as_str).collect();
                let sub_blocks = parse_lines(&borrowed, depth + 1);
                items.push(MdListItem {
                    marker: head.marker,
                    checkbox,
                    blocks: sub_blocks,
                });
            }

            blocks.push(MdBlock::List { ordered, items });
            continue;
        }

        // Paragraph: collect contiguous lines until a blank line or block starter.
        let mut para_lines: Vec<&str> = Vec::new();
        while i < lines.len() {
            let cur = lines[i];
            if cur.trim().is_empty() {
                break;
            }
            if !para_lines.is_empty()
                && (parse_fence_open(cur).is_some()
                    || parse_atx_heading(cur).is_some()
                    || is_thematic_break(cur)
                    || strip_blockquote_prefix(cur).is_some()
                    || parse_list_marker(cur).is_some())
            {
                break;
            }
            para_lines.push(cur);
            i += 1;
        }
        let joined = join_paragraph_lines(&para_lines);
        if !joined.is_empty() {
            blocks.push(MdBlock::Paragraph(parse_inline_markdown(&joined)));
        }
    }

    blocks
}

fn join_paragraph_lines(lines: &[&str]) -> String {
    let mut out = String::new();
    for (idx, raw) in lines.iter().enumerate() {
        let hard_break = raw.ends_with("  ") || raw.ends_with('\\');
        let cleaned = if let Some(stripped) = raw.strip_suffix('\\') {
            stripped.trim()
        } else {
            raw.trim()
        };
        if cleaned.is_empty() {
            continue;
        }
        if idx > 0 && !out.is_empty() {
            let prev_hard = lines[idx - 1].ends_with("  ") || lines[idx - 1].ends_with('\\');
            out.push(if prev_hard { '\n' } else { ' ' });
        }
        out.push_str(cleaned);
        if hard_break && idx + 1 == lines.len() {
            // Trailing hard break at end of paragraph has no following line.
        }
    }
    out
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn strip_leading_spaces(line: &str, count: usize) -> &str {
    let take = leading_spaces(line).min(count);
    &line[take..]
}

fn parse_fence_open(line: &str) -> Option<(u8, usize, Option<String>)> {
    let trimmed = strip_leading_spaces(line, 3);
    let ch = *trimmed.as_bytes().first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let len = trimmed.bytes().take_while(|&b| b == ch).count();
    if len < 3 {
        return None;
    }
    let info = trimmed[len..].trim();
    if ch == b'`' && info.contains('`') {
        return None;
    }
    let lang = info
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((ch, len, lang))
}

fn is_fence_close(line: &str, fence_ch: u8, min_len: usize) -> bool {
    let trimmed = strip_leading_spaces(line, 3);
    let len = trimmed.bytes().take_while(|&b| b == fence_ch).count();
    len >= min_len && trimmed[len..].trim().is_empty()
}

fn parse_atx_heading(line: &str) -> Option<(u8, &str)> {
    let trimmed = strip_leading_spaces(line, 3);
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let body = rest.trim();
    // Strip optional ATX closing sequence (`###`).
    let stripped = body.trim_end_matches('#');
    let content = if stripped.len() < body.len()
        && (stripped.is_empty() || stripped.ends_with([' ', '\t']))
    {
        stripped.trim()
    } else {
        body
    };
    Some((hashes as u8, content))
}

fn is_thematic_break(line: &str) -> bool {
    let trimmed = strip_leading_spaces(line, 3).trim();
    let mut marker: Option<u8> = None;
    let mut count = 0usize;
    for b in trimmed.bytes() {
        if b == b' ' || b == b'\t' {
            continue;
        }
        if !matches!(b, b'-' | b'*' | b'_') {
            return false;
        }
        match marker {
            None => marker = Some(b),
            Some(prev) if prev != b => return false,
            _ => {}
        }
        count += 1;
    }
    count >= 3
}

fn strip_blockquote_prefix(line: &str) -> Option<&str> {
    let trimmed = strip_leading_spaces(line, 3);
    let after = trimmed.strip_prefix('>')?;
    Some(after.strip_prefix(' ').unwrap_or(after))
}

struct ListMarker<'a> {
    indent: usize,
    ordered: bool,
    marker: String,
    content_indent: usize,
    body: &'a str,
}

fn parse_list_marker(line: &str) -> Option<ListMarker<'_>> {
    let indent = leading_spaces(line);
    let rest = &line[indent..];
    let first = *rest.as_bytes().first()?;

    if matches!(first, b'-' | b'*' | b'+') {
        let after = &rest[1..];
        if after.starts_with([' ', '\t']) {
            let ws = after
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            return Some(ListMarker {
                indent,
                ordered: false,
                marker: "•".to_string(),
                content_indent: indent + 1 + ws.min(4),
                body: &after[ws..],
            });
        }
        if after.is_empty() {
            return Some(ListMarker {
                indent,
                ordered: false,
                marker: "•".to_string(),
                content_indent: indent + 2,
                body: "",
            });
        }
        return None;
    }

    if first.is_ascii_digit() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if (1..=9).contains(&digits) {
            let after_digits = &rest[digits..];
            if let Some(&delim) = after_digits.as_bytes().first()
                && matches!(delim, b'.' | b')')
            {
                let after = &after_digits[1..];
                if after.starts_with([' ', '\t']) {
                    let ws = after
                        .bytes()
                        .take_while(|&b| b == b' ' || b == b'\t')
                        .count();
                    let num = &rest[..digits];
                    return Some(ListMarker {
                        indent,
                        ordered: true,
                        marker: format!("{num}."),
                        content_indent: indent + digits + 1 + ws.min(4),
                        body: &after[ws..],
                    });
                }
            }
        }
    }

    None
}

fn strip_task_prefix(body: &str) -> Option<(bool, &str)> {
    if let Some(rest) = body.strip_prefix("[ ] ") {
        Some((false, rest))
    } else if let Some(rest) = body
        .strip_prefix("[x] ")
        .or_else(|| body.strip_prefix("[X] "))
    {
        Some((true, rest))
    } else {
        None
    }
}

/// Parses inline Markdown syntax into plain display text and styled byte ranges.
pub fn parse_inline_markdown(input: &str) -> ParsedInline {
    let mut text = String::with_capacity(input.len());
    let mut runs = Vec::new();
    parse_inline_into(input, InlineStyle::default(), &mut text, &mut runs);
    ParsedInline { text, runs }
}

fn push_styled(out: &mut String, runs: &mut Vec<InlineRun>, s: &str, style: InlineStyle) {
    if s.is_empty() {
        return;
    }
    let start = out.len();
    out.push_str(s);
    let end = out.len();
    if style != InlineStyle::default() {
        if let Some(last) = runs.last_mut()
            && last.end == start
            && last.style == style
        {
            last.end = end;
            return;
        }
        runs.push(InlineRun { start, end, style });
    }
}

fn parse_inline_into(
    input: &str,
    inherited: InlineStyle,
    out: &mut String,
    runs: &mut Vec<InlineRun>,
) {
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Backslash escape for ASCII punctuation.
        if b == b'\\'
            && let Some(&next) = bytes.get(i + 1)
            && next.is_ascii_punctuation()
        {
            let mut ch_buf = [0u8; 1];
            ch_buf[0] = next;
            if let Ok(s) = std::str::from_utf8(&ch_buf) {
                push_styled(out, runs, s, inherited);
            }
            i += 2;
            continue;
        }

        // Inline code span: `...` or ``...``
        if b == b'`' {
            let ticks = bytes[i..].iter().take_while(|&&c| c == b'`').count();
            if let Some(close_rel) = find_closing_backticks(&input[i + ticks..], ticks) {
                let raw_code = &input[i + ticks..i + ticks + close_rel];
                let trimmed = if raw_code.len() >= 2
                    && raw_code.starts_with(' ')
                    && raw_code.ends_with(' ')
                    && raw_code.bytes().any(|c| c != b' ')
                {
                    &raw_code[1..raw_code.len() - 1]
                } else {
                    raw_code
                };
                push_styled(
                    out,
                    runs,
                    trimmed,
                    inherited.merged(InlineStyle {
                        code: true,
                        ..InlineStyle::default()
                    }),
                );
                i += ticks + close_rel + ticks;
                continue;
            }
            push_styled(out, runs, &input[i..i + ticks], inherited);
            i += ticks;
            continue;
        }

        // Image ![alt](url) -> render alt label cleanly without raw syntax.
        if b == b'!'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some((label, consumed)) = parse_bracket_link(&input[i + 1..])
        {
            if !label.trim().is_empty() {
                parse_inline_into(label, inherited, out, runs);
            }
            i += 1 + consumed;
            continue;
        }

        // Link [label](url)
        if b == b'['
            && let Some((label, consumed)) = parse_bracket_link(&input[i..])
        {
            parse_inline_into(
                label,
                inherited.merged(InlineStyle {
                    link: true,
                    ..InlineStyle::default()
                }),
                out,
                runs,
            );
            i += consumed;
            continue;
        }

        // Autolink <https://...> or <http://...>
        if b == b'<'
            && let Some((url, consumed)) = parse_autolink(&input[i..])
        {
            push_styled(
                out,
                runs,
                url,
                inherited.merged(InlineStyle {
                    link: true,
                    ..InlineStyle::default()
                }),
            );
            i += consumed;
            continue;
        }

        // Strikethrough ~~text~~
        if b == b'~'
            && bytes.get(i + 1) == Some(&b'~')
            && let Some((inner, consumed)) = find_delimited_span(&input[i..], "~~", false)
        {
            parse_inline_into(inner, inherited, out, runs);
            i += consumed;
            continue;
        }

        // Emphasis / strong: ***, **, *, ___, __, _
        if b == b'*' || b == b'_' {
            let word_bounded = b == b'_';
            let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            let run_len = bytes[i..].iter().take_while(|&&c| c == b).count();
            if !(word_bounded && prev_is_alnum) {
                let try_lens: &[usize] = match run_len {
                    3.. => &[3, 2, 1],
                    2 => &[2, 1],
                    _ => &[1],
                };
                let mut matched = false;
                for &dlen in try_lens {
                    let delim = if b == b'*' {
                        match dlen {
                            3 => "***",
                            2 => "**",
                            _ => "*",
                        }
                    } else {
                        match dlen {
                            3 => "___",
                            2 => "__",
                            _ => "_",
                        }
                    };
                    if let Some((inner, consumed)) =
                        find_delimited_span(&input[i..], delim, word_bounded)
                    {
                        let add = InlineStyle {
                            bold: dlen >= 2,
                            italic: dlen == 1 || dlen == 3,
                            ..InlineStyle::default()
                        };
                        parse_inline_into(inner, inherited.merged(add), out, runs);
                        i += consumed;
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
            push_styled(out, runs, &input[i..i + run_len], inherited);
            i += run_len;
            continue;
        }

        // Plain character (UTF-8 safe: advance by full char length).
        let ch = input[i..].chars().next().unwrap_or(' ');
        let next_i = i + ch.len_utf8();
        push_styled(out, runs, &input[i..next_i], inherited);
        i = next_i;
    }
}

fn find_closing_backticks(rest: &str, ticks: usize) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let len = bytes[i..].iter().take_while(|&&c| c == b'`').count();
            if len == ticks {
                return Some(i);
            }
            i += len;
        } else {
            i += 1;
        }
    }
    None
}

fn parse_bracket_link(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if *bytes.first()? != b'[' {
        return None;
    }
    let mut depth = 1usize;
    let mut i = 1usize;
    let mut label_end = None;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => i += 2,
            b'`' => {
                let ticks = bytes[i..].iter().take_while(|&&c| c == b'`').count();
                if let Some(close) = find_closing_backticks(&s[i + ticks..], ticks) {
                    i += ticks + close + ticks;
                } else {
                    i += ticks;
                }
            }
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                if depth == 0 {
                    label_end = Some(i);
                    break;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    let label_end = label_end?;
    if bytes.get(label_end + 1) != Some(&b'(') {
        return None;
    }
    let mut paren_depth = 1usize;
    let mut j = label_end + 2;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' if j + 1 < bytes.len() => j += 2,
            b'(' => {
                paren_depth += 1;
                j += 1;
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Some((&s[1..label_end], j + 1));
                }
                j += 1;
            }
            b'\n' => return None,
            _ => j += 1,
        }
    }
    None
}

fn parse_autolink(s: &str) -> Option<(&str, usize)> {
    let rest = s.strip_prefix('<')?;
    let end = rest.find('>')?;
    let inner = &rest[..end];
    if (inner.starts_with("https://") || inner.starts_with("http://"))
        && !inner.chars().any(char::is_whitespace)
    {
        Some((inner, end + 2))
    } else {
        None
    }
}

fn find_delimited_span<'a>(
    s: &'a str,
    delim: &str,
    word_bounded: bool,
) -> Option<(&'a str, usize)> {
    let dlen = delim.len();
    if !s.starts_with(delim) || s.len() <= dlen * 2 {
        return None;
    }
    let after_open = &s[dlen..];
    if after_open.chars().next().is_some_and(char::is_whitespace) {
        return None;
    }

    let bytes = after_open.as_bytes();
    let d_byte = delim.as_bytes()[0];
    let mut i = 0;
    while i + dlen <= bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let ticks = bytes[i..].iter().take_while(|&&c| c == b'`').count();
            if let Some(close) = find_closing_backticks(&after_open[i + ticks..], ticks) {
                i += ticks + close + ticks;
                continue;
            }
            i += ticks;
            continue;
        }
        if after_open[i..].starts_with(delim) {
            let exact_run = bytes[i..].iter().take_while(|&&c| c == d_byte).count();
            if exact_run == dlen && i > 0 {
                let inner = &after_open[..i];
                let prev_ws = inner.chars().next_back().is_some_and(char::is_whitespace);
                let next_is_alnum = bytes.get(i + dlen).is_some_and(u8::is_ascii_alphanumeric);
                if !prev_ws && !(word_bounded && next_is_alnum) {
                    return Some((inner, dlen + i + dlen));
                }
            }
            i += exact_run.max(1);
            continue;
        }
        i += after_open[i..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

fn to_rune_spans(theme: &BroomieTheme, inline: &ParsedInline, base_size: f32) -> Vec<Span> {
    let k = &theme.kit;
    inline
        .runs
        .iter()
        .filter(|r| r.start < r.end)
        .map(|run| {
            let mut sp = Span::new(run.start, run.end);
            if run.style.bold {
                sp = sp.weight(670.0);
            }
            if run.style.italic {
                sp = sp.italic();
            }
            if run.style.link {
                sp = sp
                    .color(k.c.text_accent)
                    .underline(k.alpha(k.c.text_accent, 0.45));
            }
            if run.style.code {
                sp = sp
                    .mono()
                    .size((base_size * 0.92).max(11.0))
                    .bg(k.alpha(k.c.text_base, 0.08), 3.0);
            }
            sp
        })
        .collect()
}

fn render_inline_rich(
    theme: &BroomieTheme,
    inline: &ParsedInline,
    font: TextStyle,
    color: rune::Color,
) -> El {
    let spans = to_rune_spans(theme, inline, font.size);
    rich(inline.text.clone(), spans)
        .font(font)
        .color(color)
        .w_full()
        .min_w(0.0)
}

/// Renders `src` as formatted Markdown inside a wrap-safe vertical column (`w_full`, `min_w(0.0)`).
pub fn render_markdown(theme: &BroomieTheme, key_prefix: &str, src: &str) -> El {
    let blocks = parse_markdown_blocks(src);
    render_blocks(theme, key_prefix, &blocks, false)
}

/// Compact variant used inside confirmation dialogs.
pub fn render_markdown_compact(theme: &BroomieTheme, key_prefix: &str, src: &str) -> El {
    let blocks = parse_markdown_blocks(src);
    render_blocks(theme, key_prefix, &blocks, true)
}

fn render_blocks(theme: &BroomieTheme, key_prefix: &str, blocks: &[MdBlock], compact: bool) -> El {
    let k = &theme.kit;
    let body_font = if compact { k.ty.small } else { k.ty.body };
    let mut container = col()
        .key(key_prefix.to_string())
        .w_full()
        .min_w(0.0)
        .gap(if compact { 6.0 } else { 8.0 });

    for (idx, block) in blocks.iter().enumerate() {
        let block_key = format!("{key_prefix}-b{idx}");
        let child = match block {
            MdBlock::Heading { level, content } => {
                let (font, color) = match (level, compact) {
                    (1, false) => (theme.ty_section, k.c.text_base),
                    (2, false) | (1, true) => (k.ty.ui_medium, k.c.text_base),
                    (2, true) | (3, _) => (k.ty.small_medium, k.c.text_base),
                    _ => (k.ty.small_medium, k.c.text_muted),
                };
                let mut bold_inline = content.clone();
                for run in &mut bold_inline.runs {
                    run.style.bold = true;
                }
                if bold_inline.runs.is_empty() && !bold_inline.text.is_empty() {
                    bold_inline.runs.push(InlineRun {
                        start: 0,
                        end: bold_inline.text.len(),
                        style: InlineStyle {
                            bold: true,
                            ..InlineStyle::default()
                        },
                    });
                }
                render_inline_rich(theme, &bold_inline, font, color)
                    .pt(if idx == 0 { 0.0 } else { 4.0 })
                    .key(block_key)
            }
            MdBlock::Paragraph(inline) => {
                render_inline_rich(theme, inline, body_font, k.c.text_base).key(block_key)
            }
            MdBlock::Rule => rule(1.0, k.c.border_muted).w_full().my(2.0).key(block_key),
            MdBlock::CodeBlock { lang, code } => {
                let mut box_col = col()
                    .key(block_key)
                    .w_full()
                    .min_w(0.0)
                    .padding(if compact { 8.0 } else { 10.0 })
                    .gap(4.0)
                    .radius(k.radius.sm)
                    .fill(if compact { k.c.layer_01 } else { k.c.layer_02 })
                    .border(1.0, k.c.border_muted);
                if let Some(lang_tag) = lang.as_deref().filter(|s| !s.is_empty()) {
                    box_col = box_col.child(text(lang_tag).font(k.ty.small).color(k.c.text_muted));
                }
                box_col.child(
                    text(code.clone())
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
            }
            MdBlock::Blockquote(inner) => {
                let inner_el = render_blocks(theme, &format!("{block_key}-q"), inner, compact);
                col()
                    .key(block_key)
                    .w_full()
                    .min_w(0.0)
                    .pl(12.0)
                    .py(2.0)
                    .border_sides([0.0, 0.0, 0.0, 3.0], k.c.text_accent)
                    .child(inner_el)
            }
            MdBlock::List { items, .. } => {
                let mut list_col = col()
                    .key(block_key.clone())
                    .w_full()
                    .min_w(0.0)
                    .gap(if compact { 4.0 } else { 5.0 });
                for (item_idx, item) in items.iter().enumerate() {
                    let marker_str = match item.checkbox {
                        Some(true) => "☑".to_string(),
                        Some(false) => "☐".to_string(),
                        None => item.marker.clone(),
                    };
                    let item_body = render_blocks(
                        theme,
                        &format!("{block_key}-i{item_idx}"),
                        &item.blocks,
                        compact,
                    );
                    list_col = list_col.child(
                        row()
                            .key(format!("{block_key}-row-{item_idx}"))
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .child(text(marker_str).font(body_font).color(k.c.text_accent))
                            .child(col().grow(1.0).shrink().min_w(0.0).child(item_body)),
                    );
                }
                list_col
            }
        };
        container = container.child(child);
    }

    container
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use broomie_core::ThemeKind;

    #[test]
    fn parses_github_release_markdown_without_raw_syntax_markers() {
        let src = "\
## What's Changed

- **feat**: Auto-update `Broomie.app` cleanly via DMG ([#123](https://github.com/era-oss/broomie/pull/123))
- *fix*: Preserve `snake_case_name` identifiers and _emphasis_ properly
- [x] Verified SHA-256 checksums

1. First ordered item with ~~old~~ text
2. Second item

> Note: Run the command below if needed.

```sh
xattr -dr com.apple.quarantine /Applications/Broomie.app
```

---

See <https://github.com/era-oss/broomie/releases> for details.
";

        let blocks = parse_markdown_blocks(src);
        assert!(matches!(
            &blocks[0],
            MdBlock::Heading { level: 2, content } if content.text == "What's Changed"
        ));

        let MdBlock::List {
            ordered: false,
            items,
        } = &blocks[1]
        else {
            panic!("expected bullet list, got {:?}", blocks[1]);
        };
        assert_eq!(items.len(), 3);
        let MdBlock::Paragraph(first_p) = &items[0].blocks[0] else {
            panic!("expected paragraph in list item");
        };
        assert_eq!(
            first_p.text,
            "feat: Auto-update Broomie.app cleanly via DMG (#123)"
        );
        assert!(!first_p.text.contains("**"));
        assert!(!first_p.text.contains('`'));
        assert!(!first_p.text.contains("https://github.com"));
        assert!(
            first_p
                .runs
                .iter()
                .any(|r| r.style.bold && &first_p.text[r.start..r.end] == "feat")
        );
        assert!(
            first_p
                .runs
                .iter()
                .any(|r| r.style.code && &first_p.text[r.start..r.end] == "Broomie.app")
        );
        assert!(
            first_p
                .runs
                .iter()
                .any(|r| r.style.link && &first_p.text[r.start..r.end] == "#123")
        );

        let MdBlock::Paragraph(second_p) = &items[1].blocks[0] else {
            panic!("expected paragraph");
        };
        assert_eq!(
            second_p.text,
            "fix: Preserve snake_case_name identifiers and emphasis properly"
        );
        assert!(
            second_p
                .runs
                .iter()
                .any(|r| r.style.italic && &second_p.text[r.start..r.end] == "fix")
        );
        assert!(
            second_p
                .runs
                .iter()
                .any(|r| r.style.italic && &second_p.text[r.start..r.end] == "emphasis")
        );
        assert_eq!(items[2].checkbox, Some(true));

        assert!(matches!(&blocks[2], MdBlock::List { ordered: true, items } if items.len() == 2));
        assert!(matches!(&blocks[3], MdBlock::Blockquote(_)));
        assert!(matches!(
            &blocks[4],
            MdBlock::CodeBlock { lang: Some(l), code } if l == "sh" && code.contains("xattr")
        ));
        assert!(matches!(&blocks[5], MdBlock::Rule));
        let MdBlock::Paragraph(last_p) = &blocks[6] else {
            panic!("expected trailing paragraph");
        };
        assert_eq!(
            last_p.text,
            "See https://github.com/era-oss/broomie/releases for details."
        );
        assert!(last_p.runs.iter().any(|r| r.style.link));
    }

    #[test]
    fn nested_list_and_multibyte_utf8_parse_safely() {
        let src = "\
### Ghi chú phát hành (Tiếng Việt)
- **Tính năng**: Tự động cập nhật `phiên_bản_mới`
  - Hỗ trợ **macOS** `.dmg` và *Linux* `.AppImage`
- Sửa lỗi dấu tiếng Việt: `đã kiểm tra` ✅
";
        let blocks = parse_markdown_blocks(src);
        assert!(matches!(
            &blocks[0],
            MdBlock::Heading { level: 3, content } if content.text == "Ghi chú phát hành (Tiếng Việt)"
        ));
        let MdBlock::List { items, .. } = &blocks[1] else {
            panic!("expected list");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].blocks.len(), 2);
        assert!(matches!(&items[0].blocks[1], MdBlock::List { items: sub, .. } if sub.len() == 1));

        let theme = BroomieTheme::resolve(ThemeKind::Catppuccin, true);
        let _el = render_markdown(&theme, "test-vi-md", src);
        let _compact = render_markdown_compact(&theme, "test-vi-md-c", src);
    }
}
