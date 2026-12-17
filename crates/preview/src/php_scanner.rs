//! Safe Rust external scanner for `arborium-php` 2.18.2.
//!
//! Upstream `arborium-php` 2.18.2 bundles an older `tree-sitter-php` `common/scanner.h` whose
//! `HEREDOC_END` branch calls `array_delete(&array_pop(&scanner->heredocs).word)`. Because
//! `tree_sitter/array.h` defines `array_delete(self)` as a multi-statement macro that evaluates
//! `self` five times, `array_pop` decrements `uint32_t heredocs.size` five times on every heredoc
//! close, underflowing `0 -> 0xFFFF_FFFF` and dereferencing `contents[0xFFFF_FFFF]` (~96 GiB OOB
//! `SIGSEGV` on 64-bit native targets, and heap corruption on 32-bit WASM).
//!
//! This module wraps `arborium_php::language()`'s immutable `TSLanguage` table once in a
//! `OnceLock`, verifies the exact ABI v15 layout (`abi_version == 15`, `external_token_count == 12`,
//! `name == "php"`), and replaces only the 5 `external_scanner` callbacks with a memory-safe Rust
//! port of `tree-sitter-php`'s scanner (also fixing `deserialize` to clear stale heredoc entries).

use std::ffi::{CStr, c_char, c_uint, c_void};
use std::sync::OnceLock;

use tree_sitter_language::LanguageFn;

pub(crate) use arborium_php::{HIGHLIGHTS_QUERY, INJECTIONS_QUERY, LOCALS_QUERY};

const EXPECTED_ABI_VERSION: u32 = 15;
const EXPECTED_EXTERNAL_TOKEN_COUNT: u32 = 12;
const TREE_SITTER_SERIALIZATION_BUFFER_SIZE: usize = 1024;

const AUTOMATIC_SEMICOLON: u16 = 0;
const ENCAPSED_STRING_CHARS: u16 = 1;
const ENCAPSED_STRING_CHARS_AFTER_VARIABLE: u16 = 2;
const EXECUTION_STRING_CHARS: u16 = 3;
const EXECUTION_STRING_CHARS_AFTER_VARIABLE: u16 = 4;
const ENCAPSED_STRING_CHARS_HEREDOC: u16 = 5;
const ENCAPSED_STRING_CHARS_AFTER_VARIABLE_HEREDOC: u16 = 6;
const EOF_TOKEN: u16 = 7;
const HEREDOC_START: u16 = 8;
const HEREDOC_END: u16 = 9;
const NOWDOC_STRING: u16 = 10;
const SENTINEL_ERROR: u16 = 11;

#[repr(C)]
struct TSLexer {
    lookahead: i32,
    result_symbol: u16,
    advance: unsafe extern "C" fn(*mut TSLexer, bool),
    mark_end: unsafe extern "C" fn(*mut TSLexer),
    get_column: unsafe extern "C" fn(*mut TSLexer) -> u32,
    is_at_included_range_start: unsafe extern "C" fn(*const TSLexer) -> bool,
    eof: unsafe extern "C" fn(*const TSLexer) -> bool,
    log: *const c_void,
}

impl TSLexer {
    #[inline]
    fn advance(&mut self) {
        unsafe { (self.advance)(self, false) }
    }

    #[inline]
    fn skip(&mut self) {
        unsafe { (self.advance)(self, true) }
    }

    #[inline]
    fn mark_end(&mut self) {
        unsafe { (self.mark_end)(self) }
    }

    #[inline]
    fn eof(&self) -> bool {
        unsafe { (self.eof)(self) }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TSExternalScanner {
    states: *const bool,
    symbol_map: *const u16,
    create: Option<unsafe extern "C" fn() -> *mut c_void>,
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    scan: Option<unsafe extern "C" fn(*mut c_void, *mut TSLexer, *const bool) -> bool>,
    serialize: Option<unsafe extern "C" fn(*mut c_void, *mut c_char) -> c_uint>,
    deserialize: Option<unsafe extern "C" fn(*mut c_void, *const c_char, c_uint)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TSLanguageMetadata {
    major_version: u8,
    minor_version: u8,
    patch_version: u8,
}

/// Exact C ABI layout of `struct TSLanguage` for Tree-sitter ABI v15
/// (`arborium-tree-sitter` 2.18.2 `src/parser.h`).
#[repr(C)]
#[derive(Clone, Copy)]
struct TSLanguage {
    abi_version: u32,
    symbol_count: u32,
    alias_count: u32,
    token_count: u32,
    external_token_count: u32,
    state_count: u32,
    large_state_count: u32,
    production_id_count: u32,
    field_count: u32,
    max_alias_sequence_length: u16,
    parse_table: *const u16,
    small_parse_table: *const u16,
    small_parse_table_map: *const u32,
    parse_actions: *const c_void,
    symbol_names: *const *const c_char,
    field_names: *const *const c_char,
    field_map_slices: *const c_void,
    field_map_entries: *const c_void,
    symbol_metadata: *const c_void,
    public_symbol_map: *const u16,
    alias_map: *const u16,
    alias_sequences: *const u16,
    lex_modes: *const c_void,
    lex_fn: *const c_void,
    keyword_lex_fn: *const c_void,
    keyword_capture_token: u16,
    external_scanner: TSExternalScanner,
    primary_state_ids: *const u16,
    name: *const c_char,
    reserved_words: *const u16,
    max_reserved_word_set_size: u16,
    supertype_count: u32,
    supertype_symbols: *const u16,
    supertype_map_slices: *const c_void,
    supertype_map_entries: *const c_void,
    metadata: TSLanguageMetadata,
}

struct SyncLanguage(TSLanguage);

// SAFETY: `TSLanguage` contains only immutable pointers to static grammar tables and static
// function pointers, matching upstream `static const TSLanguage`.
unsafe impl Sync for SyncLanguage {}
unsafe impl Send for SyncLanguage {}

static PATCHED_PHP_LANGUAGE: OnceLock<SyncLanguage> = OnceLock::new();

#[derive(Default)]
struct Heredoc {
    end_word_indentation_allowed: bool,
    word: Vec<i32>,
}

#[derive(Default)]
struct Scanner {
    heredocs: Vec<Heredoc>,
}

#[inline]
fn is_wspace(ch: i32) -> bool {
    matches!(ch, 0x20 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d)
}

#[inline]
fn is_ascii_digit(ch: i32) -> bool {
    (b'0' as i32..=b'9' as i32).contains(&ch)
}

#[inline]
fn is_ascii_xdigit(ch: i32) -> bool {
    u8::try_from(ch).is_ok_and(|b| b.is_ascii_hexdigit())
}

#[inline]
fn is_valid_name_char(ch: i32) -> bool {
    if ch >= 0x80 {
        return true;
    }
    u8::try_from(ch).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[inline]
fn is_escapable_sequence(lexer: &mut TSLexer) -> bool {
    let letter = lexer.lookahead;
    if matches!(
        letter,
        0x6e | 0x72 | 0x74 | 0x76 | 0x65 | 0x66 | 0x5c | 0x24 | 0x22 // n r t v e f \ $ "
    ) {
        return true;
    }
    if letter == b'x' as i32 {
        lexer.advance();
        return is_ascii_xdigit(lexer.lookahead);
    }
    if letter == b'u' as i32 {
        return true;
    }
    (b'0' as i32..=b'7' as i32).contains(&letter)
}

fn scan_whitespace(lexer: &mut TSLexer) -> bool {
    loop {
        while is_wspace(lexer.lookahead) {
            lexer.advance();
        }
        if lexer.lookahead == b'/' as i32 {
            lexer.advance();
            if lexer.lookahead == b'/' as i32 {
                lexer.advance();
                while lexer.lookahead != 0 && lexer.lookahead != b'\n' as i32 {
                    lexer.advance();
                }
            } else {
                return false;
            }
        } else {
            return true;
        }
    }
}

fn scan_heredoc_word(lexer: &mut TSLexer) -> Vec<i32> {
    let mut result = Vec::new();
    while is_valid_name_char(lexer.lookahead) {
        result.push(lexer.lookahead);
        lexer.advance();
    }
    result
}

#[inline]
fn is_heredoc_end_delim(ch: i32) -> bool {
    is_wspace(ch) || ch == b';' as i32 || ch == b',' as i32 || ch == b')' as i32
}

fn scan_nowdoc_string(scanner: &Scanner, lexer: &mut TSLexer) -> bool {
    let Some(top) = scanner.heredocs.last() else {
        return false;
    };
    let mut has_consumed_content = false;

    while is_wspace(lexer.lookahead) {
        lexer.advance();
        has_consumed_content = true;
    }

    let mut end_tag_matched = false;
    let heredoc_tag = &top.word;
    for (i, &ch) in heredoc_tag.iter().enumerate() {
        if lexer.lookahead != ch {
            break;
        }
        lexer.advance();
        has_consumed_content = true;
        end_tag_matched = i + 1 == heredoc_tag.len() && is_heredoc_end_delim(lexer.lookahead);
    }

    if end_tag_matched {
        while is_wspace(lexer.lookahead)
            && lexer.lookahead != b'\r' as i32
            && lexer.lookahead != b'\n' as i32
        {
            lexer.advance();
            has_consumed_content = true;
        }
        if matches!(lexer.lookahead, 0x3b | 0x2c | 0x29 | 0x0a | 0x0d) {
            return false;
        }
    }

    let mut has_content = has_consumed_content;
    loop {
        lexer.mark_end();
        match lexer.lookahead {
            0x0a | 0x0d => return has_content,
            _ => {
                if lexer.eof() {
                    return false;
                }
                lexer.advance();
            }
        }
        has_content = true;
    }
}

fn scan_encapsed_part_string(
    scanner: &Scanner,
    lexer: &mut TSLexer,
    mut is_after_variable: bool,
    is_heredoc: bool,
    is_execution_string: bool,
) -> bool {
    let mut has_consumed_content = false;

    if is_heredoc && let Some(top) = scanner.heredocs.last() {
        while is_wspace(lexer.lookahead)
            && lexer.lookahead != b'\r' as i32
            && lexer.lookahead != b'\n' as i32
        {
            lexer.advance();
            has_consumed_content = true;
        }

        let mut end_tag_matched = false;
        let heredoc_tag = &top.word;
        for (i, &ch) in heredoc_tag.iter().enumerate() {
            if lexer.lookahead != ch {
                break;
            }
            has_consumed_content = true;
            lexer.advance();
            end_tag_matched = i + 1 == heredoc_tag.len() && is_heredoc_end_delim(lexer.lookahead);
        }

        if end_tag_matched {
            while is_wspace(lexer.lookahead)
                && lexer.lookahead != b'\r' as i32
                && lexer.lookahead != b'\n' as i32
            {
                lexer.advance();
                has_consumed_content = true;
            }
            if matches!(lexer.lookahead, 0x3b | 0x2c | 0x29 | 0x0a | 0x0d) {
                return false;
            }
        }
    }

    let mut has_content = has_consumed_content;
    loop {
        lexer.mark_end();
        match lexer.lookahead {
            0x22 => {
                // '"'
                if !is_heredoc && !is_execution_string {
                    return has_content;
                }
                lexer.advance();
            }
            0x60 => {
                // '`'
                if is_execution_string {
                    return has_content;
                }
                lexer.advance();
            }
            0x0a | 0x0d => {
                if is_heredoc {
                    return has_content;
                }
                lexer.advance();
            }
            0x5c => {
                // '\\'
                lexer.advance();
                if lexer.lookahead == b'{' as i32 {
                    lexer.advance();
                } else if is_execution_string && lexer.lookahead == b'`' as i32 {
                    return has_content;
                } else if is_heredoc && lexer.lookahead == b'\\' as i32 {
                    lexer.advance();
                } else if is_escapable_sequence(lexer) {
                    return has_content;
                }
            }
            0x24 => {
                // '$'
                lexer.advance();
                if (is_valid_name_char(lexer.lookahead) && !is_ascii_digit(lexer.lookahead))
                    || lexer.lookahead == b'{' as i32
                {
                    return has_content;
                }
            }
            0x2d => {
                // '-'
                if is_after_variable {
                    lexer.advance();
                    if lexer.lookahead == b'>' as i32 {
                        lexer.advance();
                        if is_valid_name_char(lexer.lookahead) {
                            return has_content;
                        }
                    }
                } else {
                    lexer.advance();
                }
            }
            0x5b => {
                // '['
                if is_after_variable {
                    return has_content;
                }
                lexer.advance();
            }
            0x7b => {
                // '{'
                lexer.advance();
                if lexer.lookahead == b'$' as i32 {
                    return has_content;
                }
            }
            _ => {
                if lexer.eof() {
                    return false;
                }
                lexer.advance();
            }
        }
        is_after_variable = false;
        has_content = true;
    }
}

fn scan_impl(scanner: &mut Scanner, lexer: &mut TSLexer, valid: &[bool]) -> bool {
    if valid[SENTINEL_ERROR as usize] {
        return false;
    }

    lexer.mark_end();

    if valid[ENCAPSED_STRING_CHARS_AFTER_VARIABLE as usize] {
        lexer.result_symbol = ENCAPSED_STRING_CHARS_AFTER_VARIABLE;
        return scan_encapsed_part_string(scanner, lexer, true, false, false);
    }
    if valid[ENCAPSED_STRING_CHARS as usize] {
        lexer.result_symbol = ENCAPSED_STRING_CHARS;
        return scan_encapsed_part_string(scanner, lexer, false, false, false);
    }
    if valid[EXECUTION_STRING_CHARS_AFTER_VARIABLE as usize] {
        lexer.result_symbol = EXECUTION_STRING_CHARS_AFTER_VARIABLE;
        return scan_encapsed_part_string(scanner, lexer, true, false, true);
    }
    if valid[EXECUTION_STRING_CHARS as usize] {
        lexer.result_symbol = EXECUTION_STRING_CHARS;
        return scan_encapsed_part_string(scanner, lexer, false, false, true);
    }
    if valid[ENCAPSED_STRING_CHARS_AFTER_VARIABLE_HEREDOC as usize] {
        lexer.result_symbol = ENCAPSED_STRING_CHARS_AFTER_VARIABLE_HEREDOC;
        return scan_encapsed_part_string(scanner, lexer, true, true, false);
    }
    if valid[ENCAPSED_STRING_CHARS_HEREDOC as usize] {
        lexer.result_symbol = ENCAPSED_STRING_CHARS_HEREDOC;
        return scan_encapsed_part_string(scanner, lexer, false, true, false);
    }
    if valid[NOWDOC_STRING as usize] {
        lexer.result_symbol = NOWDOC_STRING;
        return scan_nowdoc_string(scanner, lexer);
    }
    if valid[HEREDOC_END as usize] {
        lexer.result_symbol = HEREDOC_END;
        let Some(top) = scanner.heredocs.last() else {
            return false;
        };
        while is_wspace(lexer.lookahead) {
            lexer.skip();
        }
        let word = scan_heredoc_word(lexer);
        if word != top.word {
            return false;
        }
        lexer.mark_end();
        scanner.heredocs.pop();
        return true;
    }

    if !scan_whitespace(lexer) {
        return false;
    }

    if valid[EOF_TOKEN as usize] && lexer.eof() {
        lexer.result_symbol = EOF_TOKEN;
        return true;
    }

    if valid[HEREDOC_START as usize] {
        lexer.result_symbol = HEREDOC_START;
        while is_wspace(lexer.lookahead) {
            lexer.skip();
        }
        let word = scan_heredoc_word(lexer);
        if word.is_empty() {
            return false;
        }
        lexer.mark_end();
        scanner.heredocs.push(Heredoc {
            end_word_indentation_allowed: false,
            word,
        });
        return true;
    }

    if valid[AUTOMATIC_SEMICOLON as usize] {
        lexer.result_symbol = AUTOMATIC_SEMICOLON;
        if lexer.lookahead != b'?' as i32 {
            return false;
        }
        lexer.advance();
        return lexer.lookahead == b'>' as i32;
    }

    false
}

unsafe extern "C" fn scanner_create() -> *mut c_void {
    Box::into_raw(Box::new(Scanner::default())).cast()
}

unsafe extern "C" fn scanner_destroy(payload: *mut c_void) {
    if !payload.is_null() {
        drop(unsafe { Box::from_raw(payload.cast::<Scanner>()) });
    }
}

unsafe extern "C" fn scanner_scan(
    payload: *mut c_void,
    lexer: *mut TSLexer,
    valid_symbols: *const bool,
) -> bool {
    if payload.is_null() || lexer.is_null() || valid_symbols.is_null() {
        return false;
    }
    let scanner = unsafe { &mut *payload.cast::<Scanner>() };
    let lexer = unsafe { &mut *lexer };
    let valid = unsafe { std::slice::from_raw_parts(valid_symbols, EXPECTED_EXTERNAL_TOKEN_COUNT as usize) };
    scan_impl(scanner, lexer, valid)
}

unsafe extern "C" fn scanner_serialize(payload: *mut c_void, buffer: *mut c_char) -> c_uint {
    if payload.is_null() || buffer.is_null() {
        return 0;
    }
    let scanner = unsafe { &*payload.cast::<Scanner>() };
    if scanner.heredocs.len() > u8::MAX as usize {
        return 0;
    }
    let out = unsafe {
        std::slice::from_raw_parts_mut(buffer.cast::<u8>(), TREE_SITTER_SERIALIZATION_BUFFER_SIZE)
    };
    let mut size = 0usize;
    out[size] = scanner.heredocs.len() as u8;
    size += 1;

    for heredoc in &scanner.heredocs {
        let Ok(word_len) = u32::try_from(heredoc.word.len()) else {
            return 0;
        };
        let Some(word_bytes) = heredoc.word.len().checked_mul(size_of::<i32>()) else {
            return 0;
        };
        if size.saturating_add(5).saturating_add(word_bytes) >= TREE_SITTER_SERIALIZATION_BUFFER_SIZE
        {
            return 0;
        }
        out[size] = u8::from(heredoc.end_word_indentation_allowed);
        size += 1;
        out[size..size + 4].copy_from_slice(&word_len.to_ne_bytes());
        size += 4;
        for &ch in &heredoc.word {
            out[size..size + 4].copy_from_slice(&ch.to_ne_bytes());
            size += 4;
        }
    }
    size as c_uint
}

unsafe extern "C" fn scanner_deserialize(
    payload: *mut c_void,
    buffer: *const c_char,
    length: c_uint,
) {
    if payload.is_null() {
        return;
    }
    let scanner = unsafe { &mut *payload.cast::<Scanner>() };
    scanner.heredocs.clear();
    if length == 0 || buffer.is_null() {
        return;
    }
    let data = unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize) };
    let open_heredoc_count = usize::from(data[0]);
    let mut pos = 1usize;
    for _ in 0..open_heredoc_count {
        if pos + 5 > data.len() {
            scanner.heredocs.clear();
            return;
        }
        let end_word_indentation_allowed = data[pos] != 0;
        pos += 1;
        let word_len = u32::from_ne_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
            as usize;
        pos += 4;
        let Some(word_bytes) = word_len.checked_mul(size_of::<i32>()) else {
            scanner.heredocs.clear();
            return;
        };
        if pos + word_bytes > data.len() {
            scanner.heredocs.clear();
            return;
        }
        let mut word = Vec::with_capacity(word_len);
        for &chunk in data[pos..pos + word_bytes].as_chunks::<4>().0 {
            word.push(i32::from_ne_bytes(chunk));
        }
        pos += word_bytes;
        scanner.heredocs.push(Heredoc {
            end_word_indentation_allowed,
            word,
        });
    }
}

unsafe extern "C" fn patched_tree_sitter_php() -> *const () {
    let lang = PATCHED_PHP_LANGUAGE.get_or_init(|| unsafe {
        let raw = (arborium_php::language().into_raw())().cast::<TSLanguage>();
        assert!(
            !raw.is_null(),
            "arborium_php::language() returned null TSLanguage"
        );
        let mut copy = *raw;
        assert_eq!(
            copy.abi_version, EXPECTED_ABI_VERSION,
            "unexpected arborium-php TSLanguage ABI version"
        );
        assert_eq!(
            copy.external_token_count, EXPECTED_EXTERNAL_TOKEN_COUNT,
            "unexpected arborium-php external token count"
        );
        assert!(!copy.name.is_null(), "arborium-php TSLanguage name is null");
        assert_eq!(
            CStr::from_ptr(copy.name).to_bytes(),
            b"php",
            "arborium-php TSLanguage struct layout verification failed"
        );
        copy.external_scanner.create = Some(scanner_create);
        copy.external_scanner.destroy = Some(scanner_destroy);
        copy.external_scanner.scan = Some(scanner_scan);
        copy.external_scanner.serialize = Some(scanner_serialize);
        copy.external_scanner.deserialize = Some(scanner_deserialize);
        SyncLanguage(copy)
    });
    (&raw const lang.0).cast()
}

pub(crate) const fn language() -> LanguageFn {
    unsafe { LanguageFn::from_raw(patched_tree_sitter_php) }
}
