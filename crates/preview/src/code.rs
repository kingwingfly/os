//! Code highlighted by tree-sitter, with arborium's grammars and highlight queries, as HTML:
//! escaped text in spans whose classes name what it is, e.g. `hl-keyword` or `hl-string`.
//!
//! [`web`], [`systems`], [`apps`] and [`scripts`] each highlight a [`Group`] of languages, and
//! link only their grammars, so that each worker takes only its own.

use std::collections::HashSet;
use std::sync::Arc;

use arborium::advanced::{
    CompiledGrammar, GrammarConfig, Injection, ParseContext, Span, spans_to_html,
};
use arborium::{Config, Error, GrammarStore, HtmlFormat};

use crate::php_scanner;

#[cfg(doc)]
use crate::language::Group;

/// The grammar of a language, by its name, if one of a group's.
type Grammars = fn(&str) -> Option<GrammarConfig<'static>>;

/// What arborium's grammar store calls a language it is asked for by another name (its
/// `normalize_language`), for the languages the workers bundle: the store files grammars
/// under these names, so a code block marked `js` or `sh` finds JavaScript's or Bash's.
fn canonical(language: &str) -> &str {
    match language {
        "c++" | "cxx" | "hpp" => "cpp",
        "cfg" | "conf" => "ini",
        "cjs" | "js" | "jsx" | "mjs" => "javascript",
        "cs" | "csharp" => "c-sharp",
        "cts" | "mts" | "ts" => "typescript",
        "docker" => "dockerfile",
        "ex" | "exs" => "elixir",
        "golang" => "go",
        "h" => "c",
        "hs" => "haskell",
        "htm" => "html",
        "jl" => "julia",
        "jsonc" => "json",
        "kt" | "kts" => "kotlin",
        "md" | "mdx" => "markdown",
        "ml" => "ocaml",
        "mysql" | "postgres" | "postgresql" | "sqlite" => "sql",
        "patch" => "diff",
        "protobuf" => "proto",
        "py" | "py3" | "python3" => "python",
        "rb" => "ruby",
        "rs" => "rust",
        "sass" => "scss",
        "sh" | "shell" => "bash",
        "svg" | "xsl" | "xslt" => "xml",
        "yml" => "yaml",
        other => other,
    }
}

/// The languages a grammar's injection queries embed in every file of it, or nearly, compiled
/// with it ahead of its first parse. Others, as Markdown's fenced code blocks name them, compile
/// when a parse first finds them.
fn embeds(name: &str) -> &'static [&'static str] {
    match name {
        // Comments, as JSDoc. TypeScript's and TSX's queries embed nothing.
        "javascript" => &["jsdoc"],
        "html" => &["javascript", "css"],
        "vue" => &["html", "javascript", "typescript", "css", "scss"],
        // Recipes.
        "make" => &["bash"],
        _ => &[],
    }
}

/// A highlighter of a group of languages, which compiles a grammar (its tree-sitter queries
/// and their regular expressions) only once a file of it, or a file embedding it, is asked for.
pub struct Code {
    names: &'static [&'static str],
    grammars: Grammars,
    store: Arc<GrammarStore>,
    ctx: Option<ParseContext>,
    config: Config,
    /// The languages compiled so far.
    compiled: HashSet<&'static str>,
}

impl Code {
    fn new(names: &'static [&'static str], grammars: Grammars) -> Self {
        Self {
            names,
            grammars,
            store: Arc::new(GrammarStore::new()),
            ctx: None,
            config: Config {
                html_format: HtmlFormat::ClassNamesWithPrefix("hl".to_string()),
                ..Config::default()
            },
            compiled: HashSet::new(),
        }
    }

    /// The group's language `language` names, as the store would file it.
    fn named(&self, language: &str) -> Option<&'static str> {
        let name = canonical(language);
        self.names.iter().copied().find(|&n| n == name)
    }

    /// `name`'s grammar, compiled the first time.
    fn compiled(&mut self, name: &'static str) -> Option<Arc<CompiledGrammar>> {
        if self.compiled.contains(name) {
            return self.store.get(name);
        }
        let grammar = Arc::new(CompiledGrammar::new((self.grammars)(name)?).ok()?);
        self.store.insert(name, grammar.clone());
        self.compiled.insert(name);
        Some(grammar)
    }

    /// The grammar of `language`: the group's, compiled the first time, or else whatever the
    /// store has for it, as the store alone answered before grammars compiled lazily.
    fn grammar(&mut self, language: &str) -> Option<Arc<CompiledGrammar>> {
        match self.named(language) {
            Some(name) => self.compiled(name).or_else(|| self.store.get(language)),
            None => self.store.get(language),
        }
    }

    /// `name`'s grammar, and those of what it embeds, and they embed, compiled.
    fn compile_with_embedded(&mut self, name: &'static str) {
        let mut pending = vec![name];
        let mut seen = HashSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name) || self.compiled(name).is_none() {
                continue;
            }
            pending.extend(embeds(name).iter().filter_map(|&n| self.named(n)));
        }
    }

    /// The spans of the languages `injections` embed in `source`, as arborium's `Highlighter`
    /// finds them, compiling each one's grammar as it is first found.
    fn process_injections(
        &mut self,
        source: &str,
        injections: Vec<Injection>,
        base_offset: u32,
        remaining_depth: u32,
        all_spans: &mut Vec<Span>,
    ) {
        if remaining_depth == 0 {
            return;
        }
        for injection in injections {
            let start = injection.start as usize;
            let end = injection.end as usize;
            let Some(injected_source) = source.get(start..end).filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(grammar) = self.grammar(&injection.language) else {
                continue;
            };
            let Some(ctx) = self.ctx.as_mut() else {
                return;
            };
            if ctx.set_language(grammar.language()).is_err() {
                continue;
            }
            let result = grammar.parse(ctx, injected_source);
            let offset = base_offset + injection.start;
            all_spans.extend(result.spans.into_iter().map(|mut span| {
                span.start += offset;
                span.end += offset;
                span
            }));
            self.process_injections(
                injected_source,
                result.injections,
                offset,
                remaining_depth - 1,
                all_spans,
            );
        }
    }

    /// `text`, highlighted as the language `name`.
    pub fn highlight(&mut self, name: &str, text: &str) -> Result<String, String> {
        if let Some(name) = self.named(name) {
            self.compile_with_embedded(name);
        }
        let unsupported = || {
            Error::UnsupportedLanguage {
                language: name.to_string(),
            }
            .to_string()
        };
        let grammar = self.grammar(name).ok_or_else(unsupported)?;
        if self.ctx.is_none() {
            let ctx = ParseContext::for_grammar(&grammar).map_err(|e| {
                Error::ParseError {
                    language: String::new(),
                    message: e.to_string(),
                }
                .to_string()
            })?;
            self.ctx = Some(ctx);
        }
        let ctx = self.ctx.as_mut().ok_or_else(unsupported)?;
        ctx.set_language(grammar.language()).map_err(|_| {
            Error::ParseError {
                language: name.to_string(),
                message: "Failed to set parser language".to_string(),
            }
            .to_string()
        })?;
        let result = grammar.parse(ctx, text);
        let mut spans = result.spans;
        let depth = self.config.max_injection_depth;
        self.process_injections(text, result.injections, 0, depth, &mut spans);
        Ok(spans_to_html(text, spans, &self.config.html_format))
    }
}

/// A function returning the [`Code`] of the languages it lists, by name and arborium's crate,
/// which links only their grammars.
macro_rules! group {
    ($(#[$doc:meta])* $group:ident: $($name:literal => $krate:ident),+ $(,)?) => {
        $(#[$doc])*
        pub fn $group() -> Code {
            Code::new(&[$($name),+], |name| match name {
                $($name => Some(GrammarConfig {
                    language: $krate::language().into(),
                    highlights_query: &$krate::HIGHLIGHTS_QUERY,
                    injections_query: $krate::INJECTIONS_QUERY,
                    locals_query: $krate::LOCALS_QUERY,
                }),)+
                _ => None,
            })
        }
    };
}

group!(
    /// [`Group::Web`]'s languages, with JSDoc, which JavaScript's comments embed.
    web:
    "javascript" => arborium_javascript,
    "jsdoc" => arborium_jsdoc,
    "typescript" => arborium_typescript,
    "tsx" => arborium_tsx,
    "json" => arborium_json,
    "html" => arborium_html,
    "css" => arborium_css,
    "scss" => arborium_scss,
    "vue" => arborium_vue,
    "xml" => arborium_xml,
    "markdown" => arborium_markdown,
    "yaml" => arborium_yaml,
    "toml" => arborium_toml,
    "php" => php_scanner,
    "sql" => arborium_sql,
);

group!(
    /// [`Group::Systems`]' languages.
    systems:
    "rust" => arborium_rust,
    "c" => arborium_c,
    "cpp" => arborium_cpp,
    "go" => arborium_go,
    "zig" => arborium_zig,
    "bash" => arborium_bash,
    "make" => arborium_make,
    "dockerfile" => arborium_dockerfile,
    "nix" => arborium_nix,
    "diff" => arborium_diff,
    "proto" => arborium_proto,
    "lua" => arborium_lua,
    "ini" => arborium_ini,
);

group!(
    /// [`Group::Apps`]' languages.
    apps:
    "java" => arborium_java,
    "kotlin" => arborium_kotlin,
    "scala" => arborium_scala,
    "c-sharp" => arborium_c_sharp,
    "swift" => arborium_swift,
    "dart" => arborium_dart,
);

group!(
    /// [`Group::Scripts`]' languages.
    scripts:
    "python" => arborium_python,
    "ruby" => arborium_ruby,
    "elixir" => arborium_elixir,
    "haskell" => arborium_haskell,
    "ocaml" => arborium_ocaml,
    "julia" => arborium_julia,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::{Group, LANGUAGES};

    fn code(group: Group) -> Code {
        match group {
            Group::Web => web(),
            Group::Systems => systems(),
            Group::Apps => apps(),
            Group::Scripts => scripts(),
        }
    }

    #[test]
    fn every_language_highlights_in_its_group() {
        for group in Group::ALL {
            let mut code = code(group);
            for language in LANGUAGES.iter().filter(|l| l.group == group) {
                assert!(
                    code.highlight(language.name, "x").is_ok(),
                    "{} in {group:?}",
                    language.name
                );
            }
            // And every grammar's queries compile.
            for name in code.names {
                assert!(code.store.get(name).is_some(), "{name}'s queries");
            }
        }
    }

    #[test]
    fn spans_line_up_after_wide_characters() {
        let html = systems()
            .highlight(
                "rust",
                "// héllo κόσμε € 😀\nfn main() { let s = \"wörld\"; }",
            )
            .unwrap();
        assert!(
            html.contains(r#"<span class="hl-keyword">fn</span>"#),
            "{html}"
        );
        assert!(
            html.contains(r#"<span class="hl-string">&quot;wörld&quot;</span>"#),
            "{html}"
        );
    }

    #[test]
    fn text_is_escaped() {
        let html = web()
            .highlight("html", "<script>alert(1)</script> &amp;")
            .unwrap();
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;"), "{html}");
    }

    #[test]
    fn embedded_languages_highlight() {
        let html = web()
            .highlight("html", "<script>const x = 1;</script>")
            .unwrap();
        assert!(
            html.contains(r#"<span class="hl-keyword">const</span>"#),
            "{html}"
        );
    }

    #[test]
    fn other_groups_languages_do_not() {
        assert!(apps().highlight("rust", "fn main() {}").is_err());
    }

    fn eager_highlighter(code: &Code) -> arborium::Highlighter {
        let store = Arc::new(GrammarStore::new());
        for name in code.names {
            if let Some(config) = (code.grammars)(name)
                && let Ok(grammar) = CompiledGrammar::new(config)
            {
                store.insert(*name, Arc::new(grammar));
            }
        }
        let config = Config {
            html_format: HtmlFormat::ClassNamesWithPrefix("hl".to_string()),
            ..Config::default()
        };
        arborium::Highlighter::with_store_and_config(store, config)
    }

    /// Grammars compiled lazily highlight exactly as all of them compiled up front did,
    /// injections included, whatever the order files are asked for in.
    #[test]
    fn lazy_compilation_highlights_as_eager_did() {
        let samples: &[(fn() -> Code, &str, &str)] = &[
            (
                web,
                "vue",
                "<template><p :a=\"b + 1\">{{ a }}</p></template>\n<script lang=\"ts\">const a: number = 1;</script>\n<style lang=\"scss\">a { b: c; }</style>",
            ),
            (
                web,
                "javascript",
                "/** @param {number} x */\nconst t = html`<p>${x}</p>`; const r = /a+b/;",
            ),
            (web, "tsx", "// c\nconst a = <div>{1}</div>;"),
            (
                web,
                "php",
                "<?php\n/** @var int */\n$x = <<<SQL\nSELECT 1\nSQL;\n",
            ),
            (
                web,
                "markdown",
                "---\na: 1\n---\n# T\n\n```sh\necho hi\n```\n\n```yml\nk: v\n```\n\n```ts\nlet a = 1;\n```\n\n<p>x</p>\n",
            ),
            (web, "md", "```json\n{\"a\": 1}\n```\n"),
            (systems, "make", "all:\n\techo $(X) && ls\n"),
            (systems, "lua", "ffi.cdef[[int x;]]"),
            (
                systems,
                "nix",
                "{ buildPhase = ''\n  make -j\n''; x = /* bash */ ''\n  echo\n''; }",
            ),
            (
                systems,
                "rust",
                "macro_rules! m { () => { let a = 1; } }\nm!(1 + 2);",
            ),
            (systems, "cpp", "auto s = R\"sql(SELECT 1)sql\";"),
            (
                scripts,
                "elixir",
                "~PY\"\"\"\nprint(1)\n\"\"\"\n~SQL\"select 1\"",
            ),
            (
                scripts,
                "haskell",
                "x = [pymain|print(1)|]\ny = [js|var a = 1|]",
            ),
            (apps, "swift", "let r = /a+/ // c"),
        ];
        for (group, name, text) in samples {
            let mut lazy = group();
            let mut eager = eager_highlighter(&lazy);
            assert_eq!(
                lazy.highlight(name, text),
                eager.highlight(name, text).map_err(|e| e.to_string()),
                "{name}"
            );
        }
        // One worker, many files: grammars compiled for one serve the next.
        let mut lazy = web();
        let mut eager = eager_highlighter(&lazy);
        for (group, name, text) in samples.iter().rev() {
            if group().names == lazy.names {
                assert_eq!(
                    lazy.highlight(name, text),
                    eager.highlight(name, text).map_err(|e| e.to_string()),
                    "{name}"
                );
            }
        }
        // Unknown languages fail as they did.
        assert_eq!(
            web().highlight("cobol", "x"),
            eager
                .highlight("cobol", "x")
                .map(|_| String::new())
                .map_err(|e| e.to_string()),
        );
    }

    #[test]
    fn lazy_compilation_only_compiles_requested_language_and_injections() {
        let mut sys = systems();
        let rust_html = sys.highlight("rust", "fn main() { let x = 1; }").unwrap();
        assert!(
            rust_html.contains(r#"<span class="hl-keyword">fn</span>"#),
            "{rust_html}"
        );
        assert_eq!(sys.compiled, HashSet::from(["rust"]));
        assert!(sys.store.get("cpp").is_none());
        assert!(sys.store.get("bash").is_none());

        let mut scr = scripts();
        let py_html = scr.highlight("python", "def f():\n    return 1\n").unwrap();
        assert!(
            py_html.contains(r#"<span class="hl-keyword">def</span>"#),
            "{py_html}"
        );
        assert_eq!(scr.compiled, HashSet::from(["python"]));
        assert!(scr.store.get("haskell").is_none());
        assert!(scr.store.get("julia").is_none());

        let mut w = web();
        let mut eager_web = eager_highlighter(&w);
        let html_src = "<style>body { color: red; }</style><script>const x = 1;</script>";
        let html = w.highlight("html", html_src).unwrap();
        assert_eq!(html, eager_web.highlight("html", html_src).unwrap());
        assert!(
            html.contains(r#"<span class="hl-keyword">const</span>"#),
            "{html}"
        );
        assert!(
            html.contains(r#"<span class="hl-property">color</span>"#),
            "{html}"
        );
        assert_eq!(
            w.compiled,
            HashSet::from(["html", "javascript", "jsdoc", "css"])
        );
        assert!(w.store.get("sql").is_none());
        assert!(w.store.get("vue").is_none());
        assert!(w.store.get("markdown").is_none());

        let mut md = web();
        let md_src = "# Title\n\n```js\nconst x = 1;\nreturn x;\n```\n";
        let md_html = md.highlight("markdown", md_src).unwrap();
        assert_eq!(md_html, eager_web.highlight("markdown", md_src).unwrap());
        assert!(
            md_html.contains(r#"<span class="hl-variable">x</span>"#),
            "{md_html}"
        );
        assert!(
            md_html.contains(r#"<span class="hl-number">1</span>"#),
            "{md_html}"
        );
        assert_eq!(md.compiled, HashSet::from(["markdown", "javascript"]));
        assert!(md.store.get("sql").is_none());
        assert!(md.store.get("html").is_none());
        assert!(md.store.get("php").is_none());

        let nested_src = "<div><script>const nested = 2;</script></div>\n\n```sql\nSELECT 'hello', 42 FROM t;\n```\n";
        let nested = md.highlight("markdown", nested_src).unwrap();
        assert_eq!(nested, eager_web.highlight("markdown", nested_src).unwrap());
        assert!(
            nested.contains(r#"<span class="hl-keyword">const</span>"#),
            "{nested}"
        );
        assert!(
            nested.contains(r#"<span class="hl-keyword">FROM</span>"#),
            "{nested}"
        );
        assert!(md.compiled.contains("html"));
        assert!(md.compiled.contains("sql"));
        assert!(md.store.get("php").is_none());
        assert!(md.store.get("vue").is_none());
    }

    #[test]
    fn php_heredoc_and_nowdoc_highlight_safely_without_scanner_ub() {
        let mut w = web();
        let mut eager = eager_highlighter(&w);
        let src = concat!(
            "<?php\n",
            "$a = <<<SQL\nSELECT 1 FROM users\nSQL;\n",
            "$b = <<<sql\nSELECT 1 FROM users\nsql;\n",
            "$c = <<<'html'\n<div class=\"ok\">hi</div>\nhtml;\n",
            "$d = \"hello $user->name {$items[0]}\\n\";\n",
            "echo $a ?>\n",
        );
        let html = w.highlight("php", src).unwrap();
        assert_eq!(html, eager.highlight("php", src).unwrap());
        assert!(
            html.contains(r#"<span class="hl-string">&lt;&lt;&lt;SQL"#),
            "expected uppercase PHP heredoc span: {html}"
        );
        assert!(
            html.contains(r#"<span class="hl-variable">user</span>"#)
                && html.contains(r#"<span class="hl-property">name</span>"#),
            "expected interpolated PHP property access: {html}"
        );
        assert!(
            html.contains(r#"<span class="hl-variable">items</span>"#)
                && html.contains(r#"<span class="hl-number">0</span>"#),
            "expected interpolated PHP subscript access: {html}"
        );
        assert!(
            html.contains(r#"<span class="hl-keyword">echo</span>"#)
                && html.contains(r#"<span class="hl-tag">?&gt;</span>"#),
            "expected automatic semicolon before PHP close tag: {html}"
        );
        assert!(w.compiled.contains("sql"), "expected lowercase sql heredoc injection");
        assert!(w.compiled.contains("html"), "expected lowercase html nowdoc injection");
    }
}
