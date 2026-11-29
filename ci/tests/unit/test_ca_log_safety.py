#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Regression controls for the maintained C-aware CA log guard."""

import importlib.util
import io
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
HELPER = Path(
    os.environ.get("CA_LOG_SAFETY_HELPER", ROOT / "ci/linter/ca_log_safety.py")
)
SPEC = importlib.util.spec_from_file_location("ca_log_safety", HELPER)
assert SPEC is not None and SPEC.loader is not None
GUARD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GUARD
SPEC.loader.exec_module(GUARD)


def error_call(value="&r->url", fmt='"%V"', name="ngx_log_error"):
    return f"{name}(NGX_LOG_ERR, r->log, 0, {fmt}, {value});"


class CALogSafetyTests(unittest.TestCase):
    def findings(self, source):
        return GUARD.scan_source(source, "fixture.c")

    def assert_unsafe(self, source, field="url"):
        findings = self.findings(source)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(
            f"unwrapped CA-controlled field {field} in ngx_log_error", findings[0]
        )

    def test_retained_fields(self):
        # Independent list: deriving this oracle from CA_FIELDS would make a
        # deleted field disappear from both the checker and its own tests.
        fields = [
            "url",
            "body_out",
            "nonce",
            "kid",
            "new_nonce_url",
            "new_account_url",
            "post_url",
            "new_order_url",
            "order_url",
            "finalize_url",
            "authz_url",
            "challenge_url",
            "cert_url",
            "cert_chain",
        ]
        for field in fields:
            for access in (
                f"&renamed->{field}",
                f"&object.{field}",
                f"p->{field}.data",
            ):
                with self.subTest(field=field, access=access):
                    self.assert_unsafe(error_call(access), field)

    def test_parenthesized_log_function_names(self):
        self.assert_unsafe(error_call(name="(ngx_log_error_core)"))
        for depth in (0, 1, 2, 16):
            name = "(" * depth + "ngx_log_error_core" + ")" * depth
            for field in (
                "url",
                "body_out",
                "nonce",
                "kid",
                "new_nonce_url",
                "new_account_url",
                "post_url",
                "new_order_url",
                "order_url",
                "finalize_url",
                "authz_url",
                "challenge_url",
                "cert_url",
                "cert_chain",
            ):
                with self.subTest(depth=depth, field=field):
                    self.assert_unsafe(error_call(f"&r->{field}", name=name), field)
        self.assert_unsafe(
            error_call(name="( /* outer */ (ngx_log_error_core) /* close */ )")
        )
        source = '\n(\n ngx_log_error_core\n)(1, log, 0, "%V", &r->url);'
        self.assertIn("fixture.c:3:", self.findings(source)[0])

    def test_parenthesized_call_exemptions_and_near_misses(self):
        for name in ("(ngx_log_error_core)", "((ngx_log_error_core))"):
            with self.subTest(name=name):
                self.assertEqual(self.findings(error_call("r->url.len", name=name)), [])
                self.assertEqual(
                    self.findings(
                        error_call("ngx_autocert_acme_log_safe(&r->url)", name=name)
                    ),
                    [],
                )
        for name in ("ngx_log_debug", "ngx_log_debug1", "ngx_log_debug_core"):
            self.assertEqual(self.findings(error_call(name=f"(({name}))")), [])
        for source in (
            "ngx_log_error_core",
            "(ngx_log_error_core)",
            "((ngx_log_error_core))",
            "ngx_log_error_core)",
            ")(ngx_log_error_core)(1, log, 0, &r->url);",
            "&ngx_log_error_core;",
            "(ngx_log_error_core + other)(1, log, 0, &r->url);",
            "(ngx_log_error_core, other)(1, log, 0, &r->url);",
            "(other + ngx_log_error_core)(1, log, 0, &r->url);",
            '"(ngx_log_error_core)(1, log, 0, &r->url);";',
            "/* (ngx_log_error_core)(1, log, 0, &r->url); */",
        ):
            with self.subTest(source=source):
                self.assertEqual(self.findings(source), [])
        self.assert_unsafe(
            error_call(name="(ngx_log_error_core)")
            + error_call(name="((ngx_log_debug1))")
        )

    def test_unary_log_function_designators(self):
        # Compiler-valid C11: taking a function address still calls that logger.
        self.assert_unsafe('(&ngx_log_error_core)(1, log, 0, "%V", &r->url);')
        for name in (
            "(&ngx_log_error_core)",
            "(*ngx_log_error_core)",
            "(*&ngx_log_error_core)",
            "(&*ngx_log_error_core)",
            "(**ngx_log_error_core)",
            "(*(&ngx_log_error_core))",
            "(&(*ngx_log_error_core))",
            "(*(&(*(&ngx_log_error_core))))",
            "( /* unary */ & (ngx_log_error_core) /* grouped */ )",
        ):
            for prefix in ("", "if (ready) ", "return "):
                with self.subTest(name=name, prefix=prefix):
                    self.assert_unsafe(prefix + error_call(name=name))
            with self.subTest(name=name):
                self.assertEqual(self.findings(error_call("r->url.len", name=name)), [])
                self.assertEqual(
                    self.findings(
                        error_call(
                            "(ngx_autocert_acme_log_safe)(pool, &r->url)", name=name
                        )
                    ),
                    [],
                )
                self.assertEqual(
                    self.findings(error_call(name=name.replace("error", "debug"))), []
                )
        source = '\n( &\n ngx_log_error_core\n)(1, log, 0, "%V", &r->url);'
        self.assertIn("fixture.c:3:", self.findings(source)[0])

    def test_unary_designator_near_misses_and_strict_wrappers(self):
        for source in (
            "&ngx_log_error_core;",
            "(&ngx_log_error_core);",
            "(*(&ngx_log_error_core));",
            'choose_log(&ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            'choose_log(*ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            '(0, &ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            '(other * ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            '(other & ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            '(*ngx_log_error_core + other)(1, log, 0, "%V", &r->url);',
            '(&ngx_log_error_core, other)(1, log, 0, "%V", &r->url);',
            'if (&ngx_log_error_core)(1, log, 0, "%V", &r->url);',
        ):
            with self.subTest(source=source):
                self.assertEqual(self.findings(source), [])
        for callee in (
            "(&ngx_autocert_acme_log_safe)",
            "(*ngx_autocert_acme_log_safe)",
            "(*(&ngx_autocert_acme_log_safe))",
            "(&(*ngx_autocert_acme_log_safe))",
            "(*callbacks->ngx_autocert_acme_log_safe)",
            "(&callbacks.ngx_autocert_acme_log_safe)",
            "choose_wrapper(&ngx_autocert_acme_log_safe)",
        ):
            with self.subTest(callee=callee):
                self.assert_unsafe(error_call(f"{callee}(pool, &r->url)"))

    def test_unary_log_calls_fail_closed(self):
        for name in ("(&ngx_log_error_core)", "(*(&ngx_log_debug1))"):
            for suffix, message in (
                ("(1, log, 0, &r->url", "unfinished log call at EOF"),
                ("(1, log, 0, &r->url;", "unfinished log call before semicolon"),
                ("(1, log, 0, &r->url]", "mismatched delimiter"),
                (
                    "(1, log, 0,\n#if REDACT\n &safe_url);",
                    "preprocessor directive inside log call",
                ),
            ):
                with (
                    self.subTest(name=name, suffix=suffix),
                    self.assertRaisesRegex(GUARD.ScanError, message),
                ):
                    self.findings(name + suffix)

    def test_wrapper_argument_is_not_direct_safe_call(self):
        self.assert_unsafe(
            'ngx_log_error_core(1, log, 0, "%V", '
            "choose_wrapper(ngx_autocert_acme_log_safe)(pool, &r->url));"
        )
        for callee in (
            "choose_wrapper(ngx_autocert_acme_log_safe)",
            "choose_wrapper((ngx_autocert_acme_log_safe))",
            "choose_wrapper(((ngx_autocert_acme_log_safe)))",
            "choose_wrapper /* comment */ (ngx_autocert_acme_log_safe)",
            "choose_wrapper()(ngx_autocert_acme_log_safe)",
            "wrappers[0](ngx_autocert_acme_log_safe)",
            "(choose_wrapper)(ngx_autocert_acme_log_safe)",
            "((choose_wrapper))(ngx_autocert_acme_log_safe)",
            "(factory->choose)(ngx_autocert_acme_log_safe)",
            "sizeof(ngx_autocert_acme_log_safe)",
            '"literal"(ngx_autocert_acme_log_safe)',
            "(fn_ptr){choose_wrapper}(ngx_autocert_acme_log_safe)",
        ):
            with self.subTest(callee=callee):
                self.assert_unsafe(error_call(f"{callee}(pool, &r->url)"))
        for keyword in ("if", "while", "switch", "for"):
            self.assert_unsafe(
                error_call(
                    f"({{{keyword} (ngx_autocert_acme_log_safe)(pool, &r->url);}})"
                )
            )

    def test_valid_grouped_call_contexts(self):
        for prefix in (
            "return ",
            "if (ready) ",
            "while (ready) ",
            "switch (ready) ",
            "for (;;) ",
            "else ",
            "do ",
        ):
            with self.subTest(prefix=prefix):
                self.assert_unsafe(prefix + error_call(name="((ngx_log_error_core))"))
        # Type names and compound-block endings are ambiguous in a lexical
        # scan: keep potential log calls visible, without granting exemptions.
        for prefix in ("(void)", "ready ? (void)", "if (ready) {} "):
            self.assert_unsafe(prefix + error_call(name="(ngx_log_error_core)"))
        for value in (
            "((ngx_autocert_acme_log_safe))(pool, &r->url)",
            "choose_wrapper((ngx_autocert_acme_log_safe)(pool, &r->url))",
            "choose_wrapper(((ngx_autocert_acme_log_safe))(pool, &r->url))",
            "({if (ready) (ngx_autocert_acme_log_safe)(pool, &r->url);})",
            "({return (ngx_autocert_acme_log_safe)(pool, &r->url);})",
        ):
            with self.subTest(value=value):
                self.assertEqual(self.findings(error_call(value)), [])
        for source in (
            'choose_log(ngx_log_error_core)(1, log, 0, "%V", &r->url);',
            'if (ngx_log_error_core)(1, log, 0, "%V", &r->url);',
        ):
            self.assertEqual(self.findings(source), [])

    def test_grouped_logs_after_external_directive_boundaries(self):
        for directive in (
            "#if ENABLE",
            "#ifdef ENABLE",
            "#ifndef ENABLE",
            "#elif ENABLE",
            "#else",
            "#endif",
            "#if (ENABLE)",
            "#if ENABLE /* trailing */",
            "#if ENABLE // trailing",
            "  /* before */ %:if ENABLE",
            "#i\\\nf EN\\\nABLE",
            "#if ENABLE /* multiline\n */",
        ):
            for depth in (1, 2):
                name = "(" * depth + "ngx_log_error_core" + ")" * depth
                source = directive + "\n" + error_call(name=name) + "\n#endif\n"
                with self.subTest(directive=directive, depth=depth):
                    self.assert_unsafe(source)
                    self.assertIn(
                        f"fixture.c:{directive.count(chr(10)) + 2}:",
                        self.findings(source)[0],
                    )

    def test_directive_boundaries_preserve_macro_and_safe_calls(self):
        for prefix in (
            "#if ENABLE\n",
            "#if ENABLE /* multiline\n */ ",
            "#define LOG(x) ",
            "#define LOG(x) \\\n ",
            "#define LOG(x) do { ",
        ):
            with self.subTest(prefix=prefix):
                self.assert_unsafe(prefix + error_call())
                self.assertEqual(
                    self.findings(
                        prefix
                        + error_call("(ngx_autocert_acme_log_safe)(pool, &r->url)")
                    ),
                    [],
                )
        for value in ("r->url.len", "ngx_autocert_acme_log_safe(pool, &r->url)"):
            self.assertEqual(
                self.findings(
                    "#if ENABLE\n" + error_call(value, name="(ngx_log_error_core)")
                ),
                [],
            )
        self.assert_unsafe(
            "#define LOG(x) do { \\\n"
            + error_call(name="((ngx_log_error_core))")
            + " } while (0)"
        )

    def test_grouped_calls_at_macro_replacement_start(self):
        for prefix in (
            "#define LOG ",
            "#define LOG(x) ",
            "#define LOG() ",
            "#define LOG(x, ...) ",
            "#define LOG \\\n ",
            "#define LOG(x) \\\n ",
            "#define LOG\\\n(x) ",
            "#define LOG/**/ ",
            "#define LOG(x /* parameter */) /* replacement */ ",
            "%:define LOG(x) ",
            "#de\\\nfine LOG(x) ",
            "# /* prefix */ define /* name */ LOG(x) ",
        ):
            for depth in (1, 2):
                name = "(" * depth + "ngx_log_error_core" + ")" * depth
                with self.subTest(prefix=prefix, depth=depth):
                    self.assert_unsafe(prefix + error_call(name=name))
                    self.assertEqual(
                        self.findings(prefix + error_call("r->url.len", name=name)),
                        [],
                    )
                    self.assertEqual(
                        self.findings(
                            prefix
                            + error_call(
                                "((ngx_autocert_acme_log_safe))(pool, &r->url)",
                                name=name,
                            )
                        ),
                        [],
                    )
            for callee in (
                "choose_wrapper(ngx_autocert_acme_log_safe)",
                "choose_wrapper((ngx_autocert_acme_log_safe))",
                "callbacks->ngx_autocert_acme_log_safe",
                "(callbacks.ngx_autocert_acme_log_safe)",
            ):
                with self.subTest(prefix=prefix, callee=callee):
                    self.assert_unsafe(prefix + error_call(f"{callee}(pool, &r->url)"))

    def test_macro_headers_keep_state_through_multiline_comments(self):
        for header, invocation in (
            ("#define LOG(x /*\n */)", "LOG(1)"),
            ("#define LOG(x, /*\n */ y)", "LOG(1, 2)"),
            ("#define LOG(/*\n */ x)", "LOG(1)"),
            ("#define /*\n */ LOG(x)", "LOG(1)"),
            ("# /*\n */ define LOG(x)", "LOG(1)"),
            ("#define LOG /*\n */", "LOG"),
            ("%:define LOG(x /*\n */)", "LOG(1)"),
            ("#define LOG(x, /*\n */ \\\n y)", "LOG(1, 2)"),
        ):
            for name in ("(ngx_log_error_core)", "((ngx_log_error_core))"):
                with self.subTest(header=header, name=name):
                    source = header + " " + error_call(name=name) + "\n" + invocation
                    self.assert_unsafe(source)
                    self.assertIn(
                        f"fixture.c:{header.count(chr(10)) + 1}:",
                        self.findings(source)[0],
                    )
                    self.assertEqual(
                        self.findings(
                            header
                            + " "
                            + error_call(
                                "((ngx_autocert_acme_log_safe))(pool, &r->url)",
                                name=name,
                            )
                            + "\n"
                            + invocation
                        ),
                        [],
                    )
                    with self.assertRaisesRegex(
                        GUARD.ScanError, "preprocessor directive inside log call"
                    ):
                        self.findings(
                            header
                            + " "
                            + error_call("\n#if REDACT\n &safe_url", name=name)
                        )

    def test_member_callees_do_not_inherit_safe_wrapper_exemption(self):
        for helper in (
            "ngx_autocert_acme_log_safe",
            "ngx_autocert_account_log_safe",
            "ngx_autocert_account_kid_log_safe",
        ):
            for access in ("callbacks->", "callbacks.", "(callbacks)->"):
                for callee in (
                    access + helper,
                    "(" + access + helper + ")",
                    "((" + access + helper + "))",
                    access + "(" + helper + ")",
                ):
                    with self.subTest(callee=callee):
                        self.assert_unsafe(error_call(f"{callee}(&r->url)"))
            for callee in (helper, f"({helper})", f"(({helper}))"):
                with self.subTest(callee=callee):
                    self.assertEqual(
                        self.findings(error_call(f"{callee}(&r->url)")), []
                    )

    def test_parenthesized_calls_fail_closed(self):
        for suffix, message in (
            ('(1, log, 0, "%V", &r->url', "unfinished log call at EOF"),
            ('(1, log, 0, "%V", &r->url;', "unfinished log call before semicolon"),
            ("(1, log, 0, &r->url]", "mismatched delimiter"),
            (
                "(1, log, 0,\n#if REDACT\n &safe_url);",
                "preprocessor directive inside log call",
            ),
        ):
            for name in ("(ngx_log_error_core)", "((ngx_log_debug1))"):
                with (
                    self.subTest(name=name, suffix=suffix),
                    self.assertRaisesRegex(GUARD.ScanError, message),
                ):
                    self.findings(name + suffix)

    def test_existing_spacing_and_continuation_controls(self):
        for value in (
            "&r->url",
            "& r->url",
            "&r -> url",
            "&r->    url",
            "&r /*x*/ -> url",
        ):
            with self.subTest(value=value):
                self.assert_unsafe(error_call(value))
        self.assert_unsafe('ngx_log_error(NGX_LOG_ERR, r->log, 0,\n "%V",\n &r->url);')
        # No arbitrary line cap: comments/formatting cannot truncate inspection.
        self.assert_unsafe(error_call("\n" * 60 + "&r->url"))

    def test_safe_wrappers(self):
        for helper in (
            "ngx_autocert_acme_log_safe",
            "ngx_autocert_account_log_safe",
            "ngx_autocert_account_kid_log_safe",
        ):
            for spelling in (helper, f"({helper})", f"(({helper}))"):
                with self.subTest(spelling=spelling):
                    self.assertEqual(
                        self.findings(error_call(f"{spelling}(pool, &r->url)")), []
                    )
            for spacing in ("", " ", "\n", " /* comment */ "):
                with self.subTest(helper=helper, spacing=spacing):
                    self.assertEqual(
                        self.findings(error_call(f"{helper}{spacing}(pool, &r->url)")),
                        [],
                    )
        # The old selftest also accepts the one-argument wrapper spelling.
        self.assertEqual(
            self.findings(error_call("ngx_autocert_acme_log_safe(&r->url)")), []
        )
        self.assertEqual(
            self.findings(error_call("ngx_autocert_acme_log_safe(p, choose(&r->url))")),
            [],
        )
        self.assert_unsafe(
            error_call("ngx_autocert_acme_log_safe(p, &r->url), &req->body_out"),
            "body_out",
        )
        self.assert_unsafe(error_call("not_ngx_autocert_acme_log_safe(p, &r->url)"))
        self.assert_unsafe(error_call("ngx_autocert_acme_log_safe, &r->url"))
        self.assert_unsafe(
            error_call("(other + ngx_autocert_acme_log_safe)(p, &r->url)")
        )

    def test_real_debug_calls_only(self):
        for name in (
            "ngx_log_debug",
            "ngx_log_debug0",
            "ngx_log_debug8",
            "ngx_log_debug_core",
        ):
            with self.subTest(name=name):
                self.assertEqual(self.findings(error_call(name=name)), [])
        for prefix in (
            "/* ngx_log_debug1(x) */ ",
            "// ngx_log_debug1(x)\n",
            '"ngx_log_debug1(x)"; ',
        ):
            with self.subTest(prefix=prefix):
                self.assert_unsafe(prefix + error_call())
        self.assert_unsafe(
            "ngx_log_error(NGX_LOG_ERR, r->log, 0, /* not ngx_log_debug */ "
            '"%V", &r->url);'
        )

    def test_format_string_fake_wrapper(self):
        self.assert_unsafe(error_call(fmt='"ngx_autocert_acme_log_safe(%V"'))

    def test_format_string_comment_open(self):
        self.assert_unsafe(error_call(fmt='"autocert: /* ACME URL %V"'))

    def test_comments_cannot_impersonate_wrappers(self):
        self.assert_unsafe(
            error_call("/* ngx_autocert_acme_log_safe(pool, */ &r->url /* ) */")
        )
        self.assert_unsafe(error_call("// ngx_autocert_acme_log_safe(pool,\n &r->url"))

    def test_comment_state_before_log_and_terminators(self):
        source = """/* A comment starts outside any call.
        ngx_log_error(1, log, 0, "fake ;", ngx_autocert_acme_log_safe(
        */
        ngx_log_error(NGX_LOG_ERR, log, 0, "url ; ) /* %V",
            /* ; fake terminator */ &r->url); /* trailing */
        ngx_log_debug1(1, log, 0, "%V", &r->url);
        """
        self.assert_unsafe(source)
        self.assertIn("fixture.c:4:", self.findings(source)[0])
        self.assert_unsafe(
            error_call()
            + " /* trailing */\n"
            + error_call("ngx_autocert_acme_log_safe(&r->url)")
        )

    def test_adjacent_and_nested_calls(self):
        self.assert_unsafe(error_call(name="ngx_log_debug1") + error_call())
        self.assert_unsafe(
            error_call("ngx_autocert_acme_log_safe(&r->url)") + error_call()
        )
        nested = error_call(error_call().removesuffix(";"), name="ngx_log_debug1")
        self.assert_unsafe(nested)

    def test_valid_literals_and_validated_members(self):
        source = r"""char c = '\''; char d = '"'; char p = ')';
        const char *s = "escaped \" /* ngx_log_error( &r->url )";
        ngx_log_error(NGX_LOG_ERR, log, 0, "/* fake ); */ ngx_log_debug1( %V",
            &r->host, &r->uri, &r->method, r->status, r->url.len,
            &order->token, &order->keyauth, &order->dns_txt_value, order->retry_after);
        /* ngx_log_error(1, log, 0, "%V", &r->url); */
        // ngx_log_error(1, log, 0, "%V", &r->url);
        """
        self.assertEqual(self.findings(source), [])
        self.assertEqual(self.findings(error_call("&safe_url, &safe_body")), [])

    def test_line_splicing_precedes_lexing(self):
        self.assert_unsafe('ngx_log_er\\\nror(1, log, 0, "%V", &r->u\\\nrl);')
        self.assertEqual(self.findings("// continued \\\n" + error_call()), [])
        self.assert_unsafe("/* hidden *\\\n/\n" + error_call())

    def test_alternative_closing_conditional_branches(self):
        source = """ngx_log_error_core(NGX_LOG_ERR, log, 0, "%V",
#if REDACT
 &safe_url);
#else
 &r->url);
#endif"""
        with self.assertRaisesRegex(
            GUARD.ScanError, "preprocessor directive inside log call"
        ):
            self.findings(source)

    def test_internal_directives_fail_closed(self):
        for directive in (
            "#if REDACT",
            "#ifdef REDACT",
            "#ifndef REDACT",
            "#elif REDACT",
            "#else",
            "#endif",
            "#define ARG safe",
            "#include <args.h>",
            "  /* before */ #if REDACT",
            "%:if REDACT",
            "#i\\\nf REDACT",
        ):
            for prefix in ("", "ngx_autocert_acme_log_safe(pool, "):
                source = (
                    'ngx_log_error(1, log, 0, "%V", '
                    + prefix
                    + "\n"
                    + directive
                    + "\n &r->url);"
                )
                with (
                    self.subTest(directive=directive, prefix=prefix),
                    self.assertRaisesRegex(
                        GUARD.ScanError, "preprocessor directive inside log call"
                    ),
                ):
                    self.findings(source)

    def test_external_directives_and_near_misses(self):
        safe = error_call("&safe_url")
        self.assertEqual(
            self.findings("#if REDACT\n" + safe + "\n#else\n" + safe + "\n#endif"), []
        )
        self.assert_unsafe(
            "#if REDACT\n" + safe + "\n#else\n" + error_call() + "\n#endif"
        )
        self.assertEqual(
            self.findings("#define LOG(x) ngx_log_error(1, log, 0, #x);"), []
        )
        self.assertEqual(
            self.findings(error_call("&safe_url", fmt='"#if ) %:else"')), []
        )
        self.assertEqual(self.findings("/*\n#if FAKE\n*/\n" + safe), [])
        # A multiline comment retains logical line breaks before a directive.
        with self.assertRaisesRegex(
            GUARD.ScanError, "preprocessor directive inside log call"
        ):
            self.findings(
                "ngx_log_error(1, log, 0, /* note\n */ #if REDACT\n &safe_url);"
            )

    def test_malformed_input_fails_closed(self):
        for source, message in (
            ("/* unfinished", "unterminated C comment"),
            ('"unfinished', "unterminated C literal"),
            ('"bad\nliteral"', "newline in C literal"),
            ('ngx_log_error(1, log, 0, "%V", &r->url', "unfinished log call at EOF"),
            (
                'ngx_log_error(1, log, 0, "%V", &r->url;',
                "unfinished log call before semicolon",
            ),
            ("ngx_log_error(1, log, 0, &r->url]", "mismatched delimiter"),
        ):
            with (
                self.subTest(source=source),
                self.assertRaisesRegex(GUARD.ScanError, message),
            ):
                self.findings(source)

    def test_cli_resets_state_per_file_and_reports_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "first.c", root / "second.c"
            first.write_text("// comment without a final newline", encoding="utf-8")
            second.write_text(error_call("&req->body_out"), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(HELPER), str(first), str(second)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(
                f"{second}:1: unwrapped CA-controlled field body_out", result.stdout
            )
            first.write_text("/* unfinished", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(HELPER), str(first), str(second)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("cannot inspect C: unterminated C comment", result.stdout)
            self.assertIn("unwrapped CA-controlled field body_out", result.stdout)

    def test_main_io_errors_and_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            path = Path(tmp) / "input.c"
            self.assertEqual(GUARD.main([]), 2)
            self.assertEqual(GUARD.main([str(path)]), 2)
            path.write_bytes(b"\xff")
            self.assertEqual(GUARD.main([str(path)]), 2)
            path.write_text(error_call(name="ngx_log_debug1"), encoding="utf-8")
            self.assertEqual(GUARD.main([str(path)]), 0)
            path.write_text(error_call(), encoding="utf-8")
            self.assertEqual(GUARD.main([str(path)]), 1)
            path.write_text("/* broken", encoding="utf-8")
            self.assertEqual(GUARD.main([str(path)]), 2)
            path.write_text("ngx_log_error(1, log, 0,\n#if REDACT\n &safe_url);")
            self.assertEqual(GUARD.main([str(path)]), 2)

    def test_script_entrypoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.c"
            path.write_text(error_call(name="ngx_log_debug1"), encoding="utf-8")
            with (
                patch.object(sys, "argv", [str(HELPER), str(path)]),
                redirect_stdout(io.StringIO()),
                self.assertRaises(SystemExit) as stopped,
            ):
                runpy.run_path(str(HELPER), run_name="__main__")
            self.assertEqual(stopped.exception.code, 0)

    def test_shell_selection_and_helper_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "ci/linter").mkdir(parents=True)
            (root / "ci/linter/lib.sh").write_bytes(
                (ROOT / "ci/linter/lib.sh").read_bytes()
            )
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            fixture = root / "src/fixture.c"
            for source, expected in (
                (error_call(), 1),
                (error_call(name="ngx_log_debug1"), 0),
                ("/* broken", 2),
            ):
                fixture.write_text(source, encoding="utf-8")
                result = subprocess.run(
                    [
                        "bash",
                        str(ROOT / "ci/linter/lint-ca-log-safety.sh"),
                        "src/fixture.c",
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    result.returncode, expected, result.stdout + result.stderr
                )
            result = subprocess.run(
                ["bash", str(ROOT / "ci/linter/lint-ca-log-safety.sh"), "README.md"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("no C files to check", result.stdout)


if __name__ == "__main__":
    unittest.main()
