"""Exercise the shared TLS capability probe with real PE DLL imports/exports."""

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

EXPORTS = {
    "ssl": (
        "SSL_CTX_set1_requested_trust_anchors",
        "SSL_set1_requested_trust_anchors",
        "SSL_peer_matched_trust_anchor",
        "SSL_get0_peer_available_trust_anchors",
    ),
    "crypto": (
        "OSSL_MTC_CA_parse_certificates",
        "OSSL_MTC_CA_get0_id",
        "X509_STORE_trust_mtc_ca",
        "OSSL_MTC_CA_free",
        "OSSL_MTC_CA_load_landmarks",
        "OSSL_MTC_CA_add_subtree_hash",
    ),
}
REQUIRED = {
    "ssl": ("SSL_CTX_new",),
    "crypto": (
        "X509_STORE_new",
        "OpenSSL_version_num",
        "ERR_set_mark",
        "ERR_pop_to_mark",
        "ERR_clear_error",
        "EVP_KEM_fetch",
        "EVP_SIGNATURE_fetch",
        "EVP_KEM_free",
        "EVP_SIGNATURE_free",
        "EVP_PKEY_CTX_new_from_name",
        "EVP_PKEY_paramgen_init",
        "EVP_PKEY_CTX_set_group_name",
        "EVP_PKEY_paramgen",
        "EVP_PKEY_is_a",
        "EVP_PKEY_free",
        "EVP_PKEY_CTX_free",
    ),
}


def build_and_run(args, build):
    fixture = Path(__file__).with_suffix(".c").resolve()
    nginx = build / "include"
    (nginx / "openssl").mkdir(parents=True)
    (nginx / "openssl" / "mtc.h").write_text("/* APIs are looked up at runtime. */\n")
    (nginx / "ngx_config.h").write_text(
        "#include <windows.h>\n#include <stdint.h>\n"
        "#define NGX_WIN32 1\n#define NGX_AUTOCERT_STATIC_OPENSSL 0\n"
        "#define TLSEXT_TYPE_trust_anchors 1\n"
        "#define NID_mtcProof_draft_experimental 1\n"
    )
    includes = [nginx, args.openssl_include, args.source.parent]
    msvc = args.toolchain == "msvc"
    lld_link = shutil.which("lld-link") if msvc else None
    if msvc:
        if lld_link is None:
            raise SystemExit("MSVC forwarded DLL fixtures require lld-link on PATH")
        base = [args.cc, "/nologo", "/O2", "/W4", "/WX"]
        base += [f"/I{path}" for path in includes]
    else:
        base = [args.cc, "-O2", "-Wall", "-Wextra", "-Werror"]
        base += [f"-I{path}" for path in includes]

    def run(command, cwd=build, *, check=True):
        print(f"[{cwd.name}] {subprocess.list2cmdline(map(str, command))}", flush=True)
        return subprocess.run(command, cwd=cwd, check=check).returncode

    def make_dll(path, kind, exports, mode):
        dll = f"caps_{kind}.dll"
        definition = path / f"caps_{kind}.def"
        aliases = {name: "fixture_optional" for name in exports}
        if mode == "missing":
            del aliases[exports[0]]
        elif mode == "forwarded":
            name = exports[0]
            aliases[name] = f"caps_other.{name}"
        definition.write_text(
            f"LIBRARY {dll}\nEXPORTS\n"
            + "".join(f"    {name}\n" for name in REQUIRED.get(kind, ()))
            + "".join(f"    {name}={alias}\n" for name, alias in aliases.items())
        )
        macro = f"FIXTURE_{kind.upper()}"
        if lld_link is not None and mode == "forwarded":
            # LINK rejects these mixed exports with LNK2001. Only the two
            # forwarder fixtures use LLD; their MSVC objects need no CRT.
            obj = f"caps_{kind}.obj"
            run(
                [
                    *base,
                    f"/D{macro}",
                    "/c",
                    fixture,
                    f"/Fo{obj}",  # codespell:ignore fo
                ],
                path,
            )
            run(
                [
                    lld_link,
                    "/dll",
                    "/noentry",
                    "/nodefaultlib",
                    f"/def:{definition}",
                    f"/out:{dll}",
                    obj,
                ],
                path,
            )
        elif msvc:
            run(
                [
                    *base,
                    f"/D{macro}",
                    "/LD",
                    fixture,
                    f"/Fe{dll}",
                    "/link",
                    f"/DEF:{definition}",
                ],
                path,
            )
        else:
            run(
                [
                    *base,
                    f"-D{macro}",
                    "-shared",
                    fixture,
                    definition,
                    f"-Wl,--out-implib,libcaps_{kind}.a",
                    "-o",
                    dll,
                ],
                path,
            )

    modes = (
        ("complete", "complete"),
        ("missing", "complete"),
        ("complete", "missing"),
        ("forwarded", "complete"),
        ("complete", "forwarded"),
    )
    complete = build / "complete-complete"
    complete.mkdir()
    for kind, exports in EXPORTS.items():
        make_dll(complete, kind, exports, "complete")

    exe = "test_tls_caps_windows.exe"
    if msvc:
        run(
            [
                *base,
                fixture,
                args.source,
                "caps_ssl.lib",
                "caps_crypto.lib",
                f"/Fe{exe}",
            ],
            complete,
        )
    else:
        run(
            [
                *base,
                fixture,
                args.source,
                "-L.",
                "-lcaps_ssl",
                "-lcaps_crypto",
                "-o",
                exe,
            ],
            complete,
        )

    failure = False
    for ssl, crypto in modes:
        path = build / f"{ssl}-{crypto}"
        if path != complete:
            path.mkdir()
            shutil.copyfile(complete / exe, path / exe)
            for kind, mode in (("ssl", ssl), ("crypto", crypto)):
                if mode == "complete":
                    dll = f"caps_{kind}.dll"
                    shutil.copyfile(complete / dll, path / dll)
                else:
                    make_dll(path, kind, EXPORTS[kind], mode)
                if mode == "forwarded":
                    make_dll(path, "other", (EXPORTS[kind][0],), "complete")
        if run([*args.runner, path / exe, ssl, crypto], path, check=False):
            failure = True

    return int(failure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", required=True, choices=("msvc", "mingw"))
    parser.add_argument("--cc", required=True)
    parser.add_argument(
        "--openssl-include", type=lambda p: Path(p).resolve(), required=True
    )
    root = Path(__file__).resolve().parents[3]
    parser.add_argument(
        "--source",
        type=lambda p: Path(p).resolve(),
        default=root / "src" / "ngx_autocert_tls_caps.c",
    )
    parser.add_argument("--runner", action="append", default=[])
    parser.add_argument("--build-dir", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    if args.build_dir is not None:
        args.build_dir.mkdir()
        return build_and_run(args, args.build_dir)
    with tempfile.TemporaryDirectory(prefix="autocert-tls-caps-") as temp:
        return build_and_run(args, Path(temp))


if __name__ == "__main__":
    raise SystemExit(main())
