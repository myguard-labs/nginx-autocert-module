#!/usr/bin/env bash
# Build and run the protocol of a shared store against a fake Redis client, with
# the real sealing code. The Lua scripts themselves need a real Redis.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-shared-store.XXXXXX")
trap 'rm -rf -- "$build"' EXIT

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${san_flags[@]}" -D_GNU_SOURCE -Wall -Wextra \
	-Werror -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	-ffunction-sections -fdata-sections -Wl,--gc-sections \
	"$dir/test_shared_store.c" "$root/src/ngx_autocert_shared_store.c" \
	"$root/src/ngx_autocert_seal.c" "$root/src/ngx_autocert_alpn.c" \
	"$ngx/objs/src/core/ngx_string.o" "$ngx/objs/src/core/ngx_inet.o" \
	"$ngx/objs/src/core/ngx_rbtree.o" -lcrypto -o "$build/test_shared_store"
"$build/test_shared_store"

# Opt in to running the production Lua against a disposable Unix-socket Redis.
if [[ ${SHARED_STORE_REDIS:-0} == 1 ]]; then
	python3 - "$root/src/ngx_autocert_shared_store.c" "$build" <<'PY'
import ast
import re
import subprocess
import sys
import time
from pathlib import Path

source = Path(sys.argv[1]).read_text()
build = Path(sys.argv[2])
sock = build / "redis.sock"


def strings(text):
    return "".join(ast.literal_eval(s) for s in re.findall(r'"[^"\n]*"', text))


prune = re.search(r"^#define NGX_AUTOCERT_SHARED_PRUNE [^\n]*\n(.*?)\n\n", source, re.M | re.S)
assert prune is not None, "missing prune script prefix"
for kind in ("add", "renew", "read"):
    body = re.search(rf"ngx_autocert_shared_{kind}_script = ngx_string\((.*?)\);", source, re.S)
    assert body is not None and "NGX_AUTOCERT_SHARED_PRUNE" in body[1], kind
    (build / f"{kind}.lua").write_text(strings(prune[1]) + strings(body[1]))
for kind in ("headers", "look", "publish", "claim", "extend", "end", "hold",
             "success"):
    body = re.search(rf"ngx_autocert_shared_{kind}_script = ngx_string\((.*?)\);", source, re.S)
    assert body is not None, kind
    (build / f"{kind}.lua").write_text(strings(body[1]))


def redis(*args):
    return subprocess.check_output(
        ["redis-cli", "-e", "--raw", "-s", str(sock), *args], text=True, timeout=5
    ).strip().splitlines()


def script(kind, key, *args):
    return redis("--eval", str(build / f"{kind}.lua"), key, ",", *args)


key = "autocert:v1:chal"
with (build / "redis.log").open("w") as log:
    server = subprocess.Popen(
        ["redis-server", "--port", "0", "--unixsocket", str(sock), "--unixsocketperm",
         "700", "--save", "", "--appendonly", "no", "--dir", str(build)],
        stdout=log, stderr=subprocess.STDOUT,
    )
    try:
        until = time.monotonic() + 5
        while time.monotonic() < until and server.poll() is None and not sock.exists():
            time.sleep(0.02)
        assert sock.exists(), (build / "redis.log").read_text()
        assert redis("PING") == ["PONG"]
        version = next(line for line in redis("INFO", "server") if line.startswith("redis_version:"))

        assert script("add", key, "first", "90000", "64") == ["1", "first"]
        second = script("add", key, "second", "90000", "64")
        assert second[0] == "1" and set(second[1:]) == {"first", "second"}, second
        assert script("renew", key, "first", "120000") == ["1"]
        assert 90_000 < int(redis("PTTL", key)[0]) <= 120_000
        assert int(redis("ZSCORE", key, "first")[0]) > int(redis("ZSCORE", key, "second")[0])

        assert redis("ZADD", key, "0", "first") == ["0"]
        assert script("renew", key, "first", "90000") == ["0"], "renew resurrected expired member"
        assert script("read", key, "64") == ["second"]
        assert redis("ZREM", key, "second") == ["1"]
        assert script("renew", key, "first", "90000") == ["0"]
        assert script("read", key, "64") == []

        for i in range(64):
            member = f"member-{i:02}"
            result = script("add", key, member, "90000", "64")
            assert result[0] == "1" and member in result[1:] and len(result) == i + 2, result
        before = set(script("read", key, "64"))
        assert len(before) == 64 and script("add", key, "overflow", "90000", "64") == ["0"]
        assert set(script("read", key, "64")) == before
        assert redis("ZCARD", key) == ["64"]
        assert redis("ZADD", key, "0", "expired") == ["1"]
        assert set(script("read", key, "64")) == before
        assert redis("ZCARD", key) == ["64"]
        assert redis("DEL", key) == ["1"]

        assert script("add", key, "unwatched", "1000", "64") == ["1", "unwatched"]
        until = time.monotonic() + 3
        while time.monotonic() < until and redis("EXISTS", key) == ["1"]:
            time.sleep(0.05)
        assert redis("EXISTS", key) == ["0"], "unwatched key did not expire"
        # a claim: a late request of an earlier claim must not change it
        def scripted(kind, keys, *args):
            return redis("--eval", str(build / f"{kind}.lua"), *keys, ",", *args)

        def owner(session, number):
            return session * 32 + f"{number:016x}"

        name, count = "autocert:v1:claim:a", "autocert:v1:fails:a"
        first, second, third = (owner("a", n) for n in (9, 10, 16))
        assert script("claim", name, first, "90000") == ["1", "0"]
        assert script("claim", name, first, "90000") == ["1", "0"], "a claim sent twice"
        held = script("claim", name, owner("b", 11), "90000")
        assert held[0] == "0" and 0 < int(held[1]) <= 90_000, held
        # the end of the first claim is late, the session takes the name again
        assert script("claim", name, second, "90000") == ["1", "0"], "own claim not taken over"
        assert script("end", name, first, "0") == ["0"]
        assert script("extend", name, first, "120000") == ["0"]
        assert scripted("hold", (name, count), first, "5000", "1", "9000") == ["0"]
        assert scripted("success", (name, count), first) == ["0"]
        assert redis("GET", name) == [second] and redis("EXISTS", count) == ["0"]
        assert int(redis("PTTL", name)[0]) <= 90_000
        # the claim itself is late: it does not go back to the older number
        assert script("claim", name, third, "90000") == ["1", "0"]
        assert script("claim", name, second, "90000")[0] == "0"
        assert redis("GET", name) == [third]
        # the owner still ends and holds its own claim
        assert script("extend", name, third, "120000") == ["1"]
        assert scripted("hold", (name, count), third, "5000", "1", "9000") == ["1"]
        assert redis("GET", name) == ["hold"] and redis("GET", count) == ["1"]
        assert script("claim", name, owner("a", 17), "90000")[0] == "0", "claim over a hold"
        assert redis("PERSIST", name) == ["1"]
        assert script("claim", name, owner("a", 18), "90000") == ["1", "0"], "value without expiry"
        assert scripted("success", (name, count), owner("a", 18)) == ["1"]
        assert redis("EXISTS", name, count) == ["0"]
        assert script("claim", name, owner("b", 1), "90000") == ["1", "0"]
        assert script("end", name, owner("b", 1), "0") == ["1"]
        assert redis("EXISTS", name) == ["0"]

        # the walk: no record, a short one, a long one, and another type
        long = "x" * 51 + "y" * 100
        assert redis("SET", "short", "abc") == ["OK"] and redis("SET", "long", long) == ["OK"]
        assert redis("SADD", "set", "member") == ["1"]
        keys = ("short", "none", "set", "long")
        headers = redis("--eval", str(build / "headers.lua"), *keys)
        assert headers == ["abc", "", "", "x" * 51], headers
        nil = subprocess.check_output(
            ["redis-cli", "-e", "--no-raw", "-s", str(sock), "--eval", str(build / "look.lua"),
             "none", ",", "50"], text=True, timeout=5)
        assert nil.strip() == "(nil)", nil
        assert script("look", "long", "131072") == [long]
        assert script("look", "long", "50") == [long[:51]]
        # the client reads the code of the error
        refused = subprocess.run(
            ["redis-cli", "-e", "--raw", "-s", str(sock), "--eval", str(build / "look.lua"),
             "set", ",", "50"], capture_output=True, text=True, timeout=5)
        said = (refused.stdout + refused.stderr).strip()
        assert refused.returncode != 0, "a value of another type is no error"
        assert said.removeprefix("(error) ").startswith("WRONGTYPE"), said

        # publish: record, generation, TTL, whether seen, the 11 bytes before it
        head, generation = "AC1" + "k" * 8, "g" * 16
        record = head + generation + "-new"

        def publish(key, seen_generation, present, seen_head):
            return script("publish", key, seen_generation, record, "60000",
                          present, seen_head)

        # a value that is not a string counts as an empty record
        assert redis("HSET", "hash", "field", "value") == ["1"]
        assert publish("hash", "", "0", "") == ["0"], "seen as absent"
        assert publish("hash", generation, "1", head) == ["0"], "seen as a record"
        assert redis("TYPE", "hash") == ["hash"]
        assert publish("hash", "", "1", "") == ["1"], "another type stays"
        assert redis("GET", "hash") == [record]
        # a record that arrived in between is kept
        other = head + "h" * 16 + "-peer"
        assert redis("SET", "raced", other) == ["OK"]
        assert publish("raced", "", "1", "") == ["0"]
        assert publish("raced", "", "0", "") == ["0"]
        assert publish("raced", generation, "1", head) == ["0"]
        assert redis("GET", "raced") == [other], "a publication was overwritten"
        assert publish("raced", "h" * 16, "1", head) == ["1"]
        assert publish("absent", "", "0", "") == ["1"]

        print(f"ok: {version}, claims, walk, add snapshots, renewal, lease lapse, remove, cap and idle expiry")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
PY
fi
