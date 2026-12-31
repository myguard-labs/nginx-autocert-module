#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Build and run the driver code that asks a shared certificate store before an
# order, takes over its record, and ends the claim.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-shared-gate.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

slice() {
	local src=$1 name start
	shift
	for name in "$@"; do
		start=$(slice_find_start "$src" "ngx_autocert_$name")
		slice_function "$src" "$start" "ngx_autocert_$name"
	done
}

driver="$root/src/ngx_autocert_driver.c"
{
	sed -n '/^#define NGX_AUTOCERT_BACKOFF_BASE    60/p
		/^#define NGX_AUTOCERT_KICK[[:space:]]/p
		/^#define NGX_AUTOCERT_PQC_\(DECLINED_HOLD\|UNKNOWN_RETRY\)[[:space:]]/p' "$driver"
	awk '/^typedef struct \{$/{block=""} {block=block $0 "\n"}
		/^} ngx_autocert_(pqc_attempt|order_answer|walk_name)_t;/{printf "%s", block}' "$driver"
	sed -n '/^#define NGX_AUTOCERT_BACKOFF_MAXSHIFT/,/^#define NGX_AUTOCERT_SHARED_TELL/p' "$driver"
	sed -n '/^#define NGX_AUTOCERT_PARKED_MAX[[:space:]]/,/^} ngx_autocert_parked_t;/p' "$driver"
	# The new-order window of runtime names.
	sed -n '/^#define NGX_AUTOCERT_RT_ORDER_MAX[[:space:]]/,/^static time_t   ngx_autocert_rt_order_ring/p' "$driver"
	awk '/^typedef struct \{$/{block=""} {block=block $0 "\n"}
		/^} ngx_autocert_rt_fail_t;/{printf "%s", block}' "$driver"
	sed -n '/^#define NGX_AUTOCERT_RT_ARI_BUCKETS[[:space:]]/,/^static ngx_autocert_rt_ari_t  \*ngx_autocert_rt_ari;/p' "$driver"
	awk '/^static struct \{$/{block=""} {block=block $0 "\n"}
		/^} ngx_autocert_(runtime_scan|shared_told);/{printf "%s", block}' "$driver"
} >"$build/shared_gate_defs.inc"
for want in 'BACKOFF_BASE ' 'SHARED_TELL ' ' ngx_autocert_parked_t;' ' ngx_autocert_walk_name_t;' ' ngx_autocert_shared_told;' \
	' ngx_autocert_rt_fail_t;' \
	'RT_ORDER_WINDOW' ' ngx_autocert_runtime_scan;' '\*ngx_autocert_rt_ari;'; do
	grep -q "$want" "$build/shared_gate_defs.inc"
done
{
	slice "$root/src/ngx_autocert_seal.c" seal_newer
	slice "$driver" backoff_delay backoff_update backoff_record backoff_hold \
		sched_classic_note sched_past_mark sched_turn_done \
		key_type_count shared_dates shared_later shared_tell shared_local shared_gate \
		order_claim order_may_commit own_token order_share_done \
		order_share order_share_confirmed order_share_ready \
		order_unshare order_refusal_wait start_order_for \
		order_launch order_publishing sched_try_variant sched_pump_runtime \
		pqc_pause pqc_resume pqc_has_names ari_enabled pqc_first_due \
		sched_pump_pqc pqc_complete order_publish order_drop_slot order_end_claim \
		order_complete order_held \
		order_imported order_issued shared_import shared_claimed \
		walk_names walk_may walk_check walk_ask walk_presentable walk_read \
		walk_servable walk_local walk_import walk_load
	sed -n '/^static ngx_autocert_shared_walk_cb_t /,/^};/p' "$driver"
	slice "$driver" \
		driver_arm driver_drop_shared driver_drop_order \
		driver_exit_process driver_reload
} >"$build/shared_gate.inc"

# The hold after a refused certificate, with real files.
{
	grep -E '^#define NGX_AUTOCERT_REFUSED_(DIR|DIR_RSA|DIR_MAX|TMP) ' "$driver"
	slice "$driver" mkdirat_secure refused_dir refused_end refused_until \
		refused_write refused_record refused_clear
} >"$build/shared_gate_refused.inc"

# The combined outage/parked case needs real tickets, resume and CA callbacks;
# the ordinary gate cases model those boundaries instead.
{
	sed -n '/^struct ngx_autocert_pqc_validation_s {/,/^};/p' "$root/src/ngx_autocert_order.c"
	grep -E '^#define NGX_AUTOCERT_ORDER_(FIN_(POLL_MAX|DELAY)|PROFILE_MEMBERS|SHARE_DELAY) ' "$root/src/ngx_autocert_order.c"
	slice "$root/src/ngx_autocert_order.c" order_dup order_domain_identifier_safe order_open \
		order_unique_member order_unique_string order_member_is order_pqc_profile_matches order_url_target \
		order_alt_url_normal order_url_escapes order_cert_url_usable order_poll_delay order_pause \
		order_classic_hold_excessive order_hold_rc order_gate order_poll_status order_poll_order_done \
		order_download order_download_done order_unpublish order_finish order_answered
	echo '#define ngx_autocert_order_resume native_resume'
	slice "$root/src/ngx_autocert_order.c" order_resume
	echo '#undef ngx_autocert_order_resume'
} >"$build/shared_gate_ca.inc"
{
	echo '#define ngx_autocert_parked_free native_parked_free'
	echo '#define ngx_autocert_parked_add native_parked_add'
	echo '#define ngx_autocert_parked_find native_parked_find'
	echo '#define ngx_autocert_parked_drop native_parked_drop'
	slice "$driver" parked_free parked_add parked_find parked_drop
	echo '#undef ngx_autocert_parked_free'
	echo '#undef ngx_autocert_parked_add'
	echo '#undef ngx_autocert_parked_find'
	echo '#undef ngx_autocert_parked_drop'
} >"$build/shared_gate_tickets.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
	export ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=1"
fi

# shellcheck disable=SC2086
"${CC:-gcc}" ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-I"$build" -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	-I"$ngx/src/event/quic" -I"$ngx/src/http" -I"$ngx/src/http/modules" \
	-I"$ngx/src/http/v2" -I"$ngx/src/http/v3" \
	"$dir/test_shared_gate.c" "$root/src/ngx_autocert_json.c" \
	"$ngx/objs/src/core/ngx_palloc.o" "$ngx/objs/src/core/ngx_string.o" \
	"$ngx/objs/src/core/ngx_inet.o" "$ngx/objs/src/core/ngx_array.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" -lcrypto -o "$build/test_shared_gate"
(cd "$build" && ./test_shared_gate)
