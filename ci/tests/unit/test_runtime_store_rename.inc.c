/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Publication without renameat2(): crashes, errors and recovery. Part of
 * test_runtime_store.c, which includes it in that mode and provides the seams.
 */

/* What is in the live dir before the update under test. */
enum { NOTHING, ONE_KEY, TWO_KEYS, TWO_LEFT_OUT, SETUPS };

static void
clear_faults(void)
{
    crash_at = crash_ops = rename_calls = flush_calls = faults = 0;
    fail_rename[0] = fail_rename[1] = fail_flush_at = 0;
}

/* The generation of the whole pair in <dir>, or -1. */
static int
pair_gen(int cfd, const char *dir, int rsa)
{
    char  key[64] = {0}, chain[256] = {0}, want_key[64], want_chain[256];
    ngx_autocert_order_t  pair;

    for (int i = 0; i < 2; i++) {
        int f = openat(cfd, in_dir(dir, pair_name[rsa][i]),
                       O_RDONLY | O_NOFOLLOW);
        if (f < 0) {
            return -1;
        }
        ssize_t n = read(f, i ? chain : key, (i ? sizeof(chain)
                                                : sizeof(key)) - 1);
        assert(n >= 0 && close(f) == 0);
    }
    for (unsigned g = 0; g < 8; g++) {
        generation(&pair, g, want_key, want_chain);
        if (strcmp(key, want_key) == 0 && strcmp(chain, want_chain) == 0) {
            return (int) g;
        }
    }
    return -1;
}

/* <name> is a file of the live dir, the old one or a kept one. */
static int
kept_name(int cfd, const char *name, int rsa)
{
    char  dir[64];
    int   found = 0;

    for (int i = -2; i <= NGX_AUTOCERT_STORE_ASIDE_MAX; i++) {
        if (i == -2) {
            snprintf(dir, sizeof(dir), "%s", LIVE);
        } else if (i == -1) {
            snprintf(dir, sizeof(dir), "%s", STAGE);
        } else {
            snprintf(dir, sizeof(dir), LIVE ".~%d~", i);
        }
        found |= name != NULL ? exists(cfd, in_dir(dir, name))
                              : pair_gen(cfd, dir, rsa) == 0;
    }
    return found;
}

/* No key is lost and the operator's file is still there. */
static void
check_nothing_lost(int cfd, int setup)
{
    if (setup >= TWO_KEYS) {
        CHECK(kept_name(cfd, NULL, 1), "the RSA pair is kept");
    }
    if (setup != NOTHING) {
        CHECK(kept_name(cfd, "README", 0), "the unknown file is kept");
    }
}

/* One whole pair in a private live dir. */
static void
check_live(int cfd, int gen)
{
    struct stat  st;

    CHECK(pair_gen(cfd, LIVE, 0) == gen, "one whole pair is live");
    if (fstatat(cfd, LIVE, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        CHECK(0, "the live dir exists");
        return;
    }
    CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700,
          "live dir mode");
    CHECK(fstatat(cfd, LIVE "/privkey.pem", &st, AT_SYMLINK_NOFOLLOW) == 0
          && (st.st_mode & 07777) == 0600, "private key mode");
}

/* The same, and no update is left open. */
static void
check_settled(int cfd, int gen)
{
    check_live(cfd, gen);
    CHECK(!exists(cfd, OLD), "no .~0~ is left");
}

static ngx_int_t
try_store(ngx_autocert_order_t *order, unsigned n)
{
    char  key[64], chain[256];

    order->key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    generation(order, n, key, chain);
    ngx_int_t rc = ngx_autocert_order_store(order);
    complete(order, rc);
    return rc;
}

static ngx_int_t
recover(ngx_cycle_t *cycle, int cfd)
{
    ngx_str_t  domain = ngx_string(LIVE);

    return ngx_autocert_order_recover(cycle->log, cfd, &domain);
}

static void
next_store(ngx_autocert_order_t *order, int cfd, int setup)
{
    CHECK(try_store(order, 2) == NGX_OK, "the next store succeeds");
    check_settled(cfd, 2);
    CHECK(!exists(cfd, STAGE), "no .tmp is left");
    check_nothing_lost(cfd, setup);
}

/* A fresh store in <base>/<n> with the live dir of <setup>. */
static int
setup_store(ngx_autocert_order_t *order, ngx_cycle_t *cycle, const char *base,
    int certbot, int setup)
{
    static unsigned  n;
    static char      path[1024];    /* the order keeps a pointer to it */

    assert(snprintf(path, sizeof(path), "%s/ren-%u", base, ++n)
           < (int) sizeof(path));
    clear_faults();
    int cfd = start_store(order, cycle, path, certbot);
    if (setup != NOTHING) {
        store_pair(order, cfd, 0, 0);
        if (setup >= TWO_KEYS) {
            store_pair(order, cfd, 1, 0);
        }
        write_text(cfd, LIVE "/README", "keep");
    }
    if (setup == TWO_LEFT_OUT) {
        make_foreign(cfd, LIVE "/privkey.rsa.pem", 0600);
    }
    clear_faults();
    return cfd;
}

/* The update dies with exit status 42 after its <k>th traced call. */
static int
crash_store(ngx_autocert_order_t *order, unsigned k)
{
    int    status;
    pid_t  pid = fork();

    assert(pid >= 0);
    if (pid == 0) {
        crash_at = k;
        (void) try_store(order, 1);
        _exit(0);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status)
           && (WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == 42));
    return WEXITSTATUS(status) == 42;
}

/* Every rename, flush and unlink, repaired by the driver's call or by store. */
static void
test_rename_crashes(const char *base, int certbot, int setup,
    ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures, k;

    for (k = 1; k < 100; k++) {
        int crashed = 0;

        for (int by_store = 0; by_store < 2; by_store++) {
            int cfd = setup_store(&order, cycle, base, certbot, setup);

            crashed = crash_store(&order, k);
            foreign_count = 0;
            int live = exists(cfd, LIVE), old = exists(cfd, OLD);
            unsigned had = failures;

            if (setup != NOTHING) {
                CHECK(pair_gen(cfd, LIVE, 0) >= 0
                      || pair_gen(cfd, OLD, 0) == 0,
                      "a whole pair survives the crash");
            }
            check_nothing_lost(cfd, setup);
            if (!by_store) {
                ngx_int_t rc = recover(cycle, cfd);

                CHECK(rc == (old && !live ? NGX_OK : NGX_DECLINED),
                      "recovery result");
                CHECK(!exists(cfd, OLD), "recovery closes the update");
                if (setup != NOTHING) {
                    int gen = pair_gen(cfd, LIVE, 0);

                    CHECK(gen == 0 || gen == 1, "a whole pair is live");
                    check_settled(cfd, gen);
                }
                check_nothing_lost(cfd, setup);
            }
            next_store(&order, cfd, setup);
            if (failures != had) {
                fprintf(stderr, "  crash after call %u, by_store %d\n", k,
                        by_store);
            }
            assert(close(cfd) == 0);
        }
        if (!crashed) {
            break;
        }
    }
    CHECK(k > (setup == NOTHING ? 2u : 5u) && k < 100, "crash points ran");
    printf("TEST rename-crash-%s-setup-%d: %s (%u points)\n",
           certbot ? "certbot" : "secure", setup,
           failures == before ? "PASS" : "FAIL", k - 1);
}

/* One rename (what 0) or directory flush (what 1) of an update fails. */
static void
test_rename_errors(const char *base, int certbot, int setup, int what,
    int err, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures, k;

    for (k = 1; k < 100; k++) {
        int cfd = setup_store(&order, cycle, base, certbot, setup);
        unsigned had = failures;

        fault_errno = err;
        if (what == 0) {
            fail_rename[0] = k;
        } else {
            fail_flush_at = k;
        }
        ngx_int_t rc = try_store(&order, 1);
        unsigned fired = faults;
        clear_faults();
        foreign_count = 0;

        CHECK(rc == NGX_OK || rc == NGX_ERROR, "store result");
        if (rc == NGX_OK && setup == TWO_LEFT_OUT) {
            /* Step 3 or 4 failed: ".~0~" keeps the left-out files. */
            check_live(cfd, 1);
        } else if (rc == NGX_OK) {
            check_settled(cfd, 1);
        } else if (setup != NOTHING) {
            check_settled(cfd, 0);
        } else {
            CHECK(!exists(cfd, LIVE), "nothing was published");
        }
        check_nothing_lost(cfd, setup);
        next_store(&order, cfd, setup);
        if (failures != had) {
            fprintf(stderr, "  %s %u fails with errno %d\n",
                    what ? "flush" : "rename", k, err);
        }
        assert(close(cfd) == 0);
        if (!fired) {
            break;
        }
    }
    CHECK(k > 1 && k < 100, "faults ran");
    printf("TEST rename-%s-%s-%s-setup-%d: %s (%u points)\n",
           what ? "flush-error" : "error", err == EIO ? "EIO" : "ENOSPC",
           certbot ? "certbot" : "secure", setup,
           failures == before ? "PASS" : "FAIL", k - 1);
}

/* The first rename of a swap moves the old pair, so the second one is next. */
static void
fail_publish_and_rollback(ngx_autocert_order_t *order, int cfd)
{
    clear_faults();
    fault_errno = EIO;
    fail_rename[0] = 2;
    fail_rename[1] = 3;
    alert_logs = 0;
    CHECK(try_store(order, 1) == NGX_ERROR, "store fails");
    CHECK(faults == 2 && alert_logs == 1, "failed rollback is an alert");
    CHECK(!exists(cfd, LIVE) && pair_gen(cfd, OLD, 0) == 0,
          "the old pair is whole under .~0~");
    clear_faults();
}

/* Errors while an interrupted update is repaired lose nothing. */
static void
test_rename_recovery_errors(const char *base, int certbot, int err,
    ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures;
    int                   status;

    /* No live dir: the old one goes back. */
    for (int what = 0; what < 2; what++) {
        int cfd = setup_store(&order, cycle, base, certbot, TWO_KEYS);

        fail_publish_and_rollback(&order, cfd);
        fault_errno = err;
        if (what == 0) {
            fail_rename[0] = 1;
        } else {
            fail_flush_at = 1;
        }
        ngx_int_t rc = recover(cycle, cfd);
        CHECK(faults == 1 && rc == (what ? NGX_OK : NGX_ERROR),
              "recovery reports a failed rename, not a failed flush");
        clear_faults();
        check_nothing_lost(cfd, TWO_KEYS);
        CHECK(recover(cycle, cfd) == (what ? NGX_DECLINED : NGX_OK),
              "the retry");
        check_settled(cfd, 0);
        next_store(&order, cfd, TWO_KEYS);
        assert(close(cfd) == 0);
    }

    /* A new live dir, and files that it lacks in the old one. */
    for (int what = 0; what < 2; what++) {
        for (unsigned k = 1; k < 20; k++) {
            int cfd = setup_store(&order, cycle, base, certbot, TWO_LEFT_OUT);
            pid_t pid = fork();

            assert(pid >= 0);
            if (pid == 0) {
                crash_after_swap = 1;
                (void) try_store(&order, 1);
                _exit(2);
            }
            assert(waitpid(pid, &status, 0) == pid);
            assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
            foreign_count = 0;
            assert(exists(cfd, OLD) && exists(cfd, LIVE));

            fault_errno = err;
            if (what == 0) {
                fail_rename[0] = k;
            } else {
                fail_flush_at = k;
            }
            (void) recover(cycle, cfd);
            unsigned fired = faults;
            clear_faults();
            CHECK(pair_gen(cfd, LIVE, 0) == 1, "the new pair stays live");
            check_nothing_lost(cfd, TWO_LEFT_OUT);
            next_store(&order, cfd, TWO_LEFT_OUT);
            assert(close(cfd) == 0);
            if (!fired) {
                CHECK(k > 1, "faults ran");
                break;
            }
        }
    }
    printf("TEST rename-recovery-errors-%s-%s: %s\n",
           err == EIO ? "EIO" : "ENOSPC", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

/* What the live name can be when ".~0~" is found. */
static void
test_rename_live_name(const char *base, int certbot, ngx_cycle_t *cycle)
{
    enum { MISSING, EMPTY, FULL, A_FILE, A_LINK, STATES };
    ngx_autocert_order_t  order;
    unsigned              before = failures;

    for (int state = 0; state < STATES; state++) {
        for (int by_store = 0; by_store < 2; by_store++) {
            int cfd = setup_store(&order, cycle, base, certbot, TWO_KEYS);
            unsigned had = failures;

            fail_publish_and_rollback(&order, cfd);
            switch (state) {
            case EMPTY:
                assert(mkdirat(cfd, LIVE, 0755) == 0);
                break;
            case FULL:
                assert(mkdirat(cfd, LIVE, 0700) == 0);
                write_text(cfd, LIVE "/privkey.pem",
                           "fixture-key-generation-0");
                break;
            case A_FILE:
                write_text(cfd, LIVE, "file");
                break;
            case A_LINK:
                assert(mkdirat(cfd, "target", 0700) == 0);
                assert(symlinkat("target", cfd, LIVE) == 0);
                break;
            }

            int bad = state == A_FILE || state == A_LINK;

            if (!by_store) {
                ngx_int_t rc = recover(cycle, cfd);

                CHECK(rc == (bad ? NGX_ERROR
                             : state == FULL ? NGX_DECLINED : NGX_OK),
                      "recovery result");
            }
            if (bad) {
                if (by_store) {
                    CHECK(try_store(&order, 2) == NGX_ERROR, "store stops");
                }
                CHECK(pair_gen(cfd, OLD, 0) == 0
                      && pair_gen(cfd, OLD, 1) == 0, "the old pairs are kept");
                if (state == A_FILE) {
                    check_text(cfd, LIVE, "file");
                } else {
                    CHECK(!exists(cfd, "target/privkey.pem"),
                          "the link is not followed");
                }
            } else if (!by_store) {
                /* FULL lacks files, so the old dir is kept as ".~1~". */
                CHECK(!exists(cfd, OLD), "no .~0~ is left");
                check_nothing_lost(cfd, TWO_KEYS);
                if (state != FULL) {
                    check_settled(cfd, 0);
                    CHECK(pair_gen(cfd, LIVE, 1) == 0, "both pairs are back");
                }
                next_store(&order, cfd, TWO_KEYS);
            } else {
                next_store(&order, cfd, TWO_KEYS);
            }
            if (failures != had) {
                fprintf(stderr, "  live state %d, by_store %d\n", state,
                        by_store);
            }
            assert(close(cfd) == 0);
        }
    }

    int cfd = setup_store(&order, cycle, base, certbot, ONE_KEY);
    ngx_str_t unsafe = ngx_string("..");

    CHECK(recover(cycle, cfd) == NGX_DECLINED, "nothing to recover");
    CHECK(ngx_autocert_order_recover(cycle->log, cfd, &unsafe) == NGX_DECLINED,
          "a name the store never writes");
    check_settled(cfd, 0);

    write_text(cfd, OLD, "file");
    CHECK(recover(cycle, cfd) == NGX_ERROR, "a file as .~0~");
    CHECK(try_store(&order, 1) == NGX_ERROR, "store stops");
    check_text(cfd, OLD, "file");
    CHECK(pair_gen(cfd, LIVE, 0) == 0, "the live pair stays");
    assert(close(cfd) == 0);
    printf("TEST rename-live-name-%s: %s\n", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

/* Two drivers, one after the other as the store lock orders them. */
static void
test_rename_two_processes(const char *base, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures;
    int                   status;
    int                   cfd = setup_store(&order, cycle, base, certbot,
                                            TWO_KEYS);

    for (unsigned n = 1; n < 6; n++) {
        fflush(stderr);
        pid_t pid = fork();

        assert(pid >= 0);
        if (pid == 0) {
            unsigned had = failures;
            store_pair(&order, cfd, n & 1, n);
            _exit(failures != had);
        }
        assert(waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "the other process stores");
        CHECK(pair_gen(cfd, LIVE, n & 1) == (int) n, "its pair is live");
        store_pair(&order, cfd, !(n & 1), n);
        CHECK(pair_gen(cfd, LIVE, 0) == (int) n
              && pair_gen(cfd, LIVE, 1) == (int) n, "both pairs are live");
        CHECK(!exists(cfd, OLD) && !exists(cfd, STAGE) && !exists(cfd, ASIDE),
              "nothing is left over");
        check_text(cfd, LIVE "/README", "keep");
    }
    assert(close(cfd) == 0);
    printf("TEST rename-two-processes-%s: %s\n",
           certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

static void
test_rename(const char *base, ngx_cycle_t *cycle)
{
    static const int  errs[] = { ENOSPC, EIO };

    for (int certbot = 0; certbot < 2; certbot++) {
        for (int setup = 0; setup < SETUPS; setup++) {
            test_rename_crashes(base, certbot, setup, cycle);
            for (int i = 0; i < 4; i++) {
                /* A first issuance has one rename. */
                test_rename_errors(base, certbot, setup, i & 1, errs[i >> 1],
                                   cycle);
            }
        }
        for (int i = 0; i < 2; i++) {
            test_rename_recovery_errors(base, certbot, errs[i], cycle);
        }
        test_rename_live_name(base, certbot, cycle);
        test_rename_two_processes(base, certbot, cycle);
    }
    clear_faults();
}
