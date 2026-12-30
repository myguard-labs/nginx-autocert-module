/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_seal — sealed records for a shared certificate store.
 * See ngx_autocert_seal.h for the contract and the record layout.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_shared.h"
#include "ngx_autocert_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>


/* 32 bytes in base64, with the one '=' that ends them */
#define NGX_AUTOCERT_SEAL_LINE_LEN     44
/* two such lines, each with CR LF */
#define NGX_AUTOCERT_SEAL_FILE_MAX     (2 * (NGX_AUTOCERT_SEAL_LINE_LEN + 2))

#define NGX_AUTOCERT_SEAL_LABEL_KEY    "nginx-autocert shared store v1 seal"
#define NGX_AUTOCERT_SEAL_LABEL_ID     "nginx-autocert shared store v1 key id"

/*
 * A new key file, until it is complete: "<name>.<16 hex digits>.new". A name
 * of more than STAGE_NAME bytes would leave too little room for the rest, so
 * its SHA-256 takes the place of "<name>.": 80 hex digits and ".new". With no
 * dot before the digits, that is never the file of a shorter name.
 */
#define NGX_AUTOCERT_SEAL_STAGE_ID     8
#define NGX_AUTOCERT_SEAL_STAGE_NAME   200
/* "<name>." or 64 hex digits, and the end of the string */
#define NGX_AUTOCERT_SEAL_STEM_LEN     (NGX_AUTOCERT_SEAL_STAGE_NAME + 2)
#define NGX_AUTOCERT_SEAL_STAGE_END    ".new"
#define NGX_AUTOCERT_SEAL_STAGE_TAG    ".autocert-stage-v1"

/* the lengths of name, key and chain in front of the sealed text */
#define NGX_AUTOCERT_SEAL_LENGTHS_LEN  12

/* everything in a record that is not name, key or chain */
#define NGX_AUTOCERT_SEAL_OVERHEAD                                            \
    (NGX_AUTOCERT_SEAL_HEADER_LEN + NGX_AUTOCERT_SEAL_NONCE_LEN               \
     + NGX_AUTOCERT_SEAL_LENGTHS_LEN + NGX_AUTOCERT_SEAL_TAG_LEN)


static u_char *
ngx_autocert_seal_put(u_char *p, uint64_t value, size_t len)
{
    size_t  i;

    for (i = len; i > 0; i--) {
        p[i - 1] = (u_char) (value & 0xff);
        value >>= 8;
    }

    return p + len;
}


static uint64_t
ngx_autocert_seal_get(const u_char *p, size_t len)
{
    size_t    i;
    uint64_t  value;

    value = 0;

    for (i = 0; i < len; i++) {
        value = (value << 8) | p[i];
    }

    return value;
}


/* A time from the header, or -1 if this host's time_t cannot hold it. */
static time_t
ngx_autocert_seal_get_time(const u_char *p)
{
    time_t    t;
    uint64_t  value;

    value = ngx_autocert_seal_get(p, 8);

    if (value > INT64_MAX) {
        return (time_t) -1;
    }

    t = (time_t) value;

    return (t < 0 || (uint64_t) t != value) ? (time_t) -1 : t;
}


void
ngx_autocert_seal_wipe_keys(ngx_autocert_seal_keys_t *keys)
{
    OPENSSL_cleanse(keys, sizeof(ngx_autocert_seal_keys_t));
}


void
ngx_autocert_seal_wipe(ngx_autocert_seal_record_t *rec)
{
    if (rec->plain.len != 0) {
        OPENSSL_cleanse(rec->plain.data, rec->plain.len);
    }

    ngx_memzero(rec, sizeof(ngx_autocert_seal_record_t));
}


/* The key ID is public, so it comes from the secret by a label of its own. */
static ngx_int_t
ngx_autocert_seal_derive(const u_char *secret, ngx_autocert_seal_key_t *key)
{
    u_char        mac[SHA256_DIGEST_LENGTH];
    unsigned int  len;

    if (HMAC(EVP_sha256(), secret, NGX_AUTOCERT_SEAL_KEY_LEN,
             (const u_char *) NGX_AUTOCERT_SEAL_LABEL_KEY,
             sizeof(NGX_AUTOCERT_SEAL_LABEL_KEY) - 1, key->secret, &len)
        == NULL
        || HMAC(EVP_sha256(), secret, NGX_AUTOCERT_SEAL_KEY_LEN,
                (const u_char *) NGX_AUTOCERT_SEAL_LABEL_ID,
                sizeof(NGX_AUTOCERT_SEAL_LABEL_ID) - 1, mac, &len)
           == NULL)
    {
        ERR_clear_error();
        return NGX_ERROR;
    }

    ngx_memcpy(key->id, mac, NGX_AUTOCERT_SEAL_KEY_ID_LEN);

    return NGX_OK;
}


ngx_int_t
ngx_autocert_seal_parse_keys(u_char *data, size_t len,
    ngx_autocert_seal_keys_t *keys, const char **err)
{
    u_char      *p, *last, *end;
    u_char       secret[ngx_base64_decoded_length(NGX_AUTOCERT_SEAL_LINE_LEN)];
    ngx_int_t    rc;
    ngx_str_t    line, out;

    ngx_memzero(keys, sizeof(ngx_autocert_seal_keys_t));

    p = data;
    last = data + len;
    *err = NULL;

    while (p < last && *err == NULL) {
        if (keys->n == 2) {
            *err = "more than two lines";
            break;
        }

        for (end = p; end < last && *end != '\n'; end++) { /* void */ }

        line.data = p;
        line.len = (size_t) (end - p);
        p = (end < last) ? end + 1 : last;

        if (line.len != 0 && line.data[line.len - 1] == '\r') {
            line.len--;
        }

        out.data = secret;
        out.len = 0;

        /* The length is fixed, so a missing or early '=' shows in out.len. */
        if (line.len != NGX_AUTOCERT_SEAL_LINE_LEN
            || ngx_decode_base64(&out, &line) != NGX_OK
            || out.len != NGX_AUTOCERT_SEAL_KEY_LEN)
        {
            *err = "a line is not 32 bytes in base64";
            break;
        }

        rc = ngx_autocert_seal_derive(secret, &keys->key[keys->n]);

        if (rc != NGX_OK) {
            *err = "OpenSSL could not derive a key";

        } else if (keys->n == 1
                   && ngx_memcmp(keys->key[0].id, keys->key[1].id,
                                 NGX_AUTOCERT_SEAL_KEY_ID_LEN)
                      == 0)
        {
            *err = "both lines hold the same key";
        }

        keys->n++;
    }

    OPENSSL_cleanse(secret, sizeof(secret));

    if (*err == NULL && keys->n == 0) {
        *err = "the file is empty";
    }

    if (*err != NULL) {
        ngx_autocert_seal_wipe_keys(keys);
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_autocert_seal_read_keys(const char *path, ngx_autocert_seal_keys_t *keys,
    ngx_log_t *log)
{
    int                   fd;
    u_char                buf[NGX_AUTOCERT_SEAL_FILE_MAX + 1];
    size_t                len;
    ssize_t               n;
    ngx_int_t             rc;
    const char           *err;
    ngx_autocert_stat_t   st;

    ngx_memzero(keys, sizeof(ngx_autocert_seal_keys_t));

    /* O_NONBLOCK: a FIFO in its place must not stall the start. */
    fd = ngx_autocert_open_file_path(path, O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, log, errno,
                      "autocert: cannot open shared store key file \"%s\"",
                      path);
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

    if (ngx_autocert_fstat(fd, &st) == -1) {
        ngx_log_error(NGX_LOG_ERR, log, errno,
                      "autocert: cannot examine shared store key file \"%s\"",
                      path);
        goto done;
    }

    if (!S_ISREG(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: shared store key file \"%s\" is not a "
                      "regular file", path);
        goto done;
    }

    if (ngx_autocert_check_owner_mode(fd, log, "shared store key file", 1)
        != NGX_OK)
    {
        goto done;
    }

    if (st.st_size > NGX_AUTOCERT_SEAL_FILE_MAX) {
        goto too_long;
    }

    /* Read to EOF even if the file changed size since the stat. */
    len = 0;
    while (len < sizeof(buf)) {
        n = ngx_autocert_read(fd, buf + len, sizeof(buf) - len);

        if (n == -1) {
            if (ngx_autocert_err_is_intr(errno)) {
                continue;
            }

            ngx_log_error(NGX_LOG_ERR, log, errno,
                          "autocert: cannot read shared store key file \"%s\"",
                          path);
            goto wipe;
        }

        if (n == 0) {
            break;
        }

        len += (size_t) n;
    }

    /* len never exceeds sizeof(buf); ">=" states that bound for analyzers */
    if (len >= sizeof(buf)) {
        goto too_long;
    }

    rc = ngx_autocert_seal_parse_keys(buf, len, keys, &err);
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: shared store key file \"%s\" is not "
                      "valid: %s", path, err);
    }

    goto wipe;

too_long:

    ngx_log_error(NGX_LOG_ERR, log, 0,
                  "autocert: shared store key file \"%s\" is too long: "
                  "it must hold one or two lines of 32 bytes in base64",
                  path);

wipe:

    OPENSSL_cleanse(buf, sizeof(buf));

done:

    (void) ngx_autocert_close(fd);

    return rc;
}


/* Write a new key to the new file `stage`. On NGX_ERROR it is gone again. */
static ngx_int_t
ngx_autocert_seal_write_stage(int dfd, const char *stage)
{
    int         fd, err;
    u_char      secret[NGX_AUTOCERT_SEAL_KEY_LEN];
    u_char      text[NGX_AUTOCERT_SEAL_LINE_LEN + 1];
    size_t      off;
    ssize_t     n;
    ngx_int_t   rc;
    ngx_str_t   in, out;

    fd = ngx_autocert_openat_mode(dfd, stage,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) {
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

    /* The umask may have removed owner bits; on Windows this sets the final
     * rights. */
    if (ngx_autocert_fchmod(fd, 0600) == -1) {
        goto done;
    }

    if (RAND_bytes(secret, sizeof(secret)) != 1) {
        ERR_clear_error();
        errno = EIO;
        goto done;
    }

    in.data = secret;
    in.len = sizeof(secret);
    out.data = text;
    ngx_encode_base64(&out, &in);
    text[NGX_AUTOCERT_SEAL_LINE_LEN] = '\n';

    for (off = 0; off < sizeof(text); off += (size_t) n) {
        n = ngx_autocert_write(fd, text + off, sizeof(text) - off);

        if (n == -1 && ngx_autocert_err_is_intr(errno)) {
            n = 0;

        } else if (n <= 0) {
            if (n == 0) {
                errno = EIO;
            }
            goto done;
        }
    }

    while (ngx_autocert_fsync(fd) == -1) {
        if (!ngx_autocert_err_is_intr(errno)) {
            goto done;
        }
    }

    rc = NGX_OK;

done:

    err = errno;

    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(text, sizeof(text));

    if (ngx_autocert_close(fd) == -1 && rc == NGX_OK) {
        err = errno;
        rc = NGX_ERROR;
    }

    if (rc != NGX_OK) {
        (void) ngx_autocert_unlinkat(dfd, stage, 0);
        errno = err;
    }

    return rc;
}


/* The part of a stage name that all starts with this key file share. */
static ngx_int_t
ngx_autocert_seal_stage_stem(u_char *stem, const char *leaf)
{
    u_char  *p, hash[SHA256_DIGEST_LENGTH];
    size_t   len;

    len = ngx_strlen(leaf);

    if (len <= NGX_AUTOCERT_SEAL_STAGE_NAME) {
        p = ngx_cpymem(stem, leaf, len);
        *p++ = '.';

    } else {
        if (SHA256((const u_char *) leaf, len, hash) == NULL) {
            ERR_clear_error();
            errno = EIO;
            return NGX_ERROR;
        }

        p = ngx_hex_dump(stem, hash, sizeof(hash));
    }

    *p = '\0';

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_seal_publish_key(int dfd, int sfd, const char *leaf)
{
    int                   err;
    u_char                id[NGX_AUTOCERT_SEAL_STAGE_ID];
    u_char                hex[2 * NGX_AUTOCERT_SEAL_STAGE_ID];
    u_char                stem[NGX_AUTOCERT_SEAL_STEM_LEN];
    u_char                stage[sizeof(stem) + sizeof(hex)
                                + sizeof(NGX_AUTOCERT_SEAL_STAGE_END)];
    ngx_int_t             rc;
    ngx_autocert_stat_t   st;

    if (ngx_autocert_seal_stage_stem(stem, leaf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* A name of its own, so that no other start writes to the same file. */
    if (RAND_bytes(id, sizeof(id)) != 1) {
        ERR_clear_error();
        errno = EIO;
        return NGX_ERROR;
    }

    (void) ngx_hex_dump(hex, id, sizeof(id));
    (void) ngx_snprintf(stage, sizeof(stage),
                        "%s%*s" NGX_AUTOCERT_SEAL_STAGE_END "%Z",
                        stem, sizeof(hex), hex);

    if (ngx_autocert_seal_write_stage(sfd, (char *) stage) != NGX_OK) {
        return NGX_ERROR;
    }

    rc = NGX_OK;
    err = 0;

    /* Unlike a rename, a link never replaces a key that is there. */
    if (ngx_autocert_linkat(sfd, (char *) stage, dfd, leaf, 0) == -1) {
        err = errno;

        /* Another start was first, and may have removed our file since. */
        rc = ngx_autocert_fstatat(dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0
             ? NGX_DECLINED : NGX_ERROR;
    }

    (void) ngx_autocert_unlinkat(sfd, (char *) stage, 0);
    errno = err;

    return rc;
}


static ngx_uint_t
ngx_autocert_seal_is_stage(const char *name, const u_char *stem)
{
    size_t  len;

    len = ngx_strlen(stem);

    if (ngx_strncmp(name, stem, len) != 0) {
        return 0;
    }

    name += len;
    len = 2 * NGX_AUTOCERT_SEAL_STAGE_ID;

    return strspn(name, "0123456789abcdef") == len
           && ngx_strcmp(name + len, NGX_AUTOCERT_SEAL_STAGE_END) == 0;
}


ngx_uint_t
ngx_autocert_seal_stage_path(ngx_str_t *path)
{
    size_t   len;
    u_char  *p, *start, *end;

    start = path->data;
    end = start + path->len;

    for (p = start; p < end; p++) {
        /* ngx_autocert_normalize_seps() folds '\\' on every platform. */
        if (*p == '/' || *p == '\\') {
            len = p - start;
            if (len == sizeof(NGX_AUTOCERT_SEAL_STAGE_DIR) - 1
#if (NGX_WIN32)
                && ngx_strncasecmp(start,
                            (u_char *) NGX_AUTOCERT_SEAL_STAGE_DIR, len) == 0
#else
                && ngx_memcmp(start, NGX_AUTOCERT_SEAL_STAGE_DIR, len) == 0
#endif
               )
            {
                return 1;
            }

            start = p + 1;
        }
    }

    return 0;
}


/* An unlabeled directory may predate this namespace. Never sweep it. */
static int
ngx_autocert_seal_stage_dir(int dfd, ngx_log_t *log, ngx_uint_t create)
{
    int         sfd, tag;
    ngx_uint_t  made = 0;

    if (create) {
        made = ngx_autocert_mkdirat(dfd, NGX_AUTOCERT_SEAL_STAGE_DIR, 0700)
               == 0;
        if (!made && errno != EEXIST) {
            return -1;
        }
    }

    sfd = ngx_autocert_openat(dfd, NGX_AUTOCERT_SEAL_STAGE_DIR,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd == -1) {
        if (made) {
            (void) ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_SEAL_STAGE_DIR,
                                         AT_REMOVEDIR);
        }
        return -1;
    }

    if (ngx_autocert_check_owner_mode(sfd, log, "shared key staging directory",
                                      1) != NGX_OK)
    {
        (void) ngx_autocert_close(sfd);
        return -1;
    }

    if (made) {
        tag = ngx_autocert_openat_mode(sfd, NGX_AUTOCERT_SEAL_STAGE_TAG,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (tag != -1) {
            (void) ngx_autocert_close(tag);
        }
    }

    return sfd;
}


/* Takes ownership of sfd. The tag and the private directory delimit cleanup. */
static void
ngx_autocert_seal_clean_stage(int sfd, const char *leaf, ngx_log_t *log)
{
    u_char                  stem[NGX_AUTOCERT_SEAL_STEM_LEN];
    ngx_autocert_dir_t     *dh;
    ngx_autocert_stat_t     st;
    ngx_autocert_dirent_t  *de;

    dh = NULL;

    if (ngx_autocert_fstatat(sfd, NGX_AUTOCERT_SEAL_STAGE_TAG, &st,
                             AT_SYMLINK_NOFOLLOW) == 0
        && S_ISREG(st.st_mode) && st.st_size == 0 && st.st_nlink == 1
        && !(st.st_mode & (S_IRWXG | S_IRWXO))
        && ngx_autocert_owner_check_at(sfd, NGX_AUTOCERT_SEAL_STAGE_TAG, &st,
                                       log) == NGX_OK
        && ngx_autocert_seal_stage_stem(stem, leaf) == NGX_OK)
    {
        dh = ngx_autocert_fdopendir(sfd);

        while (dh != NULL && (de = ngx_autocert_readdir(dh)) != NULL) {
            if (ngx_autocert_seal_is_stage(de->d_name, stem)
                && ngx_autocert_fstatat(sfd, de->d_name, &st,
                                       AT_SYMLINK_NOFOLLOW) == 0
                && S_ISREG(st.st_mode)
                && !(st.st_mode & (S_IRWXG | S_IRWXO))
                && ngx_autocert_owner_check_at(sfd, de->d_name, &st, log)
                   == NGX_OK)
            {
                (void) ngx_autocert_unlinkat(sfd, de->d_name, 0);
            }
        }
    }

    if (dh != NULL) {
        (void) ngx_autocert_closedir(dh);
    } else {
        (void) ngx_autocert_close(sfd);
    }
}


ngx_int_t
ngx_autocert_seal_make_key_file(const char *path, ngx_log_t *log,
    ngx_uint_t create)
{
    int                  dfd, sfd, err;
    char                 norm[NGX_MAX_PATH];
    char                *leaf;
    ngx_int_t            rc;
    const char          *dir;
    ngx_autocert_stat_t  st;

    /* Split the path as ngx_autocert_open_file_path() does to read it. */
    if (ngx_autocert_normalize_seps(path, norm, sizeof(norm)) != 0) {
        return NGX_ERROR;
    }

    leaf = strrchr(norm, '/');

    if (leaf == NULL) {
        leaf = norm;
        dir = ".";

    } else {
        *leaf++ = '\0';
        dir = (norm[0] == '\0') ? "/" : norm;
    }

    if (*leaf == '\0') {
        errno = EINVAL;
        return NGX_ERROR;
    }

    dfd = ngx_autocert_open_dir_path(dir, 0, 0);
    if (dfd == -1) {
        return NGX_ERROR;
    }

    rc = NGX_DECLINED;
    sfd = -1;
    err = 0;

    if (ngx_autocert_fstatat(dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        sfd = ngx_autocert_seal_stage_dir(dfd, log, 0);

    } else if (errno != ENOENT) {
        err = errno;
        rc = NGX_ERROR;

    } else if (create) {
        sfd = ngx_autocert_seal_stage_dir(dfd, log, 1);
        /*
         * A restrictive umask may prevent creation of the namespace. The
         * exclusive stage file still works, but only its creator removes it.
         */
        rc = ngx_autocert_seal_publish_key(dfd, sfd != -1 ? sfd : dfd, leaf);
        err = errno;
    }

    if (rc != NGX_ERROR) {
        if (sfd != -1) {
            ngx_autocert_seal_clean_stage(sfd, leaf, log);
            sfd = -1;
        }

        /* Also for a key we did not make: its maker may not be this far. */
        if (create && ngx_autocert_sync_dir(dfd) == -1) {
            err = errno;
            rc = NGX_ERROR;
        }
    }

    if (sfd != -1) {
        (void) ngx_autocert_close(sfd);
    }
    (void) ngx_autocert_close(dfd);
    errno = err;

    return rc;
}


size_t
ngx_autocert_seal_limit(ngx_autocert_seal_kind_e kind)
{
    switch (kind) {
    case NGX_AUTOCERT_SEAL_CERT:
        return 128 * 1024;
    case NGX_AUTOCERT_SEAL_CLAIM:
        return 32;
    case NGX_AUTOCERT_SEAL_FAILS:
        return 4;
    case NGX_AUTOCERT_SEAL_ANSWER:
        return 1024;
    default:
        return 0;
    }
}


/* A line break would let two different sets of parts give the same ID. */
static ngx_uint_t
ngx_autocert_seal_part_ok(ngx_str_t *part)
{
    size_t  i;

    for (i = 0; i < part->len; i++) {
        if (part->data[i] < 0x20) {
            return 0;
        }
    }

    return part->len != 0;
}


ngx_int_t
ngx_autocert_seal_store_key(ngx_pool_t *pool, ngx_str_t *prefix,
    ngx_autocert_seal_kind_e kind, ngx_str_t *ca, ngx_uint_t rsa,
    ngx_str_t *name, ngx_str_t *out)
{
    size_t       i, len;
    u_char       c, *p, *id;
    u_char       md[SHA256_DIGEST_LENGTH];
    const char  *what;

    if (prefix->len == 0 || prefix->len > NGX_AUTOCERT_SEAL_PREFIX_MAX) {
        return NGX_ERROR;
    }

    for (i = 0; i < prefix->len; i++) {
        c = prefix->data[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '_' || c == '-'))
        {
            return NGX_ERROR;
        }
    }

    switch (kind) {
    case NGX_AUTOCERT_SEAL_CERT:
        what = ":v1:cert:";
        break;
    case NGX_AUTOCERT_SEAL_CLAIM:
        what = ":v1:claim:";
        break;
    case NGX_AUTOCERT_SEAL_FAILS:
        what = ":v1:fails:";
        break;
    case NGX_AUTOCERT_SEAL_ANSWER:
        what = ":v1:chal";
        break;
    default:
        return NGX_ERROR;
    }

    len = prefix->len + ngx_strlen(what);

    if (kind == NGX_AUTOCERT_SEAL_ANSWER) {
        p = ngx_pnalloc(pool, len);
        if (p == NULL) {
            return NGX_ERROR;
        }

    } else {
        if (ca == NULL || name == NULL || !ngx_autocert_seal_part_ok(ca)
            || !ngx_autocert_seal_part_ok(name))
        {
            return NGX_ERROR;
        }

        id = ngx_pnalloc(pool, ca->len + sizeof("\nrsa\n") - 1 + name->len);
        if (id == NULL) {
            return NGX_ERROR;
        }

        p = ngx_cpymem(id, ca->data, ca->len);
        p = ngx_cpymem(p, rsa ? "\nrsa\n" : "\nec\n", rsa ? 5 : 4);
        p = ngx_cpymem(p, name->data, name->len);

        if (SHA256(id, (size_t) (p - id), md) == NULL) {
            ERR_clear_error();
            return NGX_ERROR;
        }

        p = ngx_pnalloc(pool, len + 2 * sizeof(md));
        if (p == NULL) {
            return NGX_ERROR;
        }

        (void) ngx_hex_dump(p + len, md, sizeof(md));
    }

    out->data = p;
    out->len = len;

    p = ngx_cpymem(p, prefix->data, prefix->len);
    ngx_memcpy(p, what, len - prefix->len);

    if (kind != NGX_AUTOCERT_SEAL_ANSWER) {
        out->len += 2 * sizeof(md);
    }

    return NGX_OK;
}


ngx_uint_t
ngx_autocert_seal_newer(ngx_autocert_seal_header_t *a,
    ngx_autocert_seal_header_t *b)
{
    if (a->not_before != b->not_before) {
        return a->not_before > b->not_before;
    }

    /* The same certificate, one of them with a repaired chain. */
    if (a->not_after != b->not_after) {
        return a->not_after > b->not_after;
    }

    return ngx_memcmp(a->generation, b->generation,
                      NGX_AUTOCERT_SEAL_GENERATION_LEN)
           > 0;
}


static ngx_uint_t
ngx_autocert_seal_dates_ok(ngx_autocert_seal_header_t *header)
{
    return header->not_before >= 0 && header->not_after >= header->not_before
           && (header->leaf_after == 0
               || header->leaf_after > header->not_after);
}


ngx_autocert_seal_rc_e
ngx_autocert_seal_read_header(ngx_str_t *in, ngx_autocert_seal_header_t *header)
{
    u_char  *p;

    ngx_memzero(header, sizeof(ngx_autocert_seal_header_t));

    p = in->data;

    /* Of a later format only its first three bytes are known. */
    if (in->len < 3 || p[0] != 'A' || p[1] != 'C' || p[2] < '1' || p[2] > '9')
    {
        return NGX_AUTOCERT_SEAL_BAD;
    }

    if (p[2] != '1') {
        return NGX_AUTOCERT_SEAL_VERSION;
    }

    if (in->len < NGX_AUTOCERT_SEAL_HEADER_LEN) {
        return NGX_AUTOCERT_SEAL_BAD;
    }

    p += 3;

    ngx_memcpy(header->key_id, p, NGX_AUTOCERT_SEAL_KEY_ID_LEN);
    p += NGX_AUTOCERT_SEAL_KEY_ID_LEN;

    ngx_memcpy(header->generation, p, NGX_AUTOCERT_SEAL_GENERATION_LEN);
    p += NGX_AUTOCERT_SEAL_GENERATION_LEN;

    header->not_before = ngx_autocert_seal_get_time(p);
    header->not_after = ngx_autocert_seal_get_time(p + 8);
    header->leaf_after = ngx_autocert_seal_get_time(p + 16);

    if (!ngx_autocert_seal_dates_ok(header)) {
        ngx_memzero(header, sizeof(ngx_autocert_seal_header_t));
        return NGX_AUTOCERT_SEAL_BAD;
    }

    return NGX_AUTOCERT_SEAL_OK;
}


/*
 * Encrypt or decrypt `len` bytes from `in` to `out`, which may be the same
 * place. Authenticated with them: the store key, then the record header. The
 * header has a fixed length, so the two cannot run into each other.
 */
static ngx_autocert_seal_rc_e
ngx_autocert_seal_crypt(ngx_autocert_seal_key_t *key, ngx_str_t *store_key,
    u_char *record, u_char *in, u_char *out, size_t len, u_char *tag, int enc)
{
    int                      n;
    EVP_CIPHER_CTX          *ctx;
    ngx_autocert_seal_rc_e   rc;

    rc = NGX_AUTOCERT_SEAL_ERROR;

    ctx = EVP_CIPHER_CTX_new();

    if (ctx == NULL
        || EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, key->secret,
                             record + NGX_AUTOCERT_SEAL_HEADER_LEN, enc)
           != 1
        || EVP_CipherUpdate(ctx, NULL, &n, store_key->data,
                            (int) store_key->len)
           != 1
        || EVP_CipherUpdate(ctx, NULL, &n, record,
                            NGX_AUTOCERT_SEAL_HEADER_LEN)
           != 1
        || EVP_CipherUpdate(ctx, out, &n, in, (int) len) != 1
        || (size_t) n != len)
    {
        goto done;
    }

    if (!enc
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                               NGX_AUTOCERT_SEAL_TAG_LEN, tag)
           != 1)
    {
        goto done;
    }

    /* GCM holds nothing back, so this writes no more text. */
    if (EVP_CipherFinal_ex(ctx, out + len, &n) != 1) {
        if (!enc) {
            rc = NGX_AUTOCERT_SEAL_BAD;
        }
        goto done;
    }

    if (enc
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                               NGX_AUTOCERT_SEAL_TAG_LEN, tag)
           != 1)
    {
        goto done;
    }

    rc = NGX_AUTOCERT_SEAL_OK;

done:

    EVP_CIPHER_CTX_free(ctx);

    if (rc != NGX_AUTOCERT_SEAL_OK) {
        /* else nginx reports the error on the next connection */
        ERR_clear_error();
    }

    return rc;
}


ngx_autocert_seal_rc_e
ngx_autocert_seal(ngx_pool_t *pool, ngx_autocert_seal_keys_t *keys,
    ngx_autocert_seal_kind_e kind, ngx_str_t *store_key,
    ngx_autocert_seal_record_t *rec, ngx_str_t *out)
{
    size_t                       max, len;
    u_char                      *p, *record, *nonce, *text;
    ngx_autocert_seal_rc_e       rc;
    ngx_autocert_seal_header_t  *header;

    header = &rec->header;

    if (keys->n == 0
        || store_key->len == 0
        || store_key->len > NGX_AUTOCERT_SEAL_STORE_KEY_MAX
        || rec->name.len == 0 || rec->key.len == 0 || rec->chain.len == 0
        || !ngx_autocert_seal_dates_ok(header))
    {
        return NGX_AUTOCERT_SEAL_BAD;
    }

    max = ngx_autocert_seal_limit(kind);

    if (max < NGX_AUTOCERT_SEAL_OVERHEAD) {
        return NGX_AUTOCERT_SEAL_BAD;       /* a kind that is not sealed */
    }

    /* Subtract one by one: a sum could wrap. */
    max -= NGX_AUTOCERT_SEAL_OVERHEAD;

    if (rec->name.len > max
        || rec->key.len > max - rec->name.len
        || rec->chain.len > max - rec->name.len - rec->key.len)
    {
        return NGX_AUTOCERT_SEAL_SIZE;
    }

    len = NGX_AUTOCERT_SEAL_LENGTHS_LEN + rec->name.len + rec->key.len
          + rec->chain.len;

    record = ngx_pnalloc(pool, NGX_AUTOCERT_SEAL_HEADER_LEN
                               + NGX_AUTOCERT_SEAL_NONCE_LEN + len
                               + NGX_AUTOCERT_SEAL_TAG_LEN);
    if (record == NULL) {
        return NGX_AUTOCERT_SEAL_ERROR;
    }

    nonce = record + NGX_AUTOCERT_SEAL_HEADER_LEN;

    if (RAND_bytes(header->generation, NGX_AUTOCERT_SEAL_GENERATION_LEN) != 1
        || RAND_bytes(nonce, NGX_AUTOCERT_SEAL_NONCE_LEN) != 1)
    {
        ERR_clear_error();
        return NGX_AUTOCERT_SEAL_ERROR;
    }

    ngx_memcpy(header->key_id, keys->key[0].id, NGX_AUTOCERT_SEAL_KEY_ID_LEN);

    p = ngx_cpymem(record, "AC1", 3);
    p = ngx_cpymem(p, header->key_id, NGX_AUTOCERT_SEAL_KEY_ID_LEN);
    p = ngx_cpymem(p, header->generation, NGX_AUTOCERT_SEAL_GENERATION_LEN);
    p = ngx_autocert_seal_put(p, (uint64_t) header->not_before, 8);
    p = ngx_autocert_seal_put(p, (uint64_t) header->not_after, 8);
    (void) ngx_autocert_seal_put(p, (uint64_t) header->leaf_after, 8);

    /* Put the text in place and encrypt it there: no second copy to wipe. */
    text = nonce + NGX_AUTOCERT_SEAL_NONCE_LEN;

    p = ngx_autocert_seal_put(text, rec->name.len, 4);
    p = ngx_autocert_seal_put(p, rec->key.len, 4);
    p = ngx_autocert_seal_put(p, rec->chain.len, 4);
    p = ngx_cpymem(p, rec->name.data, rec->name.len);
    p = ngx_cpymem(p, rec->key.data, rec->key.len);
    p = ngx_cpymem(p, rec->chain.data, rec->chain.len);

    rc = ngx_autocert_seal_crypt(&keys->key[0], store_key, record, text, text,
                                 len, p, 1);
    if (rc != NGX_AUTOCERT_SEAL_OK) {
        OPENSSL_cleanse(text, len);
        return rc;
    }

    out->data = record;
    out->len = (size_t) (p + NGX_AUTOCERT_SEAL_TAG_LEN - record);

    return NGX_AUTOCERT_SEAL_OK;
}


/* Split the opened text. The three parts must fill it exactly. */
static ngx_int_t
ngx_autocert_seal_unpack(ngx_autocert_seal_record_t *rec)
{
    size_t      i, left;
    u_char     *p, *data;
    uint64_t    len;
    ngx_str_t  *part[3];

    part[0] = &rec->name;
    part[1] = &rec->key;
    part[2] = &rec->chain;

    p = rec->plain.data;
    data = p + NGX_AUTOCERT_SEAL_LENGTHS_LEN;
    left = rec->plain.len - NGX_AUTOCERT_SEAL_LENGTHS_LEN;

    for (i = 0; i < 3; i++) {
        len = ngx_autocert_seal_get(p, 4);
        p += 4;

        if (len == 0 || len > left) {
            return NGX_ERROR;
        }

        part[i]->data = data;
        part[i]->len = (size_t) len;

        data += part[i]->len;
        left -= part[i]->len;
    }

    return left == 0 ? NGX_OK : NGX_ERROR;
}


ngx_autocert_seal_rc_e
ngx_autocert_seal_open(ngx_pool_t *pool, ngx_autocert_seal_keys_t *keys,
    ngx_autocert_seal_kind_e kind, ngx_str_t *store_key, ngx_str_t *name,
    ngx_str_t *in, ngx_autocert_seal_record_t *rec)
{
    size_t                    len;
    u_char                   *text;
    ngx_uint_t                i;
    ngx_autocert_seal_rc_e    rc;

    ngx_memzero(rec, sizeof(ngx_autocert_seal_record_t));

    rc = ngx_autocert_seal_read_header(in, &rec->header);
    if (rc != NGX_AUTOCERT_SEAL_OK) {
        return rc;
    }

    if (in->len > ngx_autocert_seal_limit(kind)) {
        rc = NGX_AUTOCERT_SEAL_SIZE;
        goto failed;
    }

    rc = NGX_AUTOCERT_SEAL_BAD;

    if (in->len < NGX_AUTOCERT_SEAL_OVERHEAD
        || store_key->len == 0
        || store_key->len > NGX_AUTOCERT_SEAL_STORE_KEY_MAX)
    {
        goto failed;
    }

    for (i = 0; i < keys->n; i++) {
        if (ngx_memcmp(keys->key[i].id, rec->header.key_id,
                       NGX_AUTOCERT_SEAL_KEY_ID_LEN)
            == 0)
        {
            break;
        }
    }

    if (i == keys->n) {
        rc = NGX_AUTOCERT_SEAL_KEY;
        goto failed;
    }

    text = in->data + NGX_AUTOCERT_SEAL_HEADER_LEN
           + NGX_AUTOCERT_SEAL_NONCE_LEN;
    len = in->len - NGX_AUTOCERT_SEAL_HEADER_LEN - NGX_AUTOCERT_SEAL_NONCE_LEN
          - NGX_AUTOCERT_SEAL_TAG_LEN;

    rec->plain.data = ngx_pnalloc(pool, len);
    if (rec->plain.data == NULL) {
        rc = NGX_AUTOCERT_SEAL_ERROR;
        goto failed;
    }
    rec->plain.len = len;

    rc = ngx_autocert_seal_crypt(&keys->key[i], store_key, in->data, text,
                                 rec->plain.data, len, text + len, 0);
    if (rc != NGX_AUTOCERT_SEAL_OK) {
        goto failed;
    }

    if (ngx_autocert_seal_unpack(rec) != NGX_OK
        || (name != NULL
            && (name->len != rec->name.len
                || ngx_memcmp(name->data, rec->name.data, name->len) != 0)))
    {
        rc = NGX_AUTOCERT_SEAL_BAD;
        goto failed;
    }

    return NGX_AUTOCERT_SEAL_OK;

failed:

    ngx_autocert_seal_wipe(rec);

    return rc;
}
