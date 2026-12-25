/**
 * store.c — PlayOS shared durable store (Sprint 102)
 *
 * Envelope: {"format":"playos-store","v":1,"crc32":"XXXXXXXX","data":<json>}
 * CRC32 covers the exact bytes of <json>. Writes are temp+fsync+rename with
 * two backup generations (.bak newest, .prev older); corrupt files are
 * quarantined as .bad (previous .bad preserved as .bad.1).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "playos-runtime/store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define STORE_ENVELOPE_OVERHEAD 128U

enum env_parse {
    ENV_OK = 0,
    ENV_NOT_ENVELOPE,
    ENV_INVALID,
    ENV_VERSION
};

uint32_t
playos_store_crc32(const void *data, size_t len)
{
    const unsigned char *p = data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
    }
    return ~crc;
}

static void
store_log(struct playos_store *st, const char *fmt, ...)
{
    char line[512];
    va_list ap;
    if (!st || !st->log_fn)
        return;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    st->log_fn(st->log_uc, line);
}

static void
set_detail(char *detail, size_t detail_sz, const char *msg)
{
    if (detail && detail_sz)
        snprintf(detail, detail_sz, "%s", msg ? msg : "");
}

static const char *
skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
        p++;
    return p;
}

/* Parse a JSON string starting at p=='"'; returns pointer after closing quote. */
static const char *
string_end(const char *p, const char *end)
{
    if (p >= end || *p != '"')
        return NULL;
    p++;
    while (p < end) {
        if (*p == '\\') {
            p += 2;
            if (p > end)
                return NULL;
            continue;
        }
        if (*p == '"')
            return p + 1;
        p++;
    }
    return NULL;
}

/* Returns pointer just past one JSON value (object/array/string/primitive). */
static const char *
value_end(const char *p, const char *end)
{
    p = skip_ws(p, end);
    if (p >= end)
        return NULL;
    if (*p == '"')
        return string_end(p, end);
    if (*p == '{' || *p == '[') {
        char open = *p;
        char close = open == '{' ? '}' : ']';
        int depth = 0;
        while (p < end) {
            if (*p == '"') {
                p = string_end(p, end);
                if (!p)
                    return NULL;
                continue;
            }
            if (*p == open)
                depth++;
            else if (*p == close) {
                depth--;
                if (depth == 0)
                    return p + 1;
            }
            p++;
        }
        return NULL;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
        p++;
    return p;
}

static int
hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static enum env_parse
parse_envelope(const char *buf, size_t len, const char **data_out,
               size_t *data_len_out, char *detail, size_t detail_sz)
{
    const char *end = buf + len;
    const char *p = skip_ws(buf, end);
    const char *data = NULL;
    size_t data_len = 0;
    int seen_format = 0, seen_v = 0, seen_crc = 0, seen_data = 0;
    uint32_t want_crc = 0;
    int version = 0;

    if (p >= end || *p != '{')
        return ENV_INVALID;
    p = skip_ws(p + 1, end);
    while (p < end && *p != '}') {
        const char *kstart = p;
        p = string_end(p, end);
        if (!p)
            return ENV_INVALID;
        size_t klen = (size_t)(p - kstart - 2);
        const char *key = kstart + 1;
        p = skip_ws(p, end);
        if (p >= end || *p != ':')
            return ENV_INVALID;
        p = skip_ws(p + 1, end);
        const char *vstart = p;
        const char *vend = value_end(p, end);
        if (!vend)
            return ENV_INVALID;
        size_t vlen = (size_t)(vend - vstart);
        if (klen == 6 && strncmp(key, "format", 6) == 0) {
            seen_format = 1;
            if (vlen != 14 || strncmp(vstart, "\"playos-store\"", 14) != 0)
                return ENV_INVALID;
        } else if (klen == 1 && key[0] == 'v') {
            seen_v = 1;
            if (vlen <= 0 || vlen > 4)
                return ENV_INVALID;
            for (size_t i = 0; i < vlen; i++) {
                if (vstart[i] < '0' || vstart[i] > '9')
                    return ENV_INVALID;
                version = version * 10 + (vstart[i] - '0');
            }
        } else if (klen == 5 && strncmp(key, "crc32", 5) == 0) {
            seen_crc = 1;
            if (vlen != 10 || vstart[0] != '"' || vstart[9] != '"')
                return ENV_INVALID;
            for (int i = 1; i <= 8; i++) {
                int h = hexval(vstart[i]);
                if (h < 0)
                    return ENV_INVALID;
                want_crc = (want_crc << 4) | (uint32_t)h;
            }
        } else if (klen == 4 && strncmp(key, "data", 4) == 0) {
            seen_data = 1;
            data = vstart;
            data_len = vlen;
        }
        p = skip_ws(vend, end);
        if (p < end && *p == ',') {
            p = skip_ws(p + 1, end);
            continue;
        }
        if (p < end && *p == '}')
            break;
        return ENV_INVALID;
    }
    if (!seen_format) {
        if (seen_v && version != 1)
            return ENV_INVALID;
        return ENV_NOT_ENVELOPE;
    }
    if (seen_v && version != 1)
        return ENV_VERSION;
    if (!seen_v || !seen_crc || !seen_data || !data || data_len == 0) {
        set_detail(detail, detail_sz, "envelope missing fields");
        return ENV_INVALID;
    }
    if (data[0] != '{') {
        set_detail(detail, detail_sz, "envelope data is not an object");
        return ENV_INVALID;
    }
    uint32_t got = playos_store_crc32(data, data_len);
    if (got != want_crc) {
        set_detail(detail, detail_sz, "crc32 mismatch");
        return ENV_INVALID;
    }
    *data_out = data;
    *data_len_out = data_len;
    return ENV_OK;
}

static int
path_is_safe_name(const char *name)
{
    if (!name || !name[0] || strlen(name) > 128)
        return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (const char *p = name; *p; p++) {
        if (*p == '/' || *p == '\\')
            return 0;
    }
    return 1;
}

static int
path_profile_id_valid(const char *id)
{
    size_t len;
    if (!id || !id[0])
        return 0;
    len = strlen(id);
    if (len > 32)
        return 0;
    if (!((id[0] >= 'a' && id[0] <= 'z') ||
          (id[0] >= '0' && id[0] <= '9')))
        return 0;
    for (size_t i = 1; i < len; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

int
playos_store_init(struct playos_store *st, const char *path,
                  unsigned mode, size_t max_bytes)
{
    if (!st || !path || !path[0] || strlen(path) >= PLAYOS_STORE_PATH_MAX)
        return PLAYOS_STORE_INVALID;
    memset(st, 0, sizeof(*st));
    snprintf(st->path, sizeof(st->path), "%s", path);
    st->mode = mode ? mode : 0644u;
    st->max_bytes = max_bytes ? max_bytes : PLAYOS_STORE_DEFAULT_MAX;
    st->lock_timeout_ms = -1;   /* default 250 ms for save */
    return PLAYOS_STORE_OK;
}

void
playos_store_set_logger(struct playos_store *st,
                        void (*fn)(void *uc, const char *line), void *uc)
{
    if (!st)
        return;
    st->log_fn = fn;
    st->log_uc = uc;
}

int
playos_store_path_global(const char *root, const char *name,
                         char *out, size_t out_sz)
{
    int n;
    if (!root || !root[0] || !path_is_safe_name(name) || !out || out_sz == 0)
        return PLAYOS_STORE_INVALID;
    n = snprintf(out, out_sz, "%s/%s", root, name);
    if (n < 0 || (size_t)n >= out_sz)
        return PLAYOS_STORE_INVALID;
    return PLAYOS_STORE_OK;
}

int
playos_store_path_profile(const char *profiles_root, const char *profile_id,
                          const char *subdir, const char *name,
                          char *out, size_t out_sz)
{
    int n;
    if (!profiles_root || !profiles_root[0] ||
        !path_profile_id_valid(profile_id) || !path_is_safe_name(name) ||
        !out || out_sz == 0)
        return PLAYOS_STORE_INVALID;
    if (subdir && subdir[0]) {
        if (!path_is_safe_name(subdir))
            return PLAYOS_STORE_INVALID;
        n = snprintf(out, out_sz, "%s/%s/%s/%s", profiles_root, profile_id,
                     subdir, name);
    } else {
        n = snprintf(out, out_sz, "%s/%s/%s", profiles_root, profile_id, name);
    }
    if (n < 0 || (size_t)n >= out_sz)
        return PLAYOS_STORE_INVALID;
    return PLAYOS_STORE_OK;
}

static int
ensure_parent_dir(const char *path)
{
    char dir[PLAYOS_STORE_PATH_MAX];
    char *slash;
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir))
        return -1;
    slash = strrchr(dir, '/');
    if (!slash)
        return 0;
    *slash = '\0';
    if (!dir[0])
        return 0;
    for (char *p = dir + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(dir, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int
fsync_dir_of(const char *path)
{
    char dir[PLAYOS_STORE_PATH_MAX];
    char *slash;
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir))
        return -1;
    slash = strrchr(dir, '/');
    if (!slash)
        return 0;
    *slash = '\0';
    int fd = open(dir[0] ? dir : "/", O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return -1;
    int rc = fsync(fd);
    close(fd);
    return rc;
}

static int
write_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

static int
read_whole(const char *path, char *buf, size_t bufsz, size_t *outlen)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    size_t off = 0;
    for (;;) {
        if (off + 1 >= bufsz) {
            char extra;
            ssize_t r = read(fd, &extra, 1);
            close(fd);
            if (r > 0)
                return -2;
            break;
        }
        ssize_t r = read(fd, buf + off, bufsz - 1 - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    *outlen = off;
    return 1;
}

static int
write_file_copy(const char *src, const char *dst, unsigned mode)
{
    char *buf = malloc(PLAYOS_STORE_DEFAULT_MAX);
    size_t len = 0;
    if (!buf)
        return -1;
    int r = read_whole(src, buf, PLAYOS_STORE_DEFAULT_MAX, &len);
    if (r != 1) {
        free(buf);
        return -1;
    }
    int rc = playos_store_write_atomic(dst, buf, len, mode, NULL, 0);
    free(buf);
    return rc == PLAYOS_STORE_OK ? 0 : -1;
}

/* Returns 1 if a valid backup replaced the corrupt primary. */
static int
quarantine_file(const char *path, struct playos_store *st, const char *reason)
{
    char bad[PLAYOS_STORE_PATH_MAX + 8];
    char bad1[PLAYOS_STORE_PATH_MAX + 12];
    snprintf(bad, sizeof(bad), "%s.bad", path);
    snprintf(bad1, sizeof(bad1), "%s.bad.1", path);
    if (access(bad, F_OK) == 0) {
        (void)unlink(bad1);
        (void)rename(bad, bad1);
    }
    if (rename(path, bad) == 0) {
        store_log(st, "store: quarantined %s -> %s (%s)", path, bad,
                  reason ? reason : "corrupt");
        (void)fsync_dir_of(path);
        return 1;
    }
    return 0;
}

static int
try_recover_candidate(struct playos_store *st, const char *path,
                      char *payload, size_t payload_sz, size_t *out_len,
                      char *detail, size_t detail_sz, int *recovered)
{
    char *buf = malloc(st->max_bytes ? st->max_bytes + 1 : PLAYOS_STORE_DEFAULT_MAX + 1);
    size_t len = 0;
    if (!buf)
        return PLAYOS_STORE_IO;
    int r = read_whole(path, buf, st->max_bytes ? st->max_bytes + 1
                                                : PLAYOS_STORE_DEFAULT_MAX + 1,
                       &len);
    if (r != 1) {
        free(buf);
        return r == 0 ? PLAYOS_STORE_MISSING : PLAYOS_STORE_IO;
    }
    const char *data = NULL;
    size_t dlen = 0;
    enum env_parse pr = parse_envelope(buf, len, &data, &dlen, detail, detail_sz);
    if (pr != ENV_OK) {
        free(buf);
        return PLAYOS_STORE_CORRUPT;
    }
    if (!payload || dlen + 1 > payload_sz) {
        free(buf);
        return PLAYOS_STORE_TOO_LARGE;
    }
    memcpy(payload, data, dlen);
    payload[dlen] = '\0';
    if (out_len)
        *out_len = dlen;
    *recovered = 1;
    free(buf);
    return PLAYOS_STORE_OK;
}

int
playos_store_load(struct playos_store *st, char *payload, size_t payload_sz,
                  size_t *out_len, char *detail, size_t detail_sz)
{
    char *buf;
    size_t len = 0;
    size_t max;
    int r;
    const char *data = NULL;
    size_t dlen = 0;
    enum env_parse pr;

    if (!st || !st->path[0] || !payload || payload_sz == 0)
        return PLAYOS_STORE_INVALID;
    max = st->max_bytes ? st->max_bytes : PLAYOS_STORE_DEFAULT_MAX;
    buf = malloc(max + 1);
    if (!buf)
        return PLAYOS_STORE_IO;
    r = read_whole(st->path, buf, max + 1, &len);
    if (r == 0) {
        free(buf);
        set_detail(detail, detail_sz, "missing");
        return PLAYOS_STORE_MISSING;
    }
    if (r == -2) {
        free(buf);
        set_detail(detail, detail_sz, "file too large");
        return PLAYOS_STORE_TOO_LARGE;
    }
    if (r < 0) {
        free(buf);
        set_detail(detail, detail_sz, "read failed");
        return PLAYOS_STORE_IO;
    }
    pr = parse_envelope(buf, len, &data, &dlen, detail, detail_sz);
    if (pr == ENV_OK) {
        if (dlen + 1 > payload_sz) {
            free(buf);
            return PLAYOS_STORE_TOO_LARGE;
        }
        memcpy(payload, data, dlen);
        payload[dlen] = '\0';
        if (out_len)
            *out_len = dlen;
        free(buf);
        set_detail(detail, detail_sz, "ok");
        return PLAYOS_STORE_OK;
    }
    if (pr == ENV_VERSION) {
        free(buf);
        set_detail(detail, detail_sz, "unsupported envelope version");
        return PLAYOS_STORE_VERSION;
    }
    if (pr == ENV_NOT_ENVELOPE) {
        /* Legacy plain v1 JSON: keep a .legacy copy and return raw bytes. */
        const char *s = skip_ws(buf, buf + len);
        const char *e = buf + len;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t' ||
                         e[-1] == '\n' || e[-1] == '\r'))
            e--;
        if (s < e && *s == '{' && e[-1] == '}') {
            if (len + 1 <= payload_sz) {
                memcpy(payload, buf, len);
                payload[len] = '\0';
                if (out_len)
                    *out_len = len;
                char legacy[PLAYOS_STORE_PATH_MAX + 16];
                snprintf(legacy, sizeof(legacy), "%s.legacy", st->path);
                if (access(legacy, F_OK) != 0) {
                    (void)playos_store_write_atomic(legacy, buf, len,
                                                    st->mode, NULL, 0);
                    store_log(st, "store: legacy file %s copied to %s",
                              st->path, legacy);
                }
                free(buf);
                set_detail(detail, detail_sz, "legacy");
                return PLAYOS_STORE_OK;
            }
            free(buf);
            return PLAYOS_STORE_TOO_LARGE;
        }
        set_detail(detail, detail_sz, "unrecognised store format");
        pr = ENV_INVALID;
    }
    free(buf);

    /* Corrupt primary: quarantine, then try .bak and .prev. */
    {
        char reason[128];
        const char *why = "corrupt";
        if (detail && detail_sz && detail[0]) {
            snprintf(reason, sizeof(reason), "%s", detail);
            why = reason;
        }
        quarantine_file(st->path, st, why);
    }
    {
        char bak[PLAYOS_STORE_PATH_MAX + 8];
        char prev[PLAYOS_STORE_PATH_MAX + 12];
        int rec = 0;
        snprintf(bak, sizeof(bak), "%s.bak", st->path);
        snprintf(prev, sizeof(prev), "%s.prev", st->path);
        if (try_recover_candidate(st, bak, payload, payload_sz, out_len,
                                  detail, detail_sz, &rec) == PLAYOS_STORE_OK) {
            store_log(st, "store: recovered %s from %s", st->path, bak);
            set_detail(detail, detail_sz, "recovered from .bak");
            return PLAYOS_STORE_RECOVERED_BAK;
        }
        rec = 0;
        if (try_recover_candidate(st, prev, payload, payload_sz, out_len,
                                  detail, detail_sz, &rec) == PLAYOS_STORE_OK) {
            store_log(st, "store: recovered %s from %s", st->path, prev);
            set_detail(detail, detail_sz, "recovered from .prev");
            return PLAYOS_STORE_RECOVERED_PREV;
        }
    }
    set_detail(detail, detail_sz, "corrupt and no valid backup");
    return PLAYOS_STORE_CORRUPT;
}

static int64_t
monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int
acquire_lock(const char *path, int timeout_ms, int *out_fd)
{
    char lockpath[PLAYOS_STORE_PATH_MAX + 8];
    int fd;
    int64_t start;
    *out_fd = -1;
    if (timeout_ms == 0)
        return 0;
    if (timeout_ms < 0)
        timeout_ms = PLAYOS_STORE_DEFAULT_LOCK_MS;
    snprintf(lockpath, sizeof(lockpath), "%s.lock", path);
    fd = open(lockpath, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        return -1;
    (void)fchmod(fd, 0600);
    start = monotonic_ms();
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            *out_fd = fd;
            return 0;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            close(fd);
            return -1;
        }
        if (monotonic_ms() - start >= timeout_ms) {
            close(fd);
            return -2;
        }
        struct timespec ts = { 0, 10 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

static int
emit_file(const char *path, const char *data, size_t len, unsigned mode,
          unsigned faults, char *detail, size_t detail_sz)
{
    char tmp[PLAYOS_STORE_PATH_MAX + 8];
    int fd;

    if (ensure_parent_dir(path) != 0) {
        set_detail(detail, detail_sz, "cannot create parent directory");
        return PLAYOS_STORE_IO;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        set_detail(detail, detail_sz, "cannot create temp file");
        return PLAYOS_STORE_IO;
    }
    (void)fchmod(fd, mode);
    if (faults & PLAYOS_STORE_FAULT_WRITE_ENOSPC) {
        close(fd);
        unlink(tmp);
        set_detail(detail, detail_sz, "injected ENOSPC");
        return PLAYOS_STORE_ENOSPC;
    }
    if (faults & PLAYOS_STORE_FAULT_WRITE_PARTIAL) {
        size_t half = len / 2;
        (void)write_all(fd, data, half);
        close(fd);
        unlink(tmp);
        set_detail(detail, detail_sz, "injected partial write");
        return PLAYOS_STORE_IO;
    }
    if (write_all(fd, data, len) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        set_detail(detail, detail_sz, e == ENOSPC ? "no space left"
                                                  : "write failed");
        return e == ENOSPC ? PLAYOS_STORE_ENOSPC : PLAYOS_STORE_IO;
    }
    if (faults & PLAYOS_STORE_FAULT_FSYNC) {
        close(fd);
        unlink(tmp);
        set_detail(detail, detail_sz, "injected fsync failure");
        return PLAYOS_STORE_IO;
    }
    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        set_detail(detail, detail_sz, "fsync failed");
        return e == ENOSPC ? PLAYOS_STORE_ENOSPC : PLAYOS_STORE_IO;
    }
    if (close(fd) != 0) {
        unlink(tmp);
        set_detail(detail, detail_sz, "close failed");
        return PLAYOS_STORE_IO;
    }
    if (faults & PLAYOS_STORE_FAULT_CRASH_AFTER_TMP) {
        set_detail(detail, detail_sz, "injected crash after tmp");
        return PLAYOS_STORE_IO;
    }
    if (faults & PLAYOS_STORE_FAULT_RENAME) {
        unlink(tmp);
        set_detail(detail, detail_sz, "injected rename failure");
        return PLAYOS_STORE_IO;
    }
    if (rename(tmp, path) != 0) {
        int e = errno;
        unlink(tmp);
        set_detail(detail, detail_sz, "rename failed");
        return e == ENOSPC ? PLAYOS_STORE_ENOSPC : PLAYOS_STORE_IO;
    }
    if (fsync_dir_of(path) != 0) {
        set_detail(detail, detail_sz, "directory fsync failed");
        return PLAYOS_STORE_IO;
    }
    return PLAYOS_STORE_OK;
}

int
playos_store_save(struct playos_store *st, const char *payload, size_t len)
{
    size_t max;
    size_t total;
    char *env;
    uint32_t crc;
    char detail[128] = {0};
    int lock_fd = -1;
    int rc;

    if (!st || !st->path[0] || !payload || len == 0)
        return PLAYOS_STORE_INVALID;
    /* Normalize outer whitespace: the CRC covers the exact JSON value. */
    size_t start = 0;
    while (start < len && (payload[start] == ' ' || payload[start] == '\t' ||
                           payload[start] == '\n' || payload[start] == '\r'))
        start++;
    while (len > start && (payload[len - 1] == ' ' || payload[len - 1] == '\t' ||
                           payload[len - 1] == '\n' || payload[len - 1] == '\r'))
        len--;
    payload += start;
    if (len == 0)
        return PLAYOS_STORE_INVALID;
    max = st->max_bytes ? st->max_bytes : PLAYOS_STORE_DEFAULT_MAX;
    if (len > max) {
        store_log(st, "store: save %s refused: payload %zu > %zu",
                  st->path, len, max);
        return PLAYOS_STORE_TOO_LARGE;
    }
    total = len + STORE_ENVELOPE_OVERHEAD;
    env = malloc(total + 1);
    if (!env)
        return PLAYOS_STORE_IO;
    crc = playos_store_crc32(payload, len);
    int n = snprintf(env, total + 1,
                     "{\"format\":\"playos-store\",\"v\":1,\"crc32\":\"%08x\",\"data\":",
                     crc);
    if (n < 0 || (size_t)n + len + 1 > total + 1) {
        free(env);
        return PLAYOS_STORE_TOO_LARGE;
    }
    memcpy(env + n, payload, len);
    n += (int)len;
    env[n++] = '}';
    env[n] = '\0';

    /* Self-check the envelope before touching the filesystem. */
    {
        const char *d = NULL;
        size_t dl = 0;
        enum env_parse pr = parse_envelope(env, (size_t)n, &d, &dl,
                                           detail, sizeof(detail));
        if (pr != ENV_OK) {
            free(env);
            set_detail(detail, sizeof(detail), "payload self-check failed");
            return PLAYOS_STORE_INVALID;
        }
    }

    if (ensure_parent_dir(st->path) != 0) {
        free(env);
        set_detail(detail, sizeof(detail), "cannot create parent directory");
        return PLAYOS_STORE_IO;
    }
    rc = acquire_lock(st->path, st->lock_timeout_ms, &lock_fd);
    if (rc == -2) {
        free(env);
        store_log(st, "store: save %s locked", st->path);
        return PLAYOS_STORE_LOCKED;
    }
    if (rc == -1) {
        free(env);
        return PLAYOS_STORE_IO;
    }

    /* Rotate backups: main -> .bak, old .bak -> .prev. */
    {
        char bak[PLAYOS_STORE_PATH_MAX + 8];
        char prev[PLAYOS_STORE_PATH_MAX + 12];
        snprintf(bak, sizeof(bak), "%s.bak", st->path);
        snprintf(prev, sizeof(prev), "%s.prev", st->path);
        if (access(st->path, F_OK) == 0) {
            if (access(bak, F_OK) == 0) {
                (void)unlink(prev);
                (void)rename(bak, prev);
            }
            if (write_file_copy(st->path, bak, st->mode) != 0) {
                store_log(st, "store: backup rotation for %s failed (continuing)",
                          st->path);
            }
            (void)fsync_dir_of(st->path);
        }
        if (st->faults & PLAYOS_STORE_FAULT_CRASH_AFTER_BACKUP) {
            /* leave tmp/save incomplete on purpose */
            int fd = open(st->path, O_RDONLY);
            (void)fd;
            free(env);
            if (lock_fd >= 0) close(lock_fd);
            store_log(st, "store: injected crash after backup for %s", st->path);
            return PLAYOS_STORE_IO;
        }
    }

    rc = emit_file(st->path, env, (size_t)n, st->mode, st->faults,
                   detail, sizeof(detail));
    free(env);
    if (lock_fd >= 0)
        close(lock_fd);
    if (rc != PLAYOS_STORE_OK)
        store_log(st, "store: save %s failed (%s)", st->path,
                  detail[0] ? detail : "io");
    return rc;
}

int
playos_store_write_atomic(const char *path, const void *data, size_t len,
                          unsigned mode, char *detail, size_t detail_sz)
{
    if (!path || !path[0] || (!data && len > 0))
        return PLAYOS_STORE_INVALID;
    return emit_file(path, data ? data : "", len, mode ? mode : 0644u, 0,
                     detail, detail_sz);
}
