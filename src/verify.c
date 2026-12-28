/*
 * verify.c — PlayOS package, catalog and entitlement verification (Sprint 24)
 *
 * Implements the on-device counterpart of playos-tools' host tooling
 * (sdk/py/playos_cli/package.py + store.py): a bounded JSON parser and
 * canonical serializer, GPK1 structure/header/manifest/Merkle/signature
 * verification, signed catalog verification and v1 HMAC entitlements.
 *
 * SPDX-License-Identifier: MIT
 */
#include "playos-runtime/verify.h"
#include "verify_crypto.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define GPK_MAGIC "GPK1"
#define GPK_SIG_LEN 64
#define GPK_CHUNK (256 * 1024)
#define JSON_MAX_DEPTH 64
#define JSON_MAX_NODES 200000
#define CATALOG_MAX_ITEMS 4096

/* ── error / string helpers ────────────────────────────────────────── */

static void set_err(char *err, size_t err_sz, const char *code)
{
    if (err && err_sz)
        snprintf(err, err_sz, "%s", code ? code : "invalid");
}

static void set_detail(char *detail, size_t detail_sz, const char *fmt, ...)
{
    va_list ap;
    if (!detail || !detail_sz)
        return;
    va_start(ap, fmt);
    vsnprintf(detail, detail_sz, fmt, ap);
    va_end(ap);
}

static void copy_field(char *dst, size_t dst_sz, const char *src)
{
    if (!dst || !dst_sz)
        return;
    if (!src)
        src = "";
    snprintf(dst, dst_sz, "%s", src);
}

static char *dup_n(const char *s, size_t n)
{
    char *out = malloc(n + 1);
    if (!out)
        return NULL;
    memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex64_ok(const char *s)
{
    int i;
    if (!s)
        return 0;
    for (i = 0; i < 64; i++) {
        int c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return s[64] == '\0';
}

static int hex64_parse(const char *s, unsigned char out[32])
{
    int i;
    if (!s)
        return -1;
    for (i = 0; i < 32; i++) {
        int hi = hexval((unsigned char)s[i * 2]);
        int lo = hexval((unsigned char)s[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return s[64] == '\0' ? 0 : -1;
}

/* ── primitives ────────────────────────────────────────────────────── */

void playos_verify_sha256_hex(const unsigned char *data, size_t len,
                              char out[65])
{
    unsigned char digest[32];
    playos_vc_sha256_ctx ctx;
    playos_vc_sha256_init(&ctx);
    playos_vc_sha256_update(&ctx, data, len);
    playos_vc_sha256_final(&ctx, digest);
    playos_vc_sha256_hex(digest, 32, out);
}

void playos_verify_hmac_sha256(const unsigned char *key, size_t key_len,
                               const unsigned char *data, size_t data_len,
                               unsigned char out[32])
{
    playos_vc_hmac_sha256(key, key_len, data, data_len, out);
}

int playos_verify_ed25519(const unsigned char *sig, const unsigned char *msg,
                          size_t msglen, const unsigned char *pk)
{
    return playos_vc_ed25519(sig, msg, msglen, pk);
}

static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int playos_verify_base64_decode(const char *in, unsigned char *out,
                                size_t out_max, size_t *out_len)
{
    size_t len, i = 0, o = 0;
    if (!in || !out_len)
        return -1;
    len = strlen(in);
    if (len % 4 != 0)
        return -1;
    while (i < len) {
        int a, b, c, d;
        int pad = 0;
        a = b64_val((unsigned char)in[i]);
        b = b64_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0)
            return -1;
        if (in[i + 2] == '=') {
            if (in[i + 3] != '=' || i + 4 != len)
                return -1;
            pad = 2;
            c = d = 0;
        } else {
            c = b64_val((unsigned char)in[i + 2]);
            if (c < 0)
                return -1;
            if (in[i + 3] == '=') {
                if (i + 4 != len)
                    return -1;
                pad = 1;
                d = 0;
            } else {
                d = b64_val((unsigned char)in[i + 3]);
                if (d < 0)
                    return -1;
            }
        }
        if (o + (size_t)(3 - pad) > out_max)
            return -1;
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (pad < 2)
            out[o++] = (unsigned char)(((b & 15) << 4) | (c >> 2));
        if (pad < 1)
            out[o++] = (unsigned char)(((c & 3) << 6) | d);
        i += 4;
    }
    *out_len = o;
    return 0;
}

static const char b64_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int playos_verify_base64_encode(const unsigned char *in, size_t len,
                                char *out, size_t out_size)
{
    size_t full = len / 3;
    size_t rem = len % 3;
    size_t i, o = 0;
    size_t need = ((len + 2) / 3) * 4;
    if (!out || out_size < need + 1)
        return -1;
    for (i = 0; i < full; i++) {
        unsigned int a = in[i * 3];
        unsigned int b = in[i * 3 + 1];
        unsigned int c = in[i * 3 + 2];
        unsigned int t = (a << 16) | (b << 8) | c;
        out[o++] = b64_alpha[(t >> 18) & 63];
        out[o++] = b64_alpha[(t >> 12) & 63];
        out[o++] = b64_alpha[(t >> 6) & 63];
        out[o++] = b64_alpha[t & 63];
    }
    if (rem == 1) {
        unsigned int a = in[full * 3];
        out[o++] = b64_alpha[(a >> 2) & 63];
        out[o++] = b64_alpha[(a & 3) << 4];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2) {
        unsigned int a = in[full * 3];
        unsigned int b = in[full * 3 + 1];
        unsigned int t = (a << 8) | b;
        out[o++] = b64_alpha[(t >> 10) & 63];
        out[o++] = b64_alpha[(t >> 4) & 63];
        out[o++] = b64_alpha[(t & 15) << 2];
        out[o++] = '=';
    }
    out[o] = '\0';
    return (int)o;
}

int playos_verify_pubkey_parse(const char *text, unsigned char out[32])
{
    size_t len, got = 0;
    if (!text || !out)
        return -1;
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')
        text++;
    len = strlen(text);
    while (len > 0 && (text[len - 1] == ' ' || text[len - 1] == '\t' ||
                       text[len - 1] == '\r' || text[len - 1] == '\n'))
        len--;
    if (len == 64) {
        char tmp[65];
        memcpy(tmp, text, 64);
        tmp[64] = '\0';
        if (hex64_parse(tmp, out) == 0)
            return 0;
    }
    {
        char *tmp = dup_n(text, len);
        int rc;
        if (!tmp)
            return -1;
        rc = playos_verify_base64_decode(tmp, out, 32, &got);
        free(tmp);
        if (rc == 0 && got == 32)
            return 0;
    }
    return -1;
}

void playos_verify_pubkey_b64(const unsigned char key[32], char out[45])
{
    playos_verify_base64_encode(key, 32, out, 45);
}

int playos_verify_safe_id(const char *id)
{
    size_t i, n;
    if (!id)
        return 0;
    n = strlen(id);
    if (n == 0 || n > 128)
        return 0;
    if (strstr(id, ".."))
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') ||
                 (i > 0 && (c == '.' || c == '_' || c == '-'));
        if (!ok)
            return 0;
    }
    return 1;
}

int playos_verify_safe_rel_path(const char *path)
{
    const char *p;
    size_t len, seg_start;
    int i;
    if (!path)
        return 0;
    len = strlen(path);
    if (len == 0 || len >= PLAYOS_VERIFY_PATH_MAX)
        return 0;
    if (path[0] == '/')
        return 0;
    if (len >= 2 && isalpha((unsigned char)path[0]) && path[1] == ':')
        return 0;
    if (path[len - 1] == '/')
        return 0;
    seg_start = 0;
    for (i = 0; i <= (int)len; i++) {
        if (i == (int)len || path[i] == '/') {
            size_t seglen = (size_t)i - seg_start;
            if (seglen == 0)
                return 0;
            if (seglen == 1 && path[seg_start] == '.')
                return 0;
            if (seglen == 2 && path[seg_start] == '.' &&
                path[seg_start + 1] == '.')
                return 0;
            seg_start = (size_t)i + 1;
        }
    }
    for (p = path; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\\' || c < 0x20 || c == 0x7f)
            return 0;
    }
    return 1;
}

int playos_verify_timestamp(const char *ts)
{
    static const char pattern[] = "dddd-dd-ddTdd:dd:ddZ";
    size_t i;
    if (!ts || strlen(ts) != 20)
        return 0;
    if (ts[4] != '-' || ts[7] != '-' || ts[10] != 'T' ||
        ts[13] != ':' || ts[16] != ':' || ts[19] != 'Z')
        return 0;
    for (i = 0; i < 20; i++) {
        if (pattern[i] == 'd') {
            if (ts[i] < '0' || ts[i] > '9')
                return 0;
        }
    }
    return 1;
}

/* ── JSON parser ───────────────────────────────────────────────────── */

struct jparse {
    const char    *p;
    const char    *end;
    size_t         nodes;
    int            depth;
    char          *err;
    size_t         err_sz;
    int            failed;
};

static void jp_fail(struct jparse *jp, const char *why)
{
    if (!jp->failed) {
        jp->failed = 1;
        set_err(jp->err, jp->err_sz, "invalid_json");
        if (jp->err && jp->err_sz) {
            size_t n = strlen(jp->err);
            snprintf(jp->err + n, jp->err_sz - n, ": %s", why);
        }
    }
}

static void jp_ws(struct jparse *jp)
{
    while (jp->p < jp->end &&
           (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\n' || *jp->p == '\r'))
        jp->p++;
}

static struct playos_verify_json *jnew(struct jparse *jp, int type)
{
    struct playos_verify_json *v;
    if (jp->nodes >= JSON_MAX_NODES) {
        jp_fail(jp, "too many nodes");
        return NULL;
    }
    v = calloc(1, sizeof(*v));
    if (!v) {
        jp_fail(jp, "out of memory");
        return NULL;
    }
    v->type = type;
    jp->nodes++;
    return v;
}

struct sbuf {
    char  *data;
    size_t len;
    size_t cap;
    int    failed;
};

static void sb_ensure(struct sbuf *sb, size_t add)
{
    if (sb->failed)
        return;
    if (sb->len + add + 1 > sb->cap) {
        size_t ncap = sb->cap ? sb->cap * 2 : 64;
        char *nd;
        while (ncap < sb->len + add + 1)
            ncap *= 2;
        nd = realloc(sb->data, ncap);
        if (!nd) {
            sb->failed = 1;
            return;
        }
        sb->data = nd;
        sb->cap = ncap;
    }
}

static void sb_putn(struct sbuf *sb, const char *s, size_t n)
{
    sb_ensure(sb, n);
    if (sb->failed)
        return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_putc(struct sbuf *sb, char c)
{
    sb_putn(sb, &c, 1);
}

static int utf8_valid_seq(const unsigned char *p, size_t avail, size_t *used)
{
    unsigned char c = p[0];
    if (c < 0x80) {
        *used = 1;
        return 1;
    }
    if (c >= 0xC2 && c <= 0xDF) {
        if (avail < 2 || (p[1] & 0xC0) != 0x80)
            return 0;
        *used = 2;
        return 1;
    }
    if (c >= 0xE0 && c <= 0xEF) {
        if (avail < 3 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80)
            return 0;
        if (c == 0xE0 && p[1] < 0xA0)
            return 0;
        if (c == 0xED && p[1] >= 0xA0)
            return 0;
        *used = 3;
        return 1;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (avail < 4 || (p[1] & 0xC0) != 0x80 ||
            (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80)
            return 0;
        if (c == 0xF0 && p[1] < 0x90)
            return 0;
        if (c == 0xF4 && p[1] > 0x8F)
            return 0;
        *used = 4;
        return 1;
    }
    return 0;
}

static void sb_put_utf8(struct sbuf *sb, unsigned long cp)
{
    char b[4];
    size_t n;
    if (cp < 0x80) {
        b[0] = (char)cp;
        n = 1;
    } else if (cp < 0x800) {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    sb_putn(sb, b, n);
}

static int parse_hex4(const char *p, unsigned long *out)
{
    int i;
    unsigned long v = 0;
    for (i = 0; i < 4; i++) {
        int hv = hexval((unsigned char)p[i]);
        if (hv < 0)
            return -1;
        v = (v << 4) | (unsigned long)hv;
    }
    *out = v;
    return 0;
}

static char *parse_string_raw(struct jparse *jp, size_t *out_len)
{
    struct sbuf sb;
    memset(&sb, 0, sizeof(sb));
    if (jp->p >= jp->end || *jp->p != '"') {
        jp_fail(jp, "expected string");
        return NULL;
    }
    jp->p++;
    while (jp->p < jp->end) {
        unsigned char c = (unsigned char)*jp->p;
        if (c == '"') {
            jp->p++;
            if (sb.failed) {
                free(sb.data);
                jp_fail(jp, "out of memory");
                return NULL;
            }
            if (!sb.data) {
                sb.data = calloc(1, 1);
                if (!sb.data) {
                    jp_fail(jp, "out of memory");
                    return NULL;
                }
            }
            *out_len = sb.len;
            return sb.data;
        }
        if (c < 0x20) {
            jp_fail(jp, "control character in string");
            free(sb.data);
            return NULL;
        }
        if (c == '\\') {
            jp->p++;
            if (jp->p >= jp->end) {
                jp_fail(jp, "unterminated escape");
                free(sb.data);
                return NULL;
            }
            switch (*jp->p) {
            case '"': sb_putc(&sb, '"'); jp->p++; break;
            case '\\': sb_putc(&sb, '\\'); jp->p++; break;
            case '/': sb_putc(&sb, '/'); jp->p++; break;
            case 'b': sb_putc(&sb, '\b'); jp->p++; break;
            case 'f': sb_putc(&sb, '\f'); jp->p++; break;
            case 'n': sb_putc(&sb, '\n'); jp->p++; break;
            case 'r': sb_putc(&sb, '\r'); jp->p++; break;
            case 't': sb_putc(&sb, '\t'); jp->p++; break;
            case 'u': {
                unsigned long cp = 0;
                if (jp->p + 5 > jp->end ||
                    parse_hex4(jp->p + 1, &cp) != 0) {
                    jp_fail(jp, "bad unicode escape");
                    free(sb.data);
                    return NULL;
                }
                jp->p += 5;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned long lo = 0;
                    if (jp->p + 6 > jp->end || jp->p[0] != '\\' ||
                        jp->p[1] != 'u' || parse_hex4(jp->p + 2, &lo) != 0 ||
                        lo < 0xDC00 || lo > 0xDFFF) {
                        jp_fail(jp, "bad surrogate pair");
                        free(sb.data);
                        return NULL;
                    }
                    jp->p += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    jp_fail(jp, "lone surrogate");
                    free(sb.data);
                    return NULL;
                }
                if (cp == 0) {
                    jp_fail(jp, "NUL in string unsupported");
                    free(sb.data);
                    return NULL;
                }
                sb_put_utf8(&sb, cp);
                break;
            }
            default:
                jp_fail(jp, "invalid escape");
                free(sb.data);
                return NULL;
            }
        } else if (c >= 0x80) {
            size_t used = 0;
            if (!utf8_valid_seq((const unsigned char *)jp->p,
                                (size_t)(jp->end - jp->p), &used)) {
                jp_fail(jp, "invalid UTF-8");
                free(sb.data);
                return NULL;
            }
            sb_putn(&sb, jp->p, used);
            jp->p += used;
        } else {
            sb_putc(&sb, (char)c);
            jp->p++;
        }
    }
    jp_fail(jp, "unterminated string");
    free(sb.data);
    return NULL;
}

static struct playos_verify_json *parse_value(struct jparse *jp);

static struct playos_verify_json *parse_number(struct jparse *jp)
{
    const char *start = jp->p;
    int neg = 0;
    unsigned long long acc = 0;
    unsigned long long limit;
    struct playos_verify_json *v;

    if (jp->p < jp->end && *jp->p == '-') {
        neg = 1;
        jp->p++;
    }
    if (jp->p >= jp->end || *jp->p < '0' || *jp->p > '9') {
        jp_fail(jp, "invalid number");
        return NULL;
    }
    if (*jp->p == '0') {
        jp->p++;
        if (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') {
            jp_fail(jp, "leading zero");
            return NULL;
        }
    } else {
        unsigned long long maxacc =
            neg ? 0x8000000000000000ULL : 0x7FFFFFFFFFFFFFFFULL;
        while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') {
            unsigned d = (unsigned)(*jp->p - '0');
            if (acc > (maxacc - d) / 10) {
                jp_fail(jp, "integer overflow");
                return NULL;
            }
            acc = acc * 10 + d;
            jp->p++;
        }
    }
    if (jp->p < jp->end &&
        (*jp->p == '.' || *jp->p == 'e' || *jp->p == 'E')) {
        jp_fail(jp, "non-integer number");
        return NULL;
    }
    limit = neg ? 0x8000000000000000ULL : 0x7FFFFFFFFFFFFFFFULL;
    if (acc > limit) {
        jp_fail(jp, "integer overflow");
        return NULL;
    }
    v = jnew(jp, PLAYOS_VERIFY_JSON_INT);
    if (!v)
        return NULL;
    if (neg) {
        if (acc == 0x8000000000000000ULL)
            v->integer = (long long)(-0x7FFFFFFFFFFFFFFFLL - 1);
        else
            v->integer = -(long long)acc;
    } else {
        v->integer = (long long)acc;
    }
    (void)start;
    return v;
}

static struct playos_verify_json *parse_array(struct jparse *jp)
{
    struct playos_verify_json *v = jnew(jp, PLAYOS_VERIFY_JSON_ARRAY);
    if (!v)
        return NULL;
    jp->p++; /* [ */
    jp_ws(jp);
    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        return v;
    }
    for (;;) {
        struct playos_verify_json *item;
        struct playos_verify_json **nitems;
        jp_ws(jp);
        item = parse_value(jp);
        if (!item) {
            playos_verify_json_free(v);
            return NULL;
        }
        nitems = realloc(v->items, (v->item_count + 1) * sizeof(*nitems));
        if (!nitems) {
            playos_verify_json_free(item);
            playos_verify_json_free(v);
            jp_fail(jp, "out of memory");
            return NULL;
        }
        v->items = nitems;
        v->items[v->item_count++] = item;
        jp_ws(jp);
        if (jp->p < jp->end && *jp->p == ',') {
            jp->p++;
            continue;
        }
        if (jp->p < jp->end && *jp->p == ']') {
            jp->p++;
            return v;
        }
        jp_fail(jp, "expected , or ]");
        playos_verify_json_free(v);
        return NULL;
    }
}

static struct playos_verify_json *parse_object(struct jparse *jp)
{
    struct playos_verify_json *v = jnew(jp, PLAYOS_VERIFY_JSON_OBJECT);
    if (!v)
        return NULL;
    jp->p++; /* { */
    jp_ws(jp);
    if (jp->p < jp->end && *jp->p == '}') {
        jp->p++;
        return v;
    }
    for (;;) {
        size_t klen = 0;
        char *key;
        struct playos_verify_json *val;
        size_t i;

        jp_ws(jp);
        key = parse_string_raw(jp, &klen);
        if (!key) {
            playos_verify_json_free(v);
            return NULL;
        }
        for (i = 0; i < v->member_count; i++) {
            if (v->key_lens[i] == klen &&
                memcmp(v->keys[i], key, klen) == 0) {
                free(key);
                playos_verify_json_free(v);
                jp_fail(jp, "duplicate object key");
                return NULL;
            }
        }
        jp_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') {
            free(key);
            playos_verify_json_free(v);
            jp_fail(jp, "expected :");
            return NULL;
        }
        jp->p++;
        jp_ws(jp);
        val = parse_value(jp);
        if (!val) {
            free(key);
            playos_verify_json_free(v);
            return NULL;
        }
        {
            char **nkeys = realloc(v->keys, (v->member_count + 1) * sizeof(*nkeys));
            if (!nkeys) {
                free(key);
                playos_verify_json_free(val);
                playos_verify_json_free(v);
                jp_fail(jp, "out of memory");
                return NULL;
            }
            v->keys = nkeys;
            {
                size_t *nlens = realloc(v->key_lens,
                                        (v->member_count + 1) * sizeof(*nlens));
                if (!nlens) {
                    free(key);
                    playos_verify_json_free(val);
                    playos_verify_json_free(v);
                    jp_fail(jp, "out of memory");
                    return NULL;
                }
                v->key_lens = nlens;
            }
            {
                struct playos_verify_json **nvals =
                    realloc(v->values,
                            (v->member_count + 1) * sizeof(*nvals));
                if (!nvals) {
                    free(key);
                    playos_verify_json_free(val);
                    playos_verify_json_free(v);
                    jp_fail(jp, "out of memory");
                    return NULL;
                }
                v->values = nvals;
            }
        }
        v->keys[v->member_count] = key;
        v->key_lens[v->member_count] = klen;
        v->values[v->member_count] = val;
        v->member_count++;

        jp_ws(jp);
        if (jp->p < jp->end && *jp->p == ',') {
            jp->p++;
            continue;
        }
        if (jp->p < jp->end && *jp->p == '}') {
            jp->p++;
            return v;
        }
        jp_fail(jp, "expected , or }");
        playos_verify_json_free(v);
        return NULL;
    }
}

static struct playos_verify_json *parse_value(struct jparse *jp)
{
    if (jp->depth >= JSON_MAX_DEPTH) {
        jp_fail(jp, "nesting too deep");
        return NULL;
    }
    if (jp->p >= jp->end) {
        jp_fail(jp, "unexpected end");
        return NULL;
    }
    switch (*jp->p) {
    case '{': {
        struct playos_verify_json *v;
        jp->depth++;
        v = parse_object(jp);
        jp->depth--;
        return v;
    }
    case '[': {
        struct playos_verify_json *v;
        jp->depth++;
        v = parse_array(jp);
        jp->depth--;
        return v;
    }
    case '"': {
        size_t slen = 0;
        char *s = parse_string_raw(jp, &slen);
        struct playos_verify_json *v;
        if (!s)
            return NULL;
        v = jnew(jp, PLAYOS_VERIFY_JSON_STRING);
        if (!v) {
            free(s);
            return NULL;
        }
        v->string = s;
        v->string_len = slen;
        return v;
    }
    case 't':
        if ((size_t)(jp->end - jp->p) >= 4 &&
            memcmp(jp->p, "true", 4) == 0) {
            struct playos_verify_json *v = jnew(jp, PLAYOS_VERIFY_JSON_BOOL);
            if (!v)
                return NULL;
            v->boolean = 1;
            jp->p += 4;
            return v;
        }
        jp_fail(jp, "invalid token");
        return NULL;
    case 'f':
        if ((size_t)(jp->end - jp->p) >= 5 &&
            memcmp(jp->p, "false", 5) == 0) {
            struct playos_verify_json *v = jnew(jp, PLAYOS_VERIFY_JSON_BOOL);
            if (!v)
                return NULL;
            v->boolean = 0;
            jp->p += 5;
            return v;
        }
        jp_fail(jp, "invalid token");
        return NULL;
    case 'n':
        if ((size_t)(jp->end - jp->p) >= 4 &&
            memcmp(jp->p, "null", 4) == 0) {
            struct playos_verify_json *v = jnew(jp, PLAYOS_VERIFY_JSON_NULL);
            if (!v)
                return NULL;
            jp->p += 4;
            return v;
        }
        jp_fail(jp, "invalid token");
        return NULL;
    default:
        if (*jp->p == '-' || (*jp->p >= '0' && *jp->p <= '9'))
            return parse_number(jp);
        jp_fail(jp, "unexpected character");
        return NULL;
    }
}

int playos_verify_json_parse(const char *data, size_t len,
                             struct playos_verify_json **out,
                             char *error, size_t error_size)
{
    struct jparse jp;
    struct playos_verify_json *v;
    if (!data || !out)
        return -1;
    *out = NULL;
    memset(&jp, 0, sizeof(jp));
    jp.p = data;
    jp.end = data + len;
    jp.err = error;
    jp.err_sz = error_size;
    jp_ws(&jp);
    v = parse_value(&jp);
    if (!v)
        return -1;
    jp_ws(&jp);
    if (jp.p != jp.end) {
        jp_fail(&jp, "trailing content");
        playos_verify_json_free(v);
        return -1;
    }
    *out = v;
    return 0;
}

void playos_verify_json_free(struct playos_verify_json *v)
{
    size_t i;
    if (!v)
        return;
    switch (v->type) {
    case PLAYOS_VERIFY_JSON_STRING:
        free(v->string);
        break;
    case PLAYOS_VERIFY_JSON_ARRAY:
        for (i = 0; i < v->item_count; i++)
            playos_verify_json_free(v->items[i]);
        free(v->items);
        break;
    case PLAYOS_VERIFY_JSON_OBJECT:
        for (i = 0; i < v->member_count; i++) {
            free(v->keys[i]);
            playos_verify_json_free(v->values[i]);
        }
        free(v->keys);
        free(v->key_lens);
        free(v->values);
        break;
    default:
        break;
    }
    free(v);
}

const struct playos_verify_json *playos_verify_json_get(
    const struct playos_verify_json *obj, const char *key)
{
    size_t i, klen;
    if (!obj || obj->type != PLAYOS_VERIFY_JSON_OBJECT || !key)
        return NULL;
    klen = strlen(key);
    for (i = 0; i < obj->member_count; i++) {
        if (obj->key_lens[i] == klen &&
            memcmp(obj->keys[i], key, klen) == 0)
            return obj->values[i];
    }
    return NULL;
}

/* ── canonical serializer ──────────────────────────────────────────── */

static void canon_string(struct sbuf *sb, const char *s, size_t n)
{
    size_t i;
    static const char hexd[] = "0123456789abcdef";
    sb_putc(sb, '"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': sb_putn(sb, "\\\"", 2); break;
        case '\\': sb_putn(sb, "\\\\", 2); break;
        case '\b': sb_putn(sb, "\\b", 2); break;
        case '\f': sb_putn(sb, "\\f", 2); break;
        case '\n': sb_putn(sb, "\\n", 2); break;
        case '\r': sb_putn(sb, "\\r", 2); break;
        case '\t': sb_putn(sb, "\\t", 2); break;
        default:
            if (c < 0x20) {
                char e[6];
                e[0] = '\\';
                e[1] = 'u';
                e[2] = '0';
                e[3] = '0';
                e[4] = hexd[(c >> 4) & 0xF];
                e[5] = hexd[c & 0xF];
                sb_putn(sb, e, 6);
            } else {
                sb_putc(sb, (char)c);
            }
            break;
        }
    }
    sb_putc(sb, '"');
}

static int key_cmp(const struct playos_verify_json *obj, size_t a, size_t b)
{
    size_t min = obj->key_lens[a] < obj->key_lens[b]
                     ? obj->key_lens[a] : obj->key_lens[b];
    int c = memcmp(obj->keys[a], obj->keys[b], min);
    if (c != 0)
        return c;
    if (obj->key_lens[a] < obj->key_lens[b])
        return -1;
    if (obj->key_lens[a] > obj->key_lens[b])
        return 1;
    return 0;
}

static void canon_value(struct sbuf *sb, const struct playos_verify_json *v,
                        const char *omit_top_key, int top)
{
    size_t i;
    if (sb->failed || !v) {
        sb->failed = 1;
        return;
    }
    switch (v->type) {
    case PLAYOS_VERIFY_JSON_NULL:
        sb_putn(sb, "null", 4);
        break;
    case PLAYOS_VERIFY_JSON_BOOL:
        sb_putn(sb, v->boolean ? "true" : "false", v->boolean ? 4 : 5);
        break;
    case PLAYOS_VERIFY_JSON_INT: {
        char num[32];
        int n = snprintf(num, sizeof(num), "%lld", v->integer);
        sb_putn(sb, num, (size_t)n);
        break;
    }
    case PLAYOS_VERIFY_JSON_STRING:
        canon_string(sb, v->string, v->string_len);
        break;
    case PLAYOS_VERIFY_JSON_ARRAY:
        sb_putc(sb, '[');
        for (i = 0; i < v->item_count; i++) {
            if (i)
                sb_putc(sb, ',');
            canon_value(sb, v->items[i], NULL, 0);
        }
        sb_putc(sb, ']');
        break;
    case PLAYOS_VERIFY_JSON_OBJECT: {
        size_t *idx = NULL;
        size_t count = 0;
        size_t j;
        if (v->member_count) {
            idx = malloc(v->member_count * sizeof(*idx));
            if (!idx) {
                sb->failed = 1;
                return;
            }
        }
        for (i = 0; i < v->member_count; i++) {
            if (top && omit_top_key && omit_top_key[0] &&
                v->key_lens[i] == strlen(omit_top_key) &&
                memcmp(v->keys[i], omit_top_key, v->key_lens[i]) == 0)
                continue;
            idx[count++] = i;
        }
        /* insertion sort by key bytes */
        for (i = 1; i < count; i++) {
            size_t cur = idx[i];
            j = i;
            while (j > 0 && key_cmp(v, idx[j - 1], cur) > 0) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = cur;
        }
        sb_putc(sb, '{');
        for (i = 0; i < count; i++) {
            size_t m = idx[i];
            if (i)
                sb_putc(sb, ',');
            canon_string(sb, v->keys[m], v->key_lens[m]);
            sb_putc(sb, ':');
            canon_value(sb, v->values[m], NULL, 0);
        }
        sb_putc(sb, '}');
        free(idx);
        break;
    }
    default:
        sb->failed = 1;
        break;
    }
}

int playos_verify_json_canonical(const struct playos_verify_json *v,
                                 const char *omit_top_key,
                                 char **out, size_t *out_len)
{
    struct sbuf sb;
    if (!v || !out)
        return -1;
    memset(&sb, 0, sizeof(sb));
    sb_ensure(&sb, 16);
    if (sb.failed)
        return -1;
    canon_value(&sb, v, omit_top_key, 1);
    if (sb.failed) {
        free(sb.data);
        return -1;
    }
    *out = sb.data;
    if (out_len)
        *out_len = sb.len;
    return 0;
}

/* ── JSON scalar helpers ───────────────────────────────────────────── */

static const char *j_str(const struct playos_verify_json *v)
{
    if (!v || v->type != PLAYOS_VERIFY_JSON_STRING)
        return NULL;
    return v->string;
}

static int j_is_int(const struct playos_verify_json *v)
{
    return v && v->type == PLAYOS_VERIFY_JSON_INT;
}

static int j_is_bool(const struct playos_verify_json *v)
{
    return v && v->type == PLAYOS_VERIFY_JSON_BOOL;
}

static int str_nonempty_trimmed(const char *s)
{
    const char *p;
    int nonspace = 0;
    if (!s)
        return 0;
    for (p = s; *p; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
            nonspace = 1;
    }
    if (!nonspace)
        return 0;
    if (s[0] == ' ' || s[0] == '\t' || s[0] == '\r' || s[0] == '\n')
        return 0;
    {
        size_t n = strlen(s);
        char last = s[n - 1];
        if (last == ' ' || last == '\t' || last == '\r' || last == '\n')
            return 0;
    }
    return 1;
}

static int manifest_path_ok(const char *s)
{
    if (!s)
        return 0;
    if (s[0] == ' ' || s[0] == '\t')
        return 0;
    {
        size_t n = strlen(s);
        if (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
            return 0;
    }
    return playos_verify_safe_rel_path(s);
}

/* ── GPK1 verification ─────────────────────────────────────────────── */

struct gpk_file {
    char     *path;
    uint64_t  size;
    unsigned char sha[32];
    char      sha_hex[65];
};

struct gpk_header {
    struct playos_verify_json *dom;
    char                       app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char                       type[PLAYOS_VERIFY_ALG_MAX];
    char                       version[PLAYOS_VERIFY_VERSION_MAX];
    char                       architecture[PLAYOS_VERIFY_ALG_MAX];
    int                        api_version;
    int                        data_version;
    unsigned char              merkle[32];
    struct gpk_file           *files;
    size_t                     file_count;
    uint64_t                   payload_size;
};

static void gpk_header_free(struct gpk_header *h)
{
    size_t i;
    if (!h)
        return;
    if (h->files) {
        for (i = 0; i < h->file_count; i++)
            free(h->files[i].path);
        free(h->files);
    }
    playos_verify_json_free(h->dom);
    memset(h, 0, sizeof(*h));
}

static int validate_manifest_dom(const struct playos_verify_json *m,
                                 int max_api, char *detail, size_t detail_sz)
{
    const char *id, *name, *version, *exe, *arch;
    const struct playos_verify_json *av;
    if (!m || m->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_detail(detail, detail_sz, "manifest is not an object");
        return -1;
    }
    id = j_str(playos_verify_json_get(m, "id"));
    name = j_str(playos_verify_json_get(m, "name"));
    version = j_str(playos_verify_json_get(m, "version"));
    exe = j_str(playos_verify_json_get(m, "executable"));
    arch = j_str(playos_verify_json_get(m, "architecture"));
    av = playos_verify_json_get(m, "api_version");
    if (!id || !name || !version || !exe || !arch || !av) {
        set_detail(detail, detail_sz, "manifest missing required field");
        return -1;
    }
    if (!playos_verify_safe_id(id)) {
        set_detail(detail, detail_sz, "invalid manifest id");
        return -1;
    }
    if (!str_nonempty_trimmed(name) || !str_nonempty_trimmed(version) ||
        !str_nonempty_trimmed(arch)) {
        set_detail(detail, detail_sz, "manifest name/version/architecture invalid");
        return -1;
    }
    if (!manifest_path_ok(exe)) {
        set_detail(detail, detail_sz, "invalid manifest executable path");
        return -1;
    }
    if (!j_is_int(av) || av->integer < 1) {
        set_detail(detail, detail_sz, "invalid manifest api_version");
        return -1;
    }
    if (max_api > 0 && av->integer > max_api) {
        set_detail(detail, detail_sz, "manifest api_version exceeds supported");
        return -1;
    }
    {
        const struct playos_verify_json *g =
            playos_verify_json_get(m, "graphics");
        const struct playos_verify_json *d =
            playos_verify_json_get(m, "description");
        if (g && g->type != PLAYOS_VERIFY_JSON_STRING) {
            set_detail(detail, detail_sz, "manifest graphics must be a string");
            return -1;
        }
        if (d && d->type != PLAYOS_VERIFY_JSON_STRING) {
            set_detail(detail, detail_sz, "manifest description must be a string");
            return -1;
        }
    }
    {
        const struct playos_verify_json *c =
            playos_verify_json_get(m, "controllers");
        const struct playos_verify_json *n =
            playos_verify_json_get(m, "network");
        if (c && !j_is_bool(c)) {
            set_detail(detail, detail_sz, "manifest controllers must be a boolean");
            return -1;
        }
        if (n && !j_is_bool(n)) {
            set_detail(detail, detail_sz, "manifest network must be a boolean");
            return -1;
        }
    }
    {
        const struct playos_verify_json *ic =
            playos_verify_json_get(m, "icon");
        if (ic) {
            const char *is = j_str(ic);
            if (!is || !manifest_path_ok(is)) {
                set_detail(detail, detail_sz, "invalid manifest icon path");
                return -1;
            }
        }
    }
    return 0;
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int pread_full(int fd, void *buf, size_t len, uint64_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, (char *)buf + done, len - done,
                          (off_t)(off + done));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, (const char *)buf + done, len - done);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int parse_header_dom(const char *bytes, size_t len,
                            struct gpk_header *h,
                            char *error, size_t error_size,
                            char *detail, size_t detail_size)
{
    const struct playos_verify_json *v, *files, *installed;
    const char *format;
    size_t i;
    char jerr[PLAYOS_VERIFY_ERROR_MAX + 64];

    jerr[0] = '\0';
    if (playos_verify_json_parse(bytes, len, &h->dom, jerr,
                                 sizeof(jerr)) != 0) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "%s", jerr[0] ? jerr : "invalid header JSON");
        return -1;
    }
    v = h->dom;
    if (v->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "header must be a JSON object");
        return -1;
    }
    format = j_str(playos_verify_json_get(v, "format"));
    if (!format || strcmp(format, "gpk-1") != 0) {
        set_err(error, error_size, "unsupported_format");
        set_detail(detail, detail_size, "unsupported package format");
        return -1;
    }
    {
        static const char *required[] = {
            "format", "app_id", "type", "version", "api_version",
            "architecture", "installed_manifest", "files", "merkle_root",
            "sig_alg", NULL
        };
        const char **r;
        for (r = required; *r; r++) {
            if (!playos_verify_json_get(v, *r)) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "header missing field %s", *r);
                return -1;
            }
        }
    }
    {
        const char *app_id = j_str(playos_verify_json_get(v, "app_id"));
        const char *type = j_str(playos_verify_json_get(v, "type"));
        const char *version = j_str(playos_verify_json_get(v, "version"));
        const char *arch = j_str(playos_verify_json_get(v, "architecture"));
        const char *sig_alg = j_str(playos_verify_json_get(v, "sig_alg"));
        const char *mr_s = j_str(playos_verify_json_get(v, "merkle_root"));
        const struct playos_verify_json *av =
            playos_verify_json_get(v, "api_version");
        const struct playos_verify_json *dv =
            playos_verify_json_get(v, "data_version");

        if (!app_id || !playos_verify_safe_id(app_id)) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid app_id");
            return -1;
        }
        if (!type || strcmp(type, "game") != 0) {
            set_err(error, error_size, "unsupported_type");
            set_detail(detail, detail_size, "unsupported package type");
            return -1;
        }
        if (!version || version[0] == '\0') {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid version");
            return -1;
        }
        if (!j_is_int(av) || av->integer < 1) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid api_version");
            return -1;
        }
        if (!arch || arch[0] == '\0') {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid architecture");
            return -1;
        }
        if (!sig_alg || strcmp(sig_alg, "ed25519") != 0) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "unsupported sig_alg");
            return -1;
        }
        if (!mr_s || !hex64_ok(mr_s)) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid merkle_root");
            return -1;
        }
        if (dv && (!j_is_int(dv) || dv->integer < 1)) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "invalid data_version");
            return -1;
        }
        {
            static const char *optstr[] = {"name", "graphics", NULL};
            const char **o;
            for (o = optstr; *o; o++) {
                const struct playos_verify_json *x =
                    playos_verify_json_get(v, *o);
                if (x && x->type != PLAYOS_VERIFY_JSON_STRING) {
                    set_err(error, error_size, "invalid_header");
                    set_detail(detail, detail_size, "invalid %s", *o);
                    return -1;
                }
            }
        }
        copy_field(h->app_id, sizeof(h->app_id), app_id);
        copy_field(h->type, sizeof(h->type), type);
        copy_field(h->version, sizeof(h->version), version);
        copy_field(h->architecture, sizeof(h->architecture), arch);
        h->api_version = (int)av->integer;
        h->data_version = dv && j_is_int(dv) ? (int)dv->integer : 1;
        if (hex64_parse(mr_s, h->merkle) != 0) {
            set_err(error, error_size, "invalid_header");
            return -1;
        }
    }
    files = playos_verify_json_get(v, "files");
    if (!files || files->type != PLAYOS_VERIFY_JSON_ARRAY ||
        files->item_count == 0) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "package files must be a non-empty array");
        return -1;
    }
    h->files = calloc(files->item_count, sizeof(*h->files));
    if (!h->files) {
        set_err(error, error_size, "invalid_header");
        return -1;
    }
    h->file_count = files->item_count;
    {
        const char *prev = NULL;
        int manifests = 0;
        for (i = 0; i < files->item_count; i++) {
            const struct playos_verify_json *e = files->items[i];
            const char *p, *sha;
            const struct playos_verify_json *sz;
            if (!e || e->type != PLAYOS_VERIFY_JSON_OBJECT ||
                e->member_count != 3 ||
                !playos_verify_json_get(e, "path") ||
                !playos_verify_json_get(e, "size") ||
                !playos_verify_json_get(e, "sha256")) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "files[%zu] schema invalid", i);
                goto fail;
            }
            p = j_str(playos_verify_json_get(e, "path"));
            sha = j_str(playos_verify_json_get(e, "sha256"));
            sz = playos_verify_json_get(e, "size");
            if (!p || !playos_verify_safe_rel_path(p)) {
                set_err(error, error_size, "unsafe_path");
                set_detail(detail, detail_size, "unsafe package path");
                goto fail;
            }
            if (prev && strcmp(prev, p) == 0) {
                set_err(error, error_size, "duplicate_path");
                set_detail(detail, detail_size, "duplicate path %s", p);
                goto fail;
            }
            if (prev && strcmp(prev, p) > 0) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "files not sorted by path");
                goto fail;
            }
            if (!j_is_int(sz) || sz->integer < 0) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "invalid size for %s", p);
                goto fail;
            }
            if (!sha || !hex64_ok(sha)) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "invalid sha256 for %s", p);
                goto fail;
            }
            h->files[i].path = dup_n(p, strlen(p));
            if (!h->files[i].path) {
                set_err(error, error_size, "invalid_header");
                goto fail;
            }
            h->files[i].size = (uint64_t)sz->integer;
            copy_field(h->files[i].sha_hex, sizeof(h->files[i].sha_hex), sha);
            if (hex64_parse(sha, h->files[i].sha) != 0) {
                set_err(error, error_size, "invalid_header");
                goto fail;
            }
            if (strcmp(p, "manifest.json") == 0)
                manifests++;
            if (h->payload_size + h->files[i].size < h->payload_size) {
                set_err(error, error_size, "invalid_header");
                goto fail;
            }
            h->payload_size += h->files[i].size;
            prev = p;
        }
        if (manifests == 0) {
            set_err(error, error_size, "manifest_missing");
            set_detail(detail, detail_size, "package has no manifest.json entry");
            goto fail;
        }
        if (manifests > 1) {
            set_err(error, error_size, "duplicate_path");
            set_detail(detail, detail_size, "duplicate manifest.json entries");
            goto fail;
        }
    }
    installed = playos_verify_json_get(v, "installed_manifest");
    if (!installed || installed->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_err(error, error_size, "invalid_manifest");
        set_detail(detail, detail_size, "installed_manifest must be an object");
        goto fail;
    }
    {
        const char *mid = j_str(playos_verify_json_get(installed, "id"));
        if (!mid || strcmp(mid, h->app_id) != 0) {
            set_err(error, error_size, "manifest_mismatch");
            set_detail(detail, detail_size, "installed_manifest id must equal app_id");
            goto fail;
        }
    }
    return 0;
fail:
    gpk_header_free(h);
    return -1;
}

struct sig_stream {
    int      fd;
    uint64_t remaining;
};

static int sig_stream_read(void *ctx, unsigned char *buf, size_t n,
                           size_t *got)
{
    struct sig_stream *s = ctx;
    ssize_t r;
    if (n > s->remaining)
        n = (size_t)s->remaining;
    if (n == 0) {
        *got = 0;
        return -1;
    }
    do {
        r = read(s->fd, buf, n);
    } while (r < 0 && errno == EINTR);
    if (r <= 0)
        return -1;
    *got = (size_t)r;
    s->remaining -= (uint64_t)r;
    return 0;
}

static void merkle_pair(const unsigned char a[32], const unsigned char b[32],
                        unsigned char out[32])
{
    unsigned char buf[64];
    playos_vc_sha256_ctx ctx;
    memcpy(buf, a, 32);
    memcpy(buf + 32, b, 32);
    playos_vc_sha256_init(&ctx);
    playos_vc_sha256_update(&ctx, buf, 64);
    playos_vc_sha256_final(&ctx, out);
}

static int merkle_root(unsigned char (*leaves)[32], size_t n,
                       unsigned char out[32])
{
    unsigned char tmp[32];
    size_t level_n = n;
    while (level_n > 1) {
        size_t i, out_n = 0;
        for (i = 0; i + 1 < level_n; i += 2) {
            merkle_pair(leaves[i], leaves[i + 1], tmp);
            memcpy(leaves[out_n++], tmp, 32);
        }
        if (level_n % 2 == 1)
            memcpy(leaves[out_n++], leaves[level_n - 1], 32);
        level_n = out_n;
    }
    memcpy(out, leaves[0], 32);
    return 0;
}

static int gpk_verify_internal(int fd, uint64_t file_size,
                               struct gpk_header *h,
                               const unsigned char platform_key[32],
                               int max_api_version,
                               const char *expected_arch,
                               struct playos_verify_gpk *info,
                               char *error, size_t error_size,
                               char *detail, size_t detail_size)
{
    unsigned char prefix[8];
    uint32_t header_len;
    char *header_bytes = NULL;
    char *manifest_blob = NULL;
    const struct playos_verify_json *installed = NULL;
    unsigned char sig[GPK_SIG_LEN];
    unsigned char raw_siglen[4];
    uint64_t blobs_start, trailer_start, actual_blob_bytes;
    unsigned char (*leaves)[32] = NULL;
    size_t leaves_n = 0;
    size_t i;
    int rc = -1;

    if (file_size < 8 + 4 + GPK_SIG_LEN) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "file too small");
        return -1;
    }
    if (pread_full(fd, prefix, 8, 0) != 0) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "cannot read package header");
        return -1;
    }
    if (memcmp(prefix, GPK_MAGIC, 4) != 0) {
        set_err(error, error_size, "unsupported_format");
        set_detail(detail, detail_size, "bad magic");
        return -1;
    }
    header_len = le32(prefix + 4);
    if (header_len == 0 || header_len > PLAYOS_VERIFY_HEADER_MAX) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "invalid header length");
        return -1;
    }
    if ((uint64_t)8 + header_len > file_size) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "truncated header");
        return -1;
    }
    header_bytes = malloc((size_t)header_len + 1);
    if (!header_bytes) {
        set_err(error, error_size, "invalid_structure");
        return -1;
    }
    if (pread_full(fd, header_bytes, header_len, 8) != 0) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "cannot read header");
        goto out;
    }
    header_bytes[header_len] = '\0';

    if (parse_header_dom(header_bytes, header_len, h,
                         error, error_size,
                         detail, detail_size) != 0)
        goto out;

    if (max_api_version > 0 && h->api_version > max_api_version) {
        set_err(error, error_size, "api_too_new");
        set_detail(detail, detail_size, "package api_version %d > %d",
                   h->api_version, max_api_version);
        goto out;
    }
    if (expected_arch && expected_arch[0] &&
        strcmp(h->architecture, expected_arch) != 0) {
        set_err(error, error_size, "arch_mismatch");
        set_detail(detail, detail_size, "package architecture %s != %s",
                   h->architecture, expected_arch);
        goto out;
    }
    installed = playos_verify_json_get(h->dom, "installed_manifest");
    if (validate_manifest_dom(installed, max_api_version,
                              detail, detail_size) != 0) {
        set_err(error, error_size, "invalid_manifest");
        goto out;
    }

    blobs_start = (uint64_t)8 + header_len;
    trailer_start = file_size - (4 + GPK_SIG_LEN);
    if (trailer_start < blobs_start) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "package truncated (payload/signature)");
        goto out;
    }
    actual_blob_bytes = trailer_start - blobs_start;
    if (actual_blob_bytes != h->payload_size) {
        set_err(error, error_size, "size_mismatch");
        set_detail(detail, detail_size, "header files total %llu, payload %llu",
                   (unsigned long long)h->payload_size,
                   (unsigned long long)actual_blob_bytes);
        goto out;
    }
    if (pread_full(fd, raw_siglen, 4, trailer_start) != 0 ||
        le32(raw_siglen) != GPK_SIG_LEN) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "invalid signature length");
        goto out;
    }
    if (pread_full(fd, sig, GPK_SIG_LEN, trailer_start + 4) != 0) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "truncated signature");
        goto out;
    }

    /* Signature over every byte before the trailing sig_len. */
    if (lseek(fd, 0, SEEK_SET) < 0) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    {
        struct sig_stream ss;
        ss.fd = fd;
        ss.remaining = trailer_start;
        if (playos_vc_ed25519_stream(sig, platform_key,
                                         sig_stream_read, &ss,
                                         trailer_start) != 0) {
            set_err(error, error_size, "invalid_signature");
            set_detail(detail, detail_size, "package signature verification failed");
            goto out;
        }
    }

    leaves = calloc(h->file_count, sizeof(*leaves));
    if (!leaves) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    {
        uint64_t offset = blobs_start;
        for (i = 0; i < h->file_count; i++) {
            struct gpk_file *f = &h->files[i];
            playos_vc_sha256_ctx fctx, lctx;
            unsigned char fdig[32], lbuf[PLAYOS_VERIFY_PATH_MAX + 1];
            size_t path_len = strlen(f->path);
            uint64_t done = 0;
            int is_manifest = strcmp(f->path, "manifest.json") == 0;

            if (is_manifest && f->size > PLAYOS_VERIFY_MANIFEST_MAX) {
                set_err(error, error_size, "invalid_manifest");
                set_detail(detail, detail_size, "manifest.json exceeds size limit");
                goto out;
            }
            if (is_manifest) {
                manifest_blob = malloc((size_t)f->size + 1);
                if (!manifest_blob) {
                    set_err(error, error_size, "invalid_structure");
                    goto out;
                }
            }
            playos_vc_sha256_init(&fctx);
            playos_vc_sha256_init(&lctx);
            memcpy(lbuf, f->path, path_len);
            lbuf[path_len] = 0;
            playos_vc_sha256_update(&lctx, lbuf, path_len + 1);
            while (done < f->size) {
                unsigned char chunk[GPK_CHUNK];
                size_t want = sizeof(chunk);
                if ((uint64_t)want > f->size - done)
                    want = (size_t)(f->size - done);
                if (pread_full(fd, chunk, want, offset + done) != 0) {
                    set_err(error, error_size, "invalid_structure");
                    set_detail(detail, detail_size, "cannot read payload for %s",
                               f->path);
                    goto out;
                }
                playos_vc_sha256_update(&fctx, chunk, want);
                playos_vc_sha256_update(&lctx, chunk, want);
                if (is_manifest)
                    memcpy(manifest_blob + done, chunk, want);
                done += want;
            }
            playos_vc_sha256_final(&fctx, fdig);
            if (memcmp(fdig, f->sha, 32) != 0) {
                set_err(error, error_size, "hash_mismatch");
                set_detail(detail, detail_size, "SHA-256 mismatch for %s", f->path);
                goto out;
            }
            playos_vc_sha256_final(&lctx, leaves[leaves_n++]);
            if (is_manifest)
                manifest_blob[f->size] = '\0';
            offset += f->size;
        }
    }
    {
        unsigned char root[32];
        merkle_root(leaves, leaves_n, root);
        if (memcmp(root, h->merkle, 32) != 0) {
            set_err(error, error_size, "bad_merkle");
            set_detail(detail, detail_size, "Merkle root mismatch");
            goto out;
        }
        memcpy(leaves[0], root, 32);
    }
    {
        char *canon = NULL;
        size_t canon_len = 0;
        if (playos_verify_json_canonical(installed, NULL,
                                         &canon, &canon_len) != 0) {
            set_err(error, error_size, "invalid_manifest");
            goto out;
        }
        {
            size_t msize = 0;
            for (i = 0; i < h->file_count; i++) {
                if (strcmp(h->files[i].path, "manifest.json") == 0)
                    msize = (size_t)h->files[i].size;
            }
            if (!manifest_blob || canon_len != msize ||
                memcmp(canon, manifest_blob, canon_len) != 0) {
                set_err(error, error_size, "manifest_mismatch");
                set_detail(detail, detail_size,
                           "manifest.json differs from installed_manifest");
                free(canon);
                goto out;
            }
        }
        /* executable and icon must exist in package files. */
        {
            const char *exe = j_str(playos_verify_json_get(installed, "executable"));
            const char *icon = j_str(playos_verify_json_get(installed, "icon"));
            int have_exe = 0, have_icon = 0;
            for (i = 0; i < h->file_count; i++) {
                if (exe && strcmp(exe, h->files[i].path) == 0)
                    have_exe = 1;
                if (icon && strcmp(icon, h->files[i].path) == 0)
                    have_icon = 1;
            }
            if (!have_exe || (icon && !have_icon)) {
                set_err(error, error_size, "invalid_manifest");
                set_detail(detail, detail_size,
                           "manifest executable/icon not in package");
                free(canon);
                goto out;
            }
        }
        if (info) {
            const char *name = j_str(playos_verify_json_get(installed, "name"));
            const char *desc = j_str(playos_verify_json_get(installed, "description"));
            const char *exe = j_str(playos_verify_json_get(installed, "executable"));
            const char *icon = j_str(playos_verify_json_get(installed, "icon"));
            memset(info, 0, sizeof(*info));
            copy_field(info->app_id, sizeof(info->app_id), h->app_id);
            copy_field(info->type, sizeof(info->type), h->type);
            copy_field(info->version, sizeof(info->version), h->version);
            copy_field(info->name, sizeof(info->name), name);
            copy_field(info->description, sizeof(info->description), desc);
            copy_field(info->architecture, sizeof(info->architecture),
                       h->architecture);
            copy_field(info->executable, sizeof(info->executable), exe);
            copy_field(info->icon, sizeof(info->icon), icon);
            info->api_version = h->api_version;
            info->data_version = h->data_version;
            info->file_count = h->file_count;
            info->payload_size = h->payload_size;
            info->package_size = file_size;
            playos_vc_sha256_hex(leaves[0], 32, info->merkle_root);
            {
                playos_vc_sha256_ctx all;
                unsigned char d[32];
                unsigned char chunk[GPK_CHUNK];
                uint64_t off = 0;
                playos_vc_sha256_init(&all);
                while (off < file_size) {
                    size_t want = sizeof(chunk);
                    if ((uint64_t)want > file_size - off)
                        want = (size_t)(file_size - off);
                    if (pread_full(fd, chunk, want, off) != 0)
                        break;
                    playos_vc_sha256_update(&all, chunk, want);
                    off += want;
                }
                playos_vc_sha256_final(&all, d);
                playos_vc_sha256_hex(d, 32, info->sha256);
            }
            info->manifest_json = canon;
            info->manifest_len = canon_len;
            canon = NULL;
            if (!info->manifest_json) {
                set_err(error, error_size, "invalid_manifest");
                goto out;
            }
        }
        free(canon);
    }
    rc = 0;
out:
    free(header_bytes);
    free(manifest_blob);
    free(leaves);
    if (rc != 0)
        gpk_header_free(h);
    return rc;
}

void playos_verify_gpk_free(struct playos_verify_gpk *info)
{
    if (!info)
        return;
    free(info->manifest_json);
    memset(info, 0, sizeof(*info));
}

int playos_verify_gpk(const char *path,
                      const unsigned char platform_key[32],
                      int max_api_version,
                      const char *expected_arch,
                      struct playos_verify_gpk *info,
                      char *error, size_t error_size,
                      char *detail, size_t detail_size)
{
    int fd;
    struct stat st;
    struct gpk_header h;
    int rc;

    if (info)
        memset(info, 0, sizeof(*info));
    if (error && error_size)
        error[0] = '\0';
    if (detail && detail_size)
        detail[0] = '\0';
    if (!path || !platform_key) {
        set_err(error, error_size, "invalid_structure");
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(error, error_size, "file_not_found");
        set_detail(detail, detail_size, "cannot open package: %s", strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        set_err(error, error_size, "invalid_structure");
        return -1;
    }
    memset(&h, 0, sizeof(h));
    rc = gpk_verify_internal(fd, (uint64_t)st.st_size, &h, platform_key,
                             max_api_version, expected_arch, info,
                             error, error_size, detail, detail_size);
    close(fd);
    gpk_header_free(&h);
    if (rc != 0 && info)
        playos_verify_gpk_free(info);
    return rc;
}

/* ── extraction ────────────────────────────────────────────────────── */

static int mkdir_p(const char *path)
{
    char tmp[PLAYOS_VERIFY_PATH_MAX * 2];
    size_t len, i;
    if (!path || strlen(path) >= sizeof(tmp))
        return -1;
    snprintf(tmp, sizeof(tmp), "%s", path);
    len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    for (i = 1; i <= len; i++) {
        if (i == len || tmp[i] == '/') {
            char save = tmp[i];
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = save;
        }
    }
    return 0;
}

int playos_verify_gpk_extract(const char *gpk_path, const char *dest_dir,
                              const unsigned char platform_key[32],
                              int max_api_version,
                              const char *expected_arch,
                              struct playos_verify_gpk *info,
                              char *error, size_t error_size,
                              char *detail, size_t detail_size)
{
    struct playos_verify_gpk local_info;
    struct gpk_header h;
    int fd = -1;
    int rc = -1;
    uint64_t offset;
    size_t i;
    char *header_bytes = NULL;
    uint32_t header_len;

    if (!gpk_path || !dest_dir || !platform_key) {
        set_err(error, error_size, "install_failed");
        return -1;
    }
    memset(&local_info, 0, sizeof(local_info));
    memset(&h, 0, sizeof(h));
    if (playos_verify_gpk(gpk_path, platform_key, max_api_version,
                          expected_arch, &local_info,
                          error, error_size, detail, detail_size) != 0)
        return -1;
    if (mkdir_p(dest_dir) != 0) {
        set_err(error, error_size, "install_failed");
        set_detail(detail, detail_size, "cannot create %s: %s",
                   dest_dir, strerror(errno));
        goto out;
    }
    fd = open(gpk_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(error, error_size, "install_failed");
        goto out;
    }
    {
        unsigned char pre[8];
        struct stat st;
        if (fstat(fd, &st) != 0 || pread_full(fd, pre, 8, 0) != 0) {
            set_err(error, error_size, "install_failed");
            goto out;
        }
        header_len = le32(pre + 4);
        header_bytes = malloc((size_t)header_len + 1);
        if (!header_bytes ||
            pread_full(fd, header_bytes, header_len, 8) != 0) {
            set_err(error, error_size, "install_failed");
            goto out;
        }
        header_bytes[header_len] = '\0';
        if (parse_header_dom(header_bytes, header_len, &h,
                             error, error_size, detail, detail_size) != 0)
            goto out;
    }
    offset = 8 + (uint64_t)header_len;
    for (i = 0; i < h.file_count; i++) {
        struct gpk_file *f = &h.files[i];
        char outpath[PLAYOS_VERIFY_PATH_MAX * 2];
        char dirpath[PLAYOS_VERIFY_PATH_MAX * 2];
        const char *slash;
        int outfd;
        struct stat lst;
        uint64_t done = 0;
        playos_vc_sha256_ctx ctx;
        unsigned char dig[32];

        if (snprintf(outpath, sizeof(outpath), "%s/%s", dest_dir, f->path) >=
            (int)sizeof(outpath)) {
            set_err(error, error_size, "unsafe_path");
            goto out;
        }
        snprintf(dirpath, sizeof(dirpath), "%s", outpath);
        slash = strrchr(dirpath, '/');
        if (slash) {
            char s = dirpath[slash - dirpath];
            (void)s;
            dirpath[slash - dirpath] = '\0';
            if (dirpath[0] && mkdir_p(dirpath) != 0) {
                set_err(error, error_size, "install_failed");
                goto out;
            }
        }
        if (lstat(outpath, &lst) == 0) {
            if (S_ISLNK(lst.st_mode)) {
                set_err(error, error_size, "unsafe_path");
                set_detail(detail, detail_size, "unsafe extraction target %s",
                           f->path);
                goto out;
            }
            if (S_ISDIR(lst.st_mode)) {
                set_err(error, error_size, "install_failed");
                set_detail(detail, detail_size,
                           "extraction target is a directory: %s", f->path);
                goto out;
            }
        }
        outfd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW |
                              O_CLOEXEC, 0644);
        if (outfd < 0) {
            set_err(error, error_size, "install_failed");
            set_detail(detail, detail_size, "cannot write %s: %s",
                       f->path, strerror(errno));
            goto out;
        }
        playos_vc_sha256_init(&ctx);
        while (done < f->size) {
            unsigned char chunk[GPK_CHUNK];
            size_t want = sizeof(chunk);
            if ((uint64_t)want > f->size - done)
                want = (size_t)(f->size - done);
            if (pread_full(fd, chunk, want, offset + done) != 0) {
                close(outfd);
                set_err(error, error_size, "install_failed");
                goto out;
            }
            playos_vc_sha256_update(&ctx, chunk, want);
            if (write_full(outfd, chunk, want) != 0) {
                close(outfd);
                set_err(error, error_size, "install_failed");
                goto out;
            }
            done += want;
        }
        playos_vc_sha256_final(&ctx, dig);
        if (memcmp(dig, f->sha, 32) != 0) {
            close(outfd);
            set_err(error, error_size, "hash_mismatch");
            goto out;
        }
        {
            const char *exe =
                local_info.executable[0] ? local_info.executable : NULL;
            mode_t mode = (exe && strcmp(exe, f->path) == 0) ? 0755 : 0644;
            if (fchmod(outfd, mode) != 0) {
                close(outfd);
                set_err(error, error_size, "install_failed");
                goto out;
            }
        }
        if (close(outfd) != 0) {
            set_err(error, error_size, "install_failed");
            goto out;
        }
        offset += f->size;
    }
    if (info)
        *info = local_info;
    else
        playos_verify_gpk_free(&local_info);
    memset(&local_info, 0, sizeof(local_info));
    rc = 0;
out:
    if (fd >= 0)
        close(fd);
    free(header_bytes);
    gpk_header_free(&h);
    playos_verify_gpk_free(&local_info);
    return rc;
}

/* ── catalog verification ──────────────────────────────────────────── */

void playos_verify_catalog_free(struct playos_verify_catalog *cat)
{
    if (!cat)
        return;
    free(cat->items);
    free(cat->canonical);
    memset(cat, 0, sizeof(*cat));
}

static int url_ok(const char *u)
{
    const char *p;
    if (!u || !*u)
        return 0;
    if (!isalpha((unsigned char)u[0]))
        return 0;
    p = u + 1;
    while (*p && *p != ':') {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '+' || c == '.' || c == '-'))
            return 0;
        p++;
    }
    if (p - u < 1 || strncmp(p, "://", 3) != 0)
        return 0;
    p += 3;
    if (!*p)
        return 0;
    for (; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            return 0;
    }
    return 1;
}

static int catalog_allowed_key(const char *k)
{
    static const char *allowed[] = {
        "catalog_version", "store_id", "generated_at", "items",
        "signature", NULL
    };
    const char **a;
    for (a = allowed; *a; a++)
        if (strcmp(*a, k) == 0)
            return 1;
    return 0;
}

static int catalog_item_key(const char *k, int *required)
{
    static const char *req[] = {
        "app_id", "type", "version", "size", "sha256", "url", "min_api", NULL
    };
    static const char *opt[] = {"name", "description", "icon_url", NULL};
    const char **a;
    *required = 0;
    for (a = req; *a; a++)
        if (strcmp(*a, k) == 0) {
            *required = 1;
            return 1;
        }
    for (a = opt; *a; a++)
        if (strcmp(*a, k) == 0)
            return 1;
    return 0;
}

int playos_verify_catalog(const char *data, size_t len,
                          const unsigned char store_key[32],
                          const char *expected_store_id,
                          struct playos_verify_catalog *out,
                          char *error, size_t error_size,
                          char *detail, size_t detail_size)
{
    struct playos_verify_json *dom = NULL;
    const struct playos_verify_json *v, *items, *sigv;
    const char *store_id, *generated_at, *sig_b64;
    char jerr[PLAYOS_VERIFY_ERROR_MAX + 64];
    unsigned char sig[64];
    size_t sig_len = 0;
    char *canon = NULL;
    size_t canon_len = 0;
    size_t i;
    int rc = -1;

    if (out)
        memset(out, 0, sizeof(*out));
    if (error && error_size)
        error[0] = '\0';
    if (detail && detail_size)
        detail[0] = '\0';
    if (!data || !store_key) {
        set_err(error, error_size, "invalid_catalog");
        return -1;
    }
    if (len > PLAYOS_VERIFY_CATALOG_MAX) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "catalog exceeds size limit");
        return -1;
    }
    jerr[0] = '\0';
    if (playos_verify_json_parse(data, len, &dom, jerr, sizeof(jerr)) != 0) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "%s", jerr[0] ? jerr : "invalid catalog JSON");
        return -1;
    }
    v = dom;
    if (v->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "catalog must be a JSON object");
        goto out;
    }
    for (i = 0; i < v->member_count; i++) {
        if (!catalog_allowed_key(v->keys[i])) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "unexpected catalog key %s",
                       v->keys[i]);
            goto out;
        }
    }
    {
        static const char *required[] = {
            "catalog_version", "store_id", "generated_at", "items",
            "signature", NULL
        };
        const char **r;
        for (r = required; *r; r++) {
            if (!playos_verify_json_get(v, *r)) {
                set_err(error, error_size, "invalid_catalog");
                set_detail(detail, detail_size, "catalog missing field %s", *r);
                goto out;
            }
        }
    }
    {
        const struct playos_verify_json *cv =
            playos_verify_json_get(v, "catalog_version");
        if (!j_is_int(cv) || cv->integer != 1) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "catalog_version must be 1");
            goto out;
        }
        store_id = j_str(playos_verify_json_get(v, "store_id"));
        if (!store_id || !store_id[0]) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "store_id must be a non-empty string");
            goto out;
        }
        generated_at = j_str(playos_verify_json_get(v, "generated_at"));
        if (!generated_at || !playos_verify_timestamp(generated_at)) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "invalid generated_at");
            goto out;
        }
    }
    sigv = playos_verify_json_get(v, "signature");
    if (sigv->type != PLAYOS_VERIFY_JSON_STRING) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "signature must be a string");
        goto out;
    }
    items = playos_verify_json_get(v, "items");
    if (!items || items->type != PLAYOS_VERIFY_JSON_ARRAY) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "items must be an array");
        goto out;
    }
    if (items->item_count > CATALOG_MAX_ITEMS) {
        set_err(error, error_size, "invalid_catalog");
        set_detail(detail, detail_size, "too many catalog items");
        goto out;
    }
    if (out) {
        copy_field(out->store_id, sizeof(out->store_id), store_id);
        copy_field(out->generated_at, sizeof(out->generated_at), generated_at);
        out->catalog_version = 1;
        if (items->item_count) {
            out->items = calloc(items->item_count, sizeof(*out->items));
            if (!out->items) {
                set_err(error, error_size, "invalid_catalog");
                goto out;
            }
        }
        out->item_count = items->item_count;
    }
    for (i = 0; i < items->item_count; i++) {
        const struct playos_verify_json *it = items->items[i];
        struct playos_verify_catalog_item *dst =
            out ? &out->items[i] : NULL;
        const char *app_id, *type, *version, *sha, *url, *name, *desc, *icon;
        const struct playos_verify_json *sz, *min_api;
        size_t m;
        int seen_required = 0;

        if (!it || it->type != PLAYOS_VERIFY_JSON_OBJECT) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "items[%zu] must be an object", i);
            goto out;
        }
        for (m = 0; m < it->member_count; m++) {
            int req = 0;
            if (!catalog_item_key(it->keys[m], &req)) {
                set_err(error, error_size, "invalid_catalog");
                set_detail(detail, detail_size,
                           "items[%zu] unexpected key %s", i, it->keys[m]);
                goto out;
            }
            if (req)
                seen_required++;
        }
        if (seen_required != 7) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "items[%zu] missing keys", i);
            goto out;
        }
        app_id = j_str(playos_verify_json_get(it, "app_id"));
        type = j_str(playos_verify_json_get(it, "type"));
        version = j_str(playos_verify_json_get(it, "version"));
        sz = playos_verify_json_get(it, "size");
        sha = j_str(playos_verify_json_get(it, "sha256"));
        url = j_str(playos_verify_json_get(it, "url"));
        min_api = playos_verify_json_get(it, "min_api");
        name = j_str(playos_verify_json_get(it, "name"));
        desc = j_str(playos_verify_json_get(it, "description"));
        icon = j_str(playos_verify_json_get(it, "icon_url"));
        if (!app_id || !app_id[0] || !type ||
            (strcmp(type, "game") != 0 && strcmp(type, "theme") != 0) ||
            !version || !version[0] || !j_is_int(sz) || sz->integer < 1 ||
            !sha || !hex64_ok(sha) || !url || !url_ok(url) ||
            !j_is_int(min_api) || min_api->integer < 1) {
            set_err(error, error_size, "invalid_catalog");
            set_detail(detail, detail_size, "items[%zu] invalid fields", i);
            goto out;
        }
        if (playos_verify_json_get(it, "name") && !name) {
            set_err(error, error_size, "invalid_catalog");
            goto out;
        }
        if (playos_verify_json_get(it, "description") && !desc) {
            set_err(error, error_size, "invalid_catalog");
            goto out;
        }
        if (playos_verify_json_get(it, "icon_url") &&
            (!icon || !url_ok(icon))) {
            set_err(error, error_size, "invalid_catalog");
            goto out;
        }
        if (dst) {
            copy_field(dst->app_id, sizeof(dst->app_id), app_id);
            copy_field(dst->type, sizeof(dst->type), type);
            copy_field(dst->version, sizeof(dst->version), version);
            copy_field(dst->name, sizeof(dst->name), name);
            copy_field(dst->description, sizeof(dst->description), desc);
            copy_field(dst->sha256, sizeof(dst->sha256), sha);
            copy_field(dst->url, sizeof(dst->url), url);
            copy_field(dst->icon_url, sizeof(dst->icon_url), icon);
            dst->size = (uint64_t)sz->integer;
            dst->min_api = (int)min_api->integer;
        }
    }
    sig_b64 = j_str(sigv);
    if (!sig_b64 || !sig_b64[0]) {
        set_err(error, error_size, "invalid_catalog_signature");
        set_detail(detail, detail_size, "catalog is unsigned");
        goto out;
    }
    if (playos_verify_base64_decode(sig_b64, sig, sizeof(sig), &sig_len) != 0 ||
        sig_len != 64) {
        set_err(error, error_size, "invalid_catalog_signature");
        set_detail(detail, detail_size, "catalog signature is not valid base64/64 bytes");
        goto out;
    }
    if (playos_verify_json_canonical(v, "signature",
                                     &canon, &canon_len) != 0) {
        set_err(error, error_size, "invalid_catalog");
        goto out;
    }
    if (playos_verify_ed25519(sig, (const unsigned char *)canon, canon_len,
                              store_key) != 0) {
        set_err(error, error_size, "invalid_catalog_signature");
        set_detail(detail, detail_size, "catalog signature verification failed");
        goto out;
    }
    if (expected_store_id && expected_store_id[0] &&
        strcmp(expected_store_id, store_id) != 0) {
        set_err(error, error_size, "invalid_catalog_signature");
        set_detail(detail, detail_size, "catalog store_id %s != expected %s",
                   store_id, expected_store_id);
        goto out;
    }
    if (out) {
        char *full = NULL;
        size_t full_len = 0;
        if (playos_verify_json_canonical(v, NULL, &full, &full_len) != 0) {
            set_err(error, error_size, "invalid_catalog");
            goto out;
        }
        out->canonical = full;
        out->canonical_len = full_len;
    }
    rc = 0;
out:
    free(canon);
    playos_verify_json_free(dom);
    if (rc != 0 && out)
        playos_verify_catalog_free(out);
    return rc;
}

/* ── entitlement records ───────────────────────────────────────────── */

int playos_verify_entitlement_build(const char *app_id, const char *store_id,
                                    const char *package_sha256,
                                    const char *granted_at,
                                    const unsigned char key[32],
                                    char *out, size_t out_size)
{
    char signable[1024];
    char mac_b64[64];
    unsigned char mac[32];
    int n;
    int mac_len;

    if (!app_id || !store_id || !package_sha256 || !granted_at || !key ||
        !out)
        return -1;
    if (!playos_verify_safe_id(app_id) || !playos_verify_safe_id(store_id))
        return -1;
    if (!hex64_ok(package_sha256) || !playos_verify_timestamp(granted_at))
        return -1;
    n = snprintf(signable, sizeof(signable),
                 "{\"app_id\":\"%s\",\"grant\":\"free\",\"granted_at\":\"%s\","
                 "\"package_sha256\":\"%s\",\"store_id\":\"%s\",\"v\":1}",
                 app_id, granted_at, package_sha256, store_id);
    if (n < 0 || (size_t)n >= sizeof(signable))
        return -1;
    playos_vc_hmac_sha256(key, 32, (const unsigned char *)signable,
                              (size_t)n, mac);
    mac_len = playos_verify_base64_encode(mac, 32, mac_b64, sizeof(mac_b64));
    if (mac_len < 0)
        return -1;
    n = snprintf(out, out_size,
                 "{\"app_id\":\"%s\",\"grant\":\"free\",\"granted_at\":\"%s\","
                 "\"mac\":\"%s\",\"package_sha256\":\"%s\","
                 "\"store_id\":\"%s\",\"v\":1}",
                 app_id, granted_at, mac_b64, package_sha256, store_id);
    if (n < 0 || (size_t)n >= out_size)
        return -1;
    return 0;
}

static int ct_eq(const unsigned char *a, const unsigned char *b, size_t n)
{
    unsigned char diff = 0;
    size_t i;
    for (i = 0; i < n; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

int playos_verify_entitlement_check(const char *json, size_t len,
                                    const char *expect_app_id,
                                    const char *expect_store_id,
                                    const unsigned char key[32],
                                    char *out_sha256, size_t out_sha256_size,
                                    char *error, size_t error_size,
                                    char *detail, size_t detail_size)
{
    struct playos_verify_json *dom = NULL;
    const struct playos_verify_json *v, *jv, *gr, *app, *ga, *st, *sha, *macv;
    const char *app_id, *grant, *granted_at, *store_id, *sha_s, *mac_s;
    char jerr[128];
    char *canon = NULL;
    size_t canon_len = 0;
    unsigned char mac[32], expect_mac[32];
    size_t mac_len = 0;
    int rc = -1;

    if (error && error_size)
        error[0] = '\0';
    if (json && len <= 4096) {
        jerr[0] = '\0';
        if (playos_verify_json_parse(json, len, &dom, jerr, sizeof(jerr)) != 0) {
            set_err(error, error_size, "invalid_entitlement");
            set_detail(detail, detail_size, "%s", jerr[0] ? jerr : "invalid JSON");
            return -1;
        }
    } else {
        set_err(error, error_size, "invalid_entitlement");
        return -1;
    }
    v = dom;
    if (v->type != PLAYOS_VERIFY_JSON_OBJECT || v->member_count != 7) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement schema invalid");
        goto out;
    }
    jv = playos_verify_json_get(v, "v");
    gr = playos_verify_json_get(v, "grant");
    app = playos_verify_json_get(v, "app_id");
    ga = playos_verify_json_get(v, "granted_at");
    st = playos_verify_json_get(v, "store_id");
    sha = playos_verify_json_get(v, "package_sha256");
    macv = playos_verify_json_get(v, "mac");
    if (!jv || !j_is_int(jv) || jv->integer != 1 ||
        !gr || !(grant = j_str(gr)) || strcmp(grant, "free") != 0 ||
        !app || !(app_id = j_str(app)) ||
        !ga || !(granted_at = j_str(ga)) || !playos_verify_timestamp(granted_at) ||
        !st || !(store_id = j_str(st)) ||
        !sha || !(sha_s = j_str(sha)) || !hex64_ok(sha_s) ||
        !macv || !(mac_s = j_str(macv))) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement fields invalid");
        goto out;
    }
    if (expect_app_id && expect_app_id[0] &&
        strcmp(app_id, expect_app_id) != 0) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement app_id mismatch");
        goto out;
    }
    if (expect_store_id && expect_store_id[0] &&
        strcmp(store_id, expect_store_id) != 0) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement store_id mismatch");
        goto out;
    }
    if (playos_verify_base64_decode(mac_s, mac, sizeof(mac), &mac_len) != 0 ||
        mac_len != 32) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement mac invalid");
        goto out;
    }
    if (playos_verify_json_canonical(v, "mac", &canon, &canon_len) != 0) {
        set_err(error, error_size, "invalid_entitlement");
        goto out;
    }
    playos_vc_hmac_sha256(key, 32, (const unsigned char *)canon,
                              canon_len, expect_mac);
    if (!ct_eq(mac, expect_mac, 32)) {
        set_err(error, error_size, "invalid_entitlement");
        set_detail(detail, detail_size, "entitlement HMAC mismatch");
        goto out;
    }
    if (out_sha256 && out_sha256_size)
        copy_field(out_sha256, out_sha256_size, sha_s);
    rc = 0;
out:
    free(canon);
    playos_verify_json_free(dom);
    return rc;
}

/* ── Sprint 132: .gpd delta packages and deltas-v1 index ───────────── */

#define GPD_MAGIC "GPD1"
#define GPD_MAX_OPS PLAYOS_VERIFY_DELTA_MAX_OPS
#define GPD_MAX_INSERT_BYTES (4ULL * 1024ULL * 1024ULL * 1024ULL)
#define GPD_PATH_MAX 2048

struct gpd_file {
    char           *path;
    uint64_t        size;
    unsigned char   sha[32];
};

struct gpd_op {
    int             is_copy;
    char           *source;
    uint64_t        offset;
    uint64_t        length;
    uint64_t        size;
    unsigned char   sha[32];
};

struct gpd_target_file {
    char           *path;
    uint64_t        size;
    unsigned char   sha[32];
    struct gpd_op  *ops;
    size_t          op_count;
};

struct gpd_header {
    char                    app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char                    from_version[PLAYOS_VERIFY_VERSION_MAX];
    char                    to_version[PLAYOS_VERIFY_VERSION_MAX];
    char                    from_sha_hex[PLAYOS_VERIFY_SHA256_MAX];
    char                    to_sha_hex[PLAYOS_VERIFY_SHA256_MAX];
    unsigned char           from_pkg_sha[32];
    unsigned char           to_pkg_sha[32];
    unsigned char           from_merkle[32];
    unsigned char           to_merkle[32];
    char                    architecture[PLAYOS_VERIFY_ALG_MAX];
    int                     api_version;
    uint64_t                payload_size;
    char                    executable[PLAYOS_VERIFY_PATH_MAX];
    char                   *manifest_canon;
    size_t                  manifest_len;
    struct gpd_file        *base_files;
    size_t                  base_count;
    struct gpd_target_file *target_files;
    size_t                  target_count;
    size_t                  total_ops;
    uint64_t                insert_total;
};

static void gpd_header_free(struct gpd_header *h)
{
    size_t i, j;
    if (!h)
        return;
    if (h->base_files) {
        for (i = 0; i < h->base_count; i++)
            free(h->base_files[i].path);
        free(h->base_files);
    }
    if (h->target_files) {
        for (i = 0; i < h->target_count; i++) {
            struct gpd_target_file *tf = &h->target_files[i];
            for (j = 0; j < tf->op_count; j++)
                free(tf->ops[j].source);
            free(tf->ops);
            free(tf->path);
        }
        free(h->target_files);
    }
    free(h->manifest_canon);
    memset(h, 0, sizeof(*h));
}

void playos_verify_delta_free(struct playos_verify_delta *info)
{
    if (info)
        memset(info, 0, sizeof(*info));
}

void playos_verify_delta_index_free(struct playos_verify_delta_index *idx)
{
    if (!idx)
        return;
    free(idx->items);
    free(idx->canonical);
    memset(idx, 0, sizeof(*idx));
}

static int gpd_key_in(const char *k, const char *const *list, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(k, list[i]) == 0)
            return 1;
    return 0;
}

static int gpd_object_keys_allowed(const struct playos_verify_json *o,
                                   const char *const *allowed, size_t n)
{
    size_t i;
    for (i = 0; i < o->member_count; i++)
        if (!gpd_key_in(o->keys[i], allowed, n))
            return 0;
    return 1;
}

static int gpd_object_require(const struct playos_verify_json *o,
                              const char *const *required, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (!playos_verify_json_get(o, required[i]))
            return 0;
    return 1;
}

static int gpd_uint(const struct playos_verify_json *v, uint64_t *out)
{
    if (!j_is_int(v) || v->integer < 0)
        return -1;
    *out = (uint64_t)v->integer;
    return 0;
}

static int gpd_version_ok(const char *v)
{
    size_t i, n;
    if (!v)
        return 0;
    n = strlen(v);
    if (n == 0 || n >= PLAYOS_VERIFY_VERSION_MAX)
        return 0;
    if (!((v[0] >= 'a' && v[0] <= 'z') || (v[0] >= 'A' && v[0] <= 'Z') ||
          (v[0] >= '0' && v[0] <= '9')))
        return 0;
    for (i = 1; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' ||
              c == '-'))
            return 0;
    }
    return 1;
}

static int gpd_parse_base_files(const struct playos_verify_json *arr,
                                struct gpd_file **out, size_t *out_count,
                                char *error, size_t error_size,
                                char *detail, size_t detail_size)
{
    static const char *allowed[] = {"path", "size", "sha256"};
    size_t i, n;
    struct gpd_file *files;
    const char *prev = NULL;

    *out = NULL;
    *out_count = 0;
    if (!arr || arr->type != PLAYOS_VERIFY_JSON_ARRAY || arr->item_count == 0 ||
        arr->item_count > PLAYOS_VERIFY_DELTA_MAX_FILES) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "base.files invalid");
        return -1;
    }
    n = arr->item_count;
    files = calloc(n, sizeof(*files));
    if (!files) {
        set_err(error, error_size, "invalid_header");
        return -1;
    }
    for (i = 0; i < n; i++) {
        const struct playos_verify_json *e = arr->items[i];
        const char *path, *sha;
        uint64_t size;
        if (!e || e->type != PLAYOS_VERIFY_JSON_OBJECT ||
            !gpd_object_keys_allowed(e, allowed, 3) || e->member_count != 3 ||
            !gpd_object_require(e, allowed, 3)) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "base.files[%zu] invalid", i);
            goto fail;
        }
        path = j_str(playos_verify_json_get(e, "path"));
        sha = j_str(playos_verify_json_get(e, "sha256"));
        if (!path || !playos_verify_safe_rel_path(path)) {
            set_err(error, error_size, "unsafe_path");
            goto fail;
        }
        if (prev && strcmp(prev, path) >= 0) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "base.files not sorted/unique");
            goto fail;
        }
        if (gpd_uint(playos_verify_json_get(e, "size"), &size) != 0 ||
            !hex64_ok(sha) || hex64_parse(sha, files[i].sha) != 0) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        files[i].path = dup_n(path, strlen(path));
        if (!files[i].path) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        files[i].size = size;
        prev = files[i].path;
    }
    *out = files;
    *out_count = n;
    return 0;
fail:
    for (i = 0; i < n; i++)
        free(files[i].path);
    free(files);
    return -1;
}

static int gpd_find_base(struct gpd_file *files, size_t n, const char *path)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(files[i].path, path) == 0)
            return (int)i;
    return -1;
}

static int gpd_parse_target_files(const struct playos_verify_json *arr,
                                  const struct gpd_header *h,
                                  struct gpd_target_file **out, size_t *out_count,
                                  size_t *ops_total, uint64_t *insert_total,
                                  char *error, size_t error_size,
                                  char *detail, size_t detail_size)
{
    static const char *allowed[] = {"path", "size", "sha256", "recipe"};
    static const char *copy_allowed[] = {"op", "source", "offset", "length"};
    static const char *insert_allowed[] = {"op", "size", "sha256"};
    size_t i, n;
    struct gpd_target_file *files;
    const char *prev = NULL;
    int has_manifest = 0;

    *out = NULL;
    *out_count = 0;
    *ops_total = 0;
    *insert_total = 0;
    if (!arr || arr->type != PLAYOS_VERIFY_JSON_ARRAY || arr->item_count == 0 ||
        arr->item_count > PLAYOS_VERIFY_DELTA_MAX_FILES) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "target.files invalid");
        return -1;
    }
    n = arr->item_count;
    files = calloc(n, sizeof(*files));
    if (!files) {
        set_err(error, error_size, "invalid_header");
        return -1;
    }
    for (i = 0; i < n; i++) {
        const struct playos_verify_json *e = arr->items[i];
        const struct playos_verify_json *recipe;
        const char *path, *sha;
        uint64_t size, covered = 0;
        size_t j;
        if (!e || e->type != PLAYOS_VERIFY_JSON_OBJECT ||
            !gpd_object_keys_allowed(e, allowed, 4) || e->member_count != 4 ||
            !gpd_object_require(e, allowed, 4)) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "target.files[%zu] invalid", i);
            goto fail;
        }
        path = j_str(playos_verify_json_get(e, "path"));
        sha = j_str(playos_verify_json_get(e, "sha256"));
        if (!path || !playos_verify_safe_rel_path(path)) {
            set_err(error, error_size, "unsafe_path");
            goto fail;
        }
        if (prev && strcmp(prev, path) >= 0) {
            set_err(error, error_size, "invalid_header");
            set_detail(detail, detail_size, "target.files not sorted/unique");
            goto fail;
        }
        if (strcmp(path, "manifest.json") == 0)
            has_manifest = 1;
        if (gpd_uint(playos_verify_json_get(e, "size"), &size) != 0 ||
            !hex64_ok(sha) || hex64_parse(sha, files[i].sha) != 0) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        recipe = playos_verify_json_get(e, "recipe");
        if (!recipe || recipe->type != PLAYOS_VERIFY_JSON_ARRAY ||
            recipe->item_count == 0) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        files[i].ops = calloc(recipe->item_count, sizeof(*files[i].ops));
        if (!files[i].ops) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        files[i].path = dup_n(path, strlen(path));
        if (!files[i].path) {
            set_err(error, error_size, "invalid_header");
            goto fail;
        }
        files[i].size = size;
        files[i].op_count = recipe->item_count;
        for (j = 0; j < recipe->item_count; j++) {
            const struct playos_verify_json *o = recipe->items[j];
            const char *op;
            struct gpd_op *dst = &files[i].ops[j];
            if (!o || o->type != PLAYOS_VERIFY_JSON_OBJECT) {
                set_err(error, error_size, "invalid_header");
                goto fail;
            }
            op = j_str(playos_verify_json_get(o, "op"));
            if (!op) {
                set_err(error, error_size, "invalid_header");
                goto fail;
            }
            (*ops_total)++;
            if (*ops_total > GPD_MAX_OPS) {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "delta op count exceeds limit");
                goto fail;
            }
            if (strcmp(op, "copy") == 0) {
                const char *src;
                uint64_t off, len;
                int bi;
                if (!gpd_object_keys_allowed(o, copy_allowed, 4) ||
                    o->member_count != 4 ||
                    !gpd_object_require(o, copy_allowed, 4)) {
                    set_err(error, error_size, "invalid_header");
                    goto fail;
                }
                src = j_str(playos_verify_json_get(o, "source"));
                if (!src || !playos_verify_safe_rel_path(src)) {
                    set_err(error, error_size, "unsafe_path");
                    goto fail;
                }
                if (gpd_uint(playos_verify_json_get(o, "offset"), &off) != 0 ||
                    gpd_uint(playos_verify_json_get(o, "length"), &len) != 0) {
                    set_err(error, error_size, "invalid_header");
                    goto fail;
                }
                bi = gpd_find_base(h->base_files, h->base_count, src);
                if (bi < 0 || off > h->base_files[bi].size ||
                    len > h->base_files[bi].size - off ||
                    covered > UINT64_MAX - len) {
                    set_err(error, error_size, "base_mismatch");
                    set_detail(detail, detail_size, "copy source/range invalid");
                    goto fail;
                }
                dst->is_copy = 1;
                dst->source = dup_n(src, strlen(src));
                if (!dst->source) {
                    set_err(error, error_size, "invalid_header");
                    goto fail;
                }
                dst->offset = off;
                dst->length = len;
                covered += len;
            } else if (strcmp(op, "insert") == 0) {
                uint64_t sz;
                const char *ih;
                if (!gpd_object_keys_allowed(o, insert_allowed, 3) ||
                    o->member_count != 3 ||
                    !gpd_object_require(o, insert_allowed, 3)) {
                    set_err(error, error_size, "invalid_header");
                    goto fail;
                }
                ih = j_str(playos_verify_json_get(o, "sha256"));
                if (gpd_uint(playos_verify_json_get(o, "size"), &sz) != 0 ||
                    !hex64_ok(ih) || hex64_parse(ih, dst->sha) != 0) {
                    set_err(error, error_size, "invalid_header");
                    goto fail;
                }
                if (sz > GPD_MAX_INSERT_BYTES - *insert_total ||
                    covered > UINT64_MAX - sz) {
                    set_err(error, error_size, "size_mismatch");
                    goto fail;
                }
                dst->size = sz;
                *insert_total += sz;
                covered += sz;
            } else {
                set_err(error, error_size, "invalid_header");
                set_detail(detail, detail_size, "unknown delta op %s", op);
                goto fail;
            }
        }
        if (covered != size) {
            set_err(error, error_size, "size_mismatch");
            set_detail(detail, detail_size, "recipe size mismatch for %s", path);
            goto fail;
        }
        prev = files[i].path;
    }
    if (!has_manifest) {
        set_err(error, error_size, "manifest_mismatch");
        set_detail(detail, detail_size, "delta has no manifest.json target entry");
        goto fail;
    }
    *out = files;
    *out_count = n;
    return 0;
fail:
    for (i = 0; i < n; i++) {
        size_t j;
        for (j = 0; j < files[i].op_count; j++)
            free(files[i].ops[j].source);
        free(files[i].ops);
        free(files[i].path);
    }
    free(files);
    return -1;
}

static int gpd_parse_side(const struct playos_verify_json *o,
                          const char *label, int is_target,
                          char *version, size_t version_sz,
                          char *sha_hex, size_t sha_hex_sz,
                          unsigned char sha[32],
                          unsigned char merkle[32],
                          char *error, size_t error_size,
                          char *detail, size_t detail_size)
{
    const char *v = j_str(playos_verify_json_get(o, "version"));
    const char *s = j_str(playos_verify_json_get(o, "package_sha256"));
    const char *m = j_str(playos_verify_json_get(o, "merkle_root"));
    (void)is_target;
    if (!v || !gpd_version_ok(v) || strlen(v) >= version_sz) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "invalid %s.version", label);
        return -1;
    }
    if (!s || !hex64_ok(s) || hex64_parse(s, sha) != 0 ||
        !m || !hex64_ok(m) || hex64_parse(m, merkle) != 0) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "invalid %s hashes", label);
        return -1;
    }
    snprintf(version, version_sz, "%s", v);
    snprintf(sha_hex, sha_hex_sz, "%s", s);
    return 0;
}

static int gpd_parse_header_bytes(const char *header_bytes, size_t header_len,
                                  const unsigned char platform_key[32],
                                  int max_api_version,
                                  const char *expected_arch,
                                  struct gpd_header *h,
                                  char *error, size_t error_size,
                                  char *detail, size_t detail_size)
{
    struct playos_verify_json *dom = NULL;
    const struct playos_verify_json *v, *base, *target, *chunk;
    char jerr[PLAYOS_VERIFY_ERROR_MAX + 64];
    char *canon = NULL;
    size_t canon_len = 0;
    static const char *top_allowed[] = {"format", "sig_alg", "app_id",
        "api_version", "architecture", "base", "target", "chunking"};
    static const char *top_required[] = {"format", "sig_alg", "app_id",
        "api_version", "architecture", "base", "target", "chunking"};
    static const char *base_allowed[] = {"version", "package_sha256",
        "merkle_root", "files"};
    static const char *target_allowed[] = {"version", "package_sha256",
        "payload_size", "merkle_root", "installed_manifest", "files",
        "graphics"};
    static const char *target_required[] = {"version", "package_sha256",
        "payload_size", "merkle_root", "installed_manifest", "files"};
    static const char *chunk_allowed[] = {"algorithm", "min", "avg", "max"};
    const char *fmt, *sig_alg, *app_id, *arch;
    const struct playos_verify_json *av, *installed;
    char *tmp_canon = NULL;
    size_t tmp_len = 0;
    size_t i;
    int rc = -1;
    (void)platform_key;

    if (playos_verify_json_parse(header_bytes, header_len, &dom, jerr,
                                 sizeof(jerr)) != 0) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "%s", jerr[0] ? jerr : "invalid delta JSON");
        goto out;
    }
    if (!dom || dom->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_err(error, error_size, "invalid_header");
        goto out;
    }
    if (playos_verify_json_canonical(dom, NULL, &tmp_canon, &tmp_len) != 0 ||
        tmp_len != header_len ||
        memcmp(tmp_canon, header_bytes, header_len) != 0) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "delta header is not canonical JSON");
        goto out;
    }
    v = dom;
    if (!gpd_object_keys_allowed(v, top_allowed, 8) ||
        v->member_count != 8 ||
        !gpd_object_require(v, top_required, 8)) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "delta header missing/extra keys");
        goto out;
    }
    fmt = j_str(playos_verify_json_get(v, "format"));
    if (!fmt || strcmp(fmt, "gpd-1") != 0) {
        set_err(error, error_size, "unsupported_format");
        goto out;
    }
    sig_alg = j_str(playos_verify_json_get(v, "sig_alg"));
    if (!sig_alg || strcmp(sig_alg, "ed25519") != 0) {
        set_err(error, error_size, "invalid_header");
        goto out;
    }
    app_id = j_str(playos_verify_json_get(v, "app_id"));
    arch = j_str(playos_verify_json_get(v, "architecture"));
    if (!app_id || !playos_verify_safe_id(app_id) || !arch || !arch[0]) {
        set_err(error, error_size, "invalid_header");
        goto out;
    }
    av = playos_verify_json_get(v, "api_version");
    if (!j_is_int(av) || av->integer < 1 || av->integer > 1000000) {
        set_err(error, error_size, "invalid_header");
        goto out;
    }
    if (max_api_version > 0 && av->integer > max_api_version) {
        set_err(error, error_size, "api_too_new");
        set_detail(detail, detail_size, "delta requires api_version %lld",
                   av->integer);
        goto out;
    }
    if (expected_arch && expected_arch[0] && strcmp(arch, expected_arch) != 0) {
        set_err(error, error_size, "arch_mismatch");
        goto out;
    }
    copy_field(h->app_id, sizeof(h->app_id), app_id);
    copy_field(h->architecture, sizeof(h->architecture), arch);
    h->api_version = (int)av->integer;

    base = playos_verify_json_get(v, "base");
    target = playos_verify_json_get(v, "target");
    chunk = playos_verify_json_get(v, "chunking");
    if (!base || base->type != PLAYOS_VERIFY_JSON_OBJECT ||
        !gpd_object_keys_allowed(base, base_allowed, 4) ||
        base->member_count != 4 ||
        !gpd_object_require(base, base_allowed, 4)) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "delta base invalid");
        goto out;
    }
    if (!target || target->type != PLAYOS_VERIFY_JSON_OBJECT ||
        !gpd_object_keys_allowed(target, target_allowed, 7) ||
        !gpd_object_require(target, target_required, 6)) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "delta target invalid");
        goto out;
    }
    if (gpd_parse_side(base, "base", 0, h->from_version,
                       sizeof(h->from_version), h->from_sha_hex,
                       sizeof(h->from_sha_hex), h->from_pkg_sha,
                       h->from_merkle, error, error_size, detail,
                       detail_size) != 0)
        goto out;
    if (gpd_parse_side(target, "target", 1, h->to_version,
                       sizeof(h->to_version), h->to_sha_hex,
                       sizeof(h->to_sha_hex), h->to_pkg_sha,
                       h->to_merkle, error, error_size, detail,
                       detail_size) != 0)
        goto out;
    if (gpd_uint(playos_verify_json_get(target, "payload_size"),
                 &h->payload_size) != 0 || h->payload_size == 0) {
        set_err(error, error_size, "invalid_header");
        goto out;
    }
    if (gpd_parse_base_files(playos_verify_json_get(base, "files"),
                             &h->base_files, &h->base_count,
                             error, error_size, detail, detail_size) != 0)
        goto out;
    if (gpd_parse_target_files(playos_verify_json_get(target, "files"), h,
                               &h->target_files, &h->target_count,
                               &h->total_ops, &h->insert_total,
                               error, error_size, detail, detail_size) != 0)
        goto out;
    {
        uint64_t sum = 0;
        for (i = 0; i < h->target_count; i++) {
            if (sum > UINT64_MAX - h->target_files[i].size) {
                set_err(error, error_size, "size_mismatch");
                goto out;
            }
            sum += h->target_files[i].size;
        }
        if (sum != h->payload_size) {
            set_err(error, error_size, "size_mismatch");
            set_detail(detail, detail_size, "target.payload_size mismatch");
            goto out;
        }
    }
    installed = playos_verify_json_get(target, "installed_manifest");
    if (!installed || installed->type != PLAYOS_VERIFY_JSON_OBJECT) {
        set_err(error, error_size, "invalid_manifest");
        goto out;
    }
    {
        const char *mid = j_str(playos_verify_json_get(installed, "id"));
        const char *exe = j_str(playos_verify_json_get(installed, "executable"));
        if (!mid || strcmp(mid, h->app_id) != 0) {
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        if (!exe || !manifest_path_ok(exe)) {
            set_err(error, error_size, "invalid_manifest");
            goto out;
        }
        copy_field(h->executable, sizeof(h->executable), exe);
    }
    if (validate_manifest_dom(installed, max_api_version,
                              detail, detail_size) != 0) {
        set_err(error, error_size, "invalid_manifest");
        goto out;
    }
    if (playos_verify_json_canonical(installed, NULL, &canon, &canon_len) != 0) {
        set_err(error, error_size, "invalid_manifest");
        goto out;
    }
    h->manifest_canon = canon;
    h->manifest_len = canon_len;
    canon = NULL;

    if (!chunk || chunk->type != PLAYOS_VERIFY_JSON_OBJECT ||
        !gpd_object_keys_allowed(chunk, chunk_allowed, 4) ||
        chunk->member_count != 4 ||
        !gpd_object_require(chunk, chunk_allowed, 4)) {
        set_err(error, error_size, "invalid_header");
        set_detail(detail, detail_size, "delta chunking invalid");
        goto out;
    }
    {
        const char *alg = j_str(playos_verify_json_get(chunk, "algorithm"));
        uint64_t mn, av2, mx;
        if (!alg || strcmp(alg, "cdc-gear64") != 0 ||
            gpd_uint(playos_verify_json_get(chunk, "min"), &mn) != 0 ||
            gpd_uint(playos_verify_json_get(chunk, "avg"), &av2) != 0 ||
            gpd_uint(playos_verify_json_get(chunk, "max"), &mx) != 0 ||
            mn < 1024 || av2 < 1024 || mx < 1024) {
            set_err(error, error_size, "invalid_header");
            goto out;
        }
    }
    rc = 0;
out:
    free(tmp_canon);
    free(canon);
    playos_verify_json_free(dom);
    return rc;
}

static int gpd_open_verify(const char *delta_path,
                           const unsigned char platform_key[32],
                           int max_api_version,
                           const char *expected_arch,
                           struct gpd_header *h,
                           int *out_fd,
                           uint64_t *out_blobs_start,
                           uint64_t *out_trailer_start,
                           char *error, size_t error_size,
                           char *detail, size_t detail_size)
{
    int fd = -1;
    struct stat st;
    unsigned char prefix[8];
    uint32_t header_len;
    char *header_bytes = NULL;
    uint64_t file_size, blobs_start, trailer_start, consumed = 0;
    unsigned char sig[64];
    unsigned char raw_siglen[4];
    size_t i, j;
    int rc = -1;

    if (out_fd)
        *out_fd = -1;
    memset(h, 0, sizeof(*h));
    fd = open(delta_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "cannot open delta: %s", strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 8) {
        set_err(error, error_size, "unsupported_format");
        goto out;
    }
    file_size = (uint64_t)st.st_size;
    if (pread_full(fd, prefix, 8, 0) != 0 ||
        memcmp(prefix, GPD_MAGIC, 4) != 0) {
        set_err(error, error_size, "unsupported_format");
        set_detail(detail, detail_size, "unsupported delta format (bad magic)");
        goto out;
    }
    header_len = le32(prefix + 4);
    if (header_len == 0 || header_len > PLAYOS_VERIFY_DELTA_HEADER_MAX ||
        8ULL + header_len > file_size) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    header_bytes = malloc((size_t)header_len + 1);
    if (!header_bytes || pread_full(fd, header_bytes, header_len, 8) != 0) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    blobs_start = 8ULL + header_len;
    trailer_start = file_size - (4 + 64);
    if (trailer_start < blobs_start) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    if (pread_full(fd, raw_siglen, 4, trailer_start) != 0 ||
        le32(raw_siglen) != 64 ||
        pread_full(fd, sig, 64, trailer_start + 4) != 0) {
        set_err(error, error_size, "invalid_structure");
        set_detail(detail, detail_size, "invalid delta signature trailer");
        goto out;
    }
    if (gpd_parse_header_bytes(header_bytes, header_len, platform_key,
                               max_api_version, expected_arch, h,
                               error, error_size, detail, detail_size) != 0)
        goto out;
    if (trailer_start - blobs_start != h->insert_total) {
        set_err(error, error_size, "size_mismatch");
        set_detail(detail, detail_size, "delta payload size does not match recipes");
        goto out;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        set_err(error, error_size, "invalid_structure");
        goto out;
    }
    {
        struct sig_stream ss;
        ss.fd = fd;
        ss.remaining = trailer_start;
        if (playos_vc_ed25519_stream(sig, platform_key, sig_stream_read, &ss,
                                     trailer_start) != 0) {
            set_err(error, error_size, "invalid_signature");
            set_detail(detail, detail_size, "delta signature verification failed");
            goto out;
        }
    }
    /* Verify insert blobs in recipe order. */
    {
        unsigned char buf[GPK_CHUNK];
        uint64_t off = blobs_start;
        for (i = 0; i < h->target_count; i++) {
            struct gpd_target_file *tf = &h->target_files[i];
            for (j = 0; j < tf->op_count; j++) {
                struct gpd_op *op = &tf->ops[j];
                playos_vc_sha256_ctx ctx;
                unsigned char dig[32];
                uint64_t left;
                if (op->is_copy)
                    continue;
                playos_vc_sha256_init(&ctx);
                left = op->size;
                while (left > 0) {
                    size_t want = sizeof(buf);
                    if ((uint64_t)want > left)
                        want = (size_t)left;
                    if (pread_full(fd, buf, want, off) != 0) {
                        set_err(error, error_size, "invalid_structure");
                        set_detail(detail, detail_size, "truncated delta insert blob");
                        goto out;
                    }
                    playos_vc_sha256_update(&ctx, buf, want);
                    off += want;
                    left -= want;
                    consumed += want;
                }
                playos_vc_sha256_final(&ctx, dig);
                if (memcmp(dig, op->sha, 32) != 0) {
                    set_err(error, error_size, "hash_mismatch");
                    set_detail(detail, detail_size, "delta insert blob hash mismatch");
                    goto out;
                }
            }
        }
        if (consumed != h->insert_total) {
            set_err(error, error_size, "size_mismatch");
            goto out;
        }
    }
    if (out_fd)
        *out_fd = fd;
    else
        close(fd);
    if (out_blobs_start)
        *out_blobs_start = blobs_start;
    if (out_trailer_start)
        *out_trailer_start = trailer_start;
    fd = -1;
    rc = 0;
out:
    free(header_bytes);
    if (fd >= 0)
        close(fd);
    if (rc != 0)
        gpd_header_free(h);
    return rc;
}

static void gpd_fill_info(const struct gpd_header *h,
                          struct playos_verify_delta *info)
{
    if (!info)
        return;
    memset(info, 0, sizeof(*info));
    copy_field(info->app_id, sizeof(info->app_id), h->app_id);
    copy_field(info->from_version, sizeof(info->from_version), h->from_version);
    copy_field(info->to_version, sizeof(info->to_version), h->to_version);
    copy_field(info->from_sha256, sizeof(info->from_sha256), h->from_sha_hex);
    copy_field(info->to_sha256, sizeof(info->to_sha256), h->to_sha_hex);
    copy_field(info->architecture, sizeof(info->architecture), h->architecture);
    info->api_version = h->api_version;
    info->payload_size = h->payload_size;
    info->file_count = h->target_count;
}

int playos_verify_delta(const char *delta_path,
                        const unsigned char platform_key[32],
                        int max_api_version,
                        const char *expected_arch,
                        struct playos_verify_delta *info,
                        char *error, size_t error_size,
                        char *detail, size_t detail_size)
{
    struct gpd_header h;
    int fd = -1;
    int rc;
    if (info)
        memset(info, 0, sizeof(*info));
    if (error && error_size)
        error[0] = '\0';
    if (detail && detail_size)
        detail[0] = '\0';
    if (!delta_path || !platform_key) {
        set_err(error, error_size, "invalid_structure");
        return -1;
    }
    rc = gpd_open_verify(delta_path, platform_key, max_api_version,
                         expected_arch, &h, &fd, NULL, NULL,
                         error, error_size, detail, detail_size);
    if (rc == 0) {
        gpd_fill_info(&h, info);
        if (fd >= 0)
            close(fd);
    }
    gpd_header_free(&h);
    return rc;
}

static int gpd_rm_rf(const char *path)
{
    struct stat st;
    if (!path || !*path)
        return 0;
    if (lstat(path, &st) != 0)
        return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;
        if (!d)
            return -1;
        while ((de = readdir(d)) != NULL) {
            char child[GPD_PATH_MAX];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >=
                (int)sizeof(child)) {
                closedir(d);
                return -1;
            }
            (void)gpd_rm_rf(child);
        }
        closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

static int gpd_hash_file(const char *path, uint64_t expect_size,
                         const unsigned char expect_sha[32])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    unsigned char buf[GPK_CHUNK];
    playos_vc_sha256_ctx ctx;
    unsigned char dig[32];
    struct stat st;
    uint64_t total = 0;
    int rc = -1;
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size != expect_size)
        goto out;
    playos_vc_sha256_init(&ctx);
    while (total < expect_size) {
        size_t want = sizeof(buf);
        ssize_t r;
        if ((uint64_t)want > expect_size - total)
            want = (size_t)(expect_size - total);
        r = read(fd, buf, want);
        if (r <= 0)
            goto out;
        playos_vc_sha256_update(&ctx, buf, (size_t)r);
        total += (uint64_t)r;
    }
    playos_vc_sha256_final(&ctx, dig);
    if (memcmp(dig, expect_sha, 32) != 0)
        goto out;
    rc = 0;
out:
    close(fd);
    return rc;
}

struct gpd_base_check {
    const struct gpd_header *h;
    unsigned char *seen;
};

static int gpd_validate_base_rec(const char *root, const char *rel,
                                 struct gpd_base_check *bc,
                                 char *error, size_t error_size,
                                 char *detail, size_t detail_size)
{
    char path[GPD_PATH_MAX];
    DIR *d;
    struct dirent *de;
    int rc = -1;
    if (snprintf(path, sizeof(path), "%s%s%s", root,
                 rel[0] ? "/" : "", rel) >= (int)sizeof(path)) {
        set_err(error, error_size, "base_mismatch");
        return -1;
    }
    d = opendir(path);
    if (!d) {
        set_err(error, error_size, "base_mismatch");
        set_detail(detail, detail_size, "cannot open base dir %s", path);
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        char child[PLAYOS_VERIFY_PATH_MAX];
        char child_rel[PLAYOS_VERIFY_PATH_MAX];
        struct stat st;
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        if (strlen(rel) > 0)
            snprintf(child_rel, sizeof(child_rel), "%s/%s", rel, name);
        else
            snprintf(child_rel, sizeof(child_rel), "%s", name);
        if (!playos_verify_safe_rel_path(child_rel)) {
            set_err(error, error_size, "base_mismatch");
            set_detail(detail, detail_size, "unsafe base path %s", child_rel);
            closedir(d);
            return -1;
        }
        if (snprintf(child, sizeof(child), "%s/%s", path, name) >=
            (int)sizeof(child)) {
            set_err(error, error_size, "base_mismatch");
            closedir(d);
            return -1;
        }
        if (lstat(child, &st) != 0) {
            set_err(error, error_size, "base_mismatch");
            closedir(d);
            return -1;
        }
        if (S_ISLNK(st.st_mode)) {
            set_err(error, error_size, "base_mismatch");
            set_detail(detail, detail_size, "symlink in base: %s", child_rel);
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (gpd_validate_base_rec(root, child_rel, bc,
                                      error, error_size, detail, detail_size) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            int idx = gpd_find_base((struct gpd_file *)bc->h->base_files,
                                    bc->h->base_count, child_rel);
            if (idx < 0) {
                set_err(error, error_size, "base_mismatch");
                set_detail(detail, detail_size, "extra base file %s", child_rel);
                closedir(d);
                return -1;
            }
            if (gpd_hash_file(child, bc->h->base_files[idx].size,
                              bc->h->base_files[idx].sha) != 0) {
                set_err(error, error_size, "base_mismatch");
                set_detail(detail, detail_size, "base file mismatch %s", child_rel);
                closedir(d);
                return -1;
            }
            bc->seen[idx] = 1;
        } else {
            set_err(error, error_size, "base_mismatch");
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    rc = 0;
    return rc;
}

static int gpd_validate_base_dir(const char *base_dir, const struct gpd_header *h,
                                 char *error, size_t error_size,
                                 char *detail, size_t detail_size)
{
    struct gpd_base_check bc;
    size_t i;
    bc.h = h;
    bc.seen = calloc(h->base_count ? h->base_count : 1, 1);
    if (!bc.seen) {
        set_err(error, error_size, "base_mismatch");
        return -1;
    }
    if (gpd_validate_base_rec(base_dir, "", &bc, error, error_size,
                              detail, detail_size) != 0) {
        free(bc.seen);
        return -1;
    }
    for (i = 0; i < h->base_count; i++) {
        if (!bc.seen[i]) {
            set_err(error, error_size, "base_mismatch");
            set_detail(detail, detail_size, "base file missing: %s",
                       h->base_files[i].path);
            free(bc.seen);
            return -1;
        }
    }
    free(bc.seen);
    return 0;
}

int playos_verify_delta_apply(const char *delta_path,
                              const char *base_dir,
                              const char *dest_dir,
                              const unsigned char platform_key[32],
                              int max_api_version,
                              const char *expected_arch,
                              const char *expect_app_id,
                              const char *expect_from_version,
                              const char *expect_to_version,
                              const char *expect_target_pkg_sha256,
                              const char *expect_base_pkg_sha256,
                              struct playos_verify_delta *info,
                              char *error, size_t error_size,
                              char *detail, size_t detail_size)
{
    struct gpd_header h;
    int fd = -1;
    uint64_t blobs_start = 0, trailer_start = 0, insert_off;
    unsigned char *leaves = NULL;
    size_t i, j;
    int rc = -1;
    int has_manifest = 0;

    if (info)
        memset(info, 0, sizeof(*info));
    if (error && error_size)
        error[0] = '\0';
    if (detail && detail_size)
        detail[0] = '\0';
    if (!delta_path || !base_dir || !dest_dir || !platform_key) {
        set_err(error, error_size, "invalid_structure");
        return -1;
    }
    if (gpd_open_verify(delta_path, platform_key, max_api_version,
                        expected_arch, &h, &fd, &blobs_start, &trailer_start,
                        error, error_size, detail, detail_size) != 0)
        return -1;
    if (expect_app_id && expect_app_id[0] &&
        strcmp(expect_app_id, h.app_id) != 0) {
        set_err(error, error_size, "catalog_mismatch");
        set_detail(detail, detail_size, "delta app_id mismatch");
        goto out;
    }
    if (expect_from_version && expect_from_version[0] &&
        strcmp(expect_from_version, h.from_version) != 0) {
        set_err(error, error_size, "catalog_mismatch");
        set_detail(detail, detail_size, "delta from_version mismatch");
        goto out;
    }
    if (expect_to_version && expect_to_version[0] &&
        strcmp(expect_to_version, h.to_version) != 0) {
        set_err(error, error_size, "catalog_mismatch");
        set_detail(detail, detail_size, "delta to_version mismatch");
        goto out;
    }
    if (expect_target_pkg_sha256 && expect_target_pkg_sha256[0] &&
        strcmp(expect_target_pkg_sha256, h.to_sha_hex) != 0) {
        set_err(error, error_size, "catalog_mismatch");
        set_detail(detail, detail_size, "delta target package sha mismatch");
        goto out;
    }
    if (expect_base_pkg_sha256 && expect_base_pkg_sha256[0] &&
        strcmp(expect_base_pkg_sha256, h.from_sha_hex) != 0) {
        set_err(error, error_size, "base_mismatch");
        set_detail(detail, detail_size, "delta base package sha mismatch");
        goto out;
    }
    if (gpd_validate_base_dir(base_dir, &h, error, error_size,
                              detail, detail_size) != 0)
        goto out;
    if (mkdir_p(dest_dir) != 0) {
        set_err(error, error_size, "install_failed");
        goto out;
    }
    leaves = calloc(h.target_count, 32);
    if (!leaves) {
        set_err(error, error_size, "install_failed");
        goto out;
    }
    insert_off = blobs_start;
    for (i = 0; i < h.target_count; i++) {
        struct gpd_target_file *tf = &h.target_files[i];
        char outpath[GPD_PATH_MAX];
        char dirpath[GPD_PATH_MAX];
        char bpath[GPD_PATH_MAX];
        int outfd = -1;
        int bfd = -1;
        playos_vc_sha256_ctx fctx, lctx;
        unsigned char dig[32];
        uint64_t written = 0;
        const char *slash;
        struct stat lst;

        if (snprintf(outpath, sizeof(outpath), "%s/%s", dest_dir, tf->path) >=
            (int)sizeof(outpath)) {
            set_err(error, error_size, "unsafe_path");
            goto file_fail;
        }
        snprintf(dirpath, sizeof(dirpath), "%s", outpath);
        slash = strrchr(dirpath, '/');
        if (slash) {
            dirpath[slash - dirpath] = '\0';
            if (dirpath[0] && mkdir_p(dirpath) != 0) {
                set_err(error, error_size, "install_failed");
                goto file_fail;
            }
        }
        if (lstat(outpath, &lst) == 0 && S_ISLNK(lst.st_mode)) {
            set_err(error, error_size, "unsafe_path");
            goto file_fail;
        }
        outfd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW |
                              O_CLOEXEC, 0644);
        if (outfd < 0) {
            set_err(error, error_size, "install_failed");
            set_detail(detail, detail_size, "cannot write %s", tf->path);
            goto file_fail;
        }
        playos_vc_sha256_init(&fctx);
        playos_vc_sha256_init(&lctx);
        playos_vc_sha256_update(&lctx, (const unsigned char *)tf->path,
                                strlen(tf->path));
        {
            unsigned char zero = 0;
            playos_vc_sha256_update(&lctx, &zero, 1);
        }
        for (j = 0; j < tf->op_count; j++) {
            struct gpd_op *op = &tf->ops[j];
            if (op->is_copy) {
                unsigned char buf[GPK_CHUNK];
                uint64_t left = op->length, off = op->offset;
                if (snprintf(bpath, sizeof(bpath), "%s/%s", base_dir,
                             op->source) >= (int)sizeof(bpath)) {
                    set_err(error, error_size, "unsafe_path");
                    goto file_fail;
                }
                bfd = open(bpath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                if (bfd < 0) {
                    set_err(error, error_size, "base_mismatch");
                    goto file_fail;
                }
                while (left > 0) {
                    size_t want = sizeof(buf);
                    if ((uint64_t)want > left)
                        want = (size_t)left;
                    if (pread_full(bfd, buf, want, off) != 0) {
                        set_err(error, error_size, "base_mismatch");
                        goto file_fail;
                    }
                    if (write_full(outfd, buf, want) != 0) {
                        set_err(error, error_size, "install_failed");
                        goto file_fail;
                    }
                    playos_vc_sha256_update(&fctx, buf, want);
                    playos_vc_sha256_update(&lctx, buf, want);
                    off += want;
                    left -= want;
                    written += want;
                }
                close(bfd);
                bfd = -1;
            } else {
                unsigned char buf[GPK_CHUNK];
                uint64_t left = op->size;
                playos_vc_sha256_ctx octx;
                unsigned char odig[32];
                playos_vc_sha256_init(&octx);
                while (left > 0) {
                    size_t want = sizeof(buf);
                    if ((uint64_t)want > left)
                        want = (size_t)left;
                    if (pread_full(fd, buf, want, insert_off) != 0) {
                        set_err(error, error_size, "invalid_structure");
                        goto file_fail;
                    }
                    if (write_full(outfd, buf, want) != 0) {
                        set_err(error, error_size, "install_failed");
                        goto file_fail;
                    }
                    playos_vc_sha256_update(&octx, buf, want);
                    playos_vc_sha256_update(&fctx, buf, want);
                    playos_vc_sha256_update(&lctx, buf, want);
                    insert_off += want;
                    left -= want;
                    written += want;
                }
                playos_vc_sha256_final(&octx, odig);
                if (memcmp(odig, op->sha, 32) != 0) {
                    set_err(error, error_size, "hash_mismatch");
                    goto file_fail;
                }
            }
        }
        playos_vc_sha256_final(&fctx, dig);
        if (written != tf->size || memcmp(dig, tf->sha, 32) != 0) {
            set_err(error, error_size, "hash_mismatch");
            set_detail(detail, detail_size, "target file mismatch %s", tf->path);
            goto file_fail;
        }
        {
            unsigned char ld[32];
            playos_vc_sha256_final(&lctx, ld);
            memcpy(leaves + i * 32, ld, 32);
        }
        if (fchmod(outfd, (strcmp(tf->path, h.executable) == 0) ? 0755 : 0644) != 0) {
            set_err(error, error_size, "install_failed");
            goto file_fail;
        }
        {
            int close_rc = close(outfd);
            outfd = -1;
            if (close_rc != 0) {
                set_err(error, error_size, "install_failed");
                goto file_fail;
            }
        }
        if (strcmp(tf->path, "manifest.json") == 0)
            has_manifest = 1;
        continue;
file_fail:
        if (bfd >= 0) close(bfd);
        if (outfd >= 0) close(outfd);
        goto out;
    }
    if (insert_off - blobs_start != h.insert_total) {
        set_err(error, error_size, "size_mismatch");
        goto out;
    }
    {
        unsigned char root[32];
        if (merkle_root((unsigned char (*)[32])leaves, h.target_count, root) != 0 ||
            memcmp(root, h.to_merkle, 32) != 0) {
            set_err(error, error_size, "bad_merkle");
            goto out;
        }
    }
    if (!has_manifest) {
        set_err(error, error_size, "manifest_mismatch");
        goto out;
    }
    {
        char mpath[GPD_PATH_MAX];
        char *mb = NULL;
        struct stat st;
        int mfd;
        if (snprintf(mpath, sizeof(mpath), "%s/manifest.json", dest_dir) >=
            (int)sizeof(mpath)) {
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        if (stat(mpath, &st) != 0 || st.st_size < 0 ||
            (size_t)st.st_size != h.manifest_len) {
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        mb = malloc(h.manifest_len + 1);
        if (!mb) {
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        mfd = open(mpath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (mfd < 0 || pread_full(mfd, mb, h.manifest_len, 0) != 0) {
            if (mfd >= 0) close(mfd);
            free(mb);
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        close(mfd);
        if (memcmp(mb, h.manifest_canon, h.manifest_len) != 0) {
            free(mb);
            set_err(error, error_size, "manifest_mismatch");
            goto out;
        }
        free(mb);
    }
    gpd_fill_info(&h, info);
    rc = 0;
    goto out;

out:
    if (rc != 0)
        gpd_rm_rf(dest_dir);
    if (fd >= 0)
        close(fd);
    free(leaves);
    gpd_header_free(&h);
    return rc;
}

/* deltas-v1 index verification (mirrors catalog verification). */

static int deltas_item_keys(const struct playos_verify_json *it)
{
    static const char *allowed[] = {"app_id", "from_version", "from_sha256",
        "to_version", "to_sha256", "format", "size", "sha256", "url"};
    size_t i;
    int seen = 0;
    if (!it || it->type != PLAYOS_VERIFY_JSON_OBJECT ||
        it->member_count != 9)
        return 0;
    for (i = 0; i < it->member_count; i++) {
        if (!gpd_key_in(it->keys[i], allowed, 9))
            return 0;
        seen++;
    }
    return seen == 9;
}

int playos_verify_deltas_index(const char *data, size_t len,
                               const unsigned char store_key[32],
                               const char *expected_store_id,
                               struct playos_verify_delta_index *out,
                               char *error, size_t error_size,
                               char *detail, size_t detail_size)
{
    static const char *allowed[] = {"deltas_version", "store_id",
        "generated_at", "items", "signature"};
    static const char *required[] = {"deltas_version", "store_id",
        "generated_at", "items", "signature"};
    struct playos_verify_json *dom = NULL;
    const struct playos_verify_json *v, *items, *sigv;
    const char *store_id, *generated_at, *sig_b64;
    char jerr[PLAYOS_VERIFY_ERROR_MAX + 64];
    unsigned char sig[64];
    size_t sig_len = 0;
    char *canon = NULL;
    size_t canon_len = 0;
    size_t i;
    int rc = -1;

    if (out)
        memset(out, 0, sizeof(*out));
    if (error && error_size)
        error[0] = '\0';
    if (detail && detail_size)
        detail[0] = '\0';
    if (!data || !store_key) {
        set_err(error, error_size, "invalid_deltas_index");
        return -1;
    }
    if (len > PLAYOS_VERIFY_CATALOG_MAX) {
        set_err(error, error_size, "invalid_deltas_index");
        return -1;
    }
    jerr[0] = '\0';
    if (playos_verify_json_parse(data, len, &dom, jerr, sizeof(jerr)) != 0) {
        set_err(error, error_size, "invalid_deltas_index");
        set_detail(detail, detail_size, "%s", jerr[0] ? jerr : "invalid deltas JSON");
        return -1;
    }
    v = dom;
    if (!v || v->type != PLAYOS_VERIFY_JSON_OBJECT ||
        !gpd_object_keys_allowed(v, allowed, 5) || v->member_count != 5 ||
        !gpd_object_require(v, required, 5)) {
        set_err(error, error_size, "invalid_deltas_index");
        set_detail(detail, detail_size, "deltas index keys invalid");
        goto out_idx;
    }
    {
        const struct playos_verify_json *dv =
            playos_verify_json_get(v, "deltas_version");
        if (!j_is_int(dv) || dv->integer != 1) {
            set_err(error, error_size, "invalid_deltas_index");
            goto out_idx;
        }
        store_id = j_str(playos_verify_json_get(v, "store_id"));
        generated_at = j_str(playos_verify_json_get(v, "generated_at"));
        if (!store_id || !store_id[0] || !generated_at ||
            !playos_verify_timestamp(generated_at)) {
            set_err(error, error_size, "invalid_deltas_index");
            goto out_idx;
        }
    }
    sigv = playos_verify_json_get(v, "signature");
    if (!sigv || sigv->type != PLAYOS_VERIFY_JSON_STRING) {
        set_err(error, error_size, "invalid_deltas_index");
        goto out_idx;
    }
    items = playos_verify_json_get(v, "items");
    if (!items || items->type != PLAYOS_VERIFY_JSON_ARRAY) {
        set_err(error, error_size, "invalid_deltas_index");
        goto out_idx;
    }
    if (items->item_count > PLAYOS_VERIFY_DELTAS_MAX_ITEMS) {
        set_err(error, error_size, "invalid_deltas_index");
        goto out_idx;
    }
    if (out) {
        out->deltas_version = 1;
        copy_field(out->store_id, sizeof(out->store_id), store_id);
        copy_field(out->generated_at, sizeof(out->generated_at), generated_at);
        if (items->item_count) {
            out->items = calloc(items->item_count, sizeof(*out->items));
            if (!out->items) {
                set_err(error, error_size, "invalid_deltas_index");
                goto out_idx;
            }
        }
        out->item_count = items->item_count;
    }
    for (i = 0; i < items->item_count; i++) {
        const struct playos_verify_json *it = items->items[i];
        struct playos_verify_delta_index_item *dst = out ? &out->items[i] : NULL;
        const char *app_id, *from_v, *from_sha, *to_v, *to_sha, *fmt, *sha, *url;
        const struct playos_verify_json *sz;
        if (!deltas_item_keys(it)) {
            set_err(error, error_size, "invalid_deltas_index");
            set_detail(detail, detail_size, "items[%zu] invalid keys", i);
            goto out_idx;
        }
        app_id = j_str(playos_verify_json_get(it, "app_id"));
        from_v = j_str(playos_verify_json_get(it, "from_version"));
        from_sha = j_str(playos_verify_json_get(it, "from_sha256"));
        to_v = j_str(playos_verify_json_get(it, "to_version"));
        to_sha = j_str(playos_verify_json_get(it, "to_sha256"));
        fmt = j_str(playos_verify_json_get(it, "format"));
        sha = j_str(playos_verify_json_get(it, "sha256"));
        url = j_str(playos_verify_json_get(it, "url"));
        sz = playos_verify_json_get(it, "size");
        if (!app_id || !playos_verify_safe_id(app_id) ||
            !from_v || !gpd_version_ok(from_v) ||
            !to_v || !gpd_version_ok(to_v) ||
            !from_sha || !hex64_ok(from_sha) ||
            !to_sha || !hex64_ok(to_sha) ||
            !fmt || strcmp(fmt, "gpd-1") != 0 ||
            !sha || !hex64_ok(sha) ||
            !url || !url_ok(url) ||
            !j_is_int(sz) || sz->integer < 1) {
            set_err(error, error_size, "invalid_deltas_index");
            set_detail(detail, detail_size, "items[%zu] invalid fields", i);
            goto out_idx;
        }
        if (dst) {
            copy_field(dst->app_id, sizeof(dst->app_id), app_id);
            copy_field(dst->from_version, sizeof(dst->from_version), from_v);
            copy_field(dst->from_sha256, sizeof(dst->from_sha256), from_sha);
            copy_field(dst->to_version, sizeof(dst->to_version), to_v);
            copy_field(dst->to_sha256, sizeof(dst->to_sha256), to_sha);
            copy_field(dst->format, sizeof(dst->format), fmt);
            copy_field(dst->sha256, sizeof(dst->sha256), sha);
            copy_field(dst->url, sizeof(dst->url), url);
            dst->size = (uint64_t)sz->integer;
        }
    }
    sig_b64 = j_str(sigv);
    if (!sig_b64 || !sig_b64[0] ||
        playos_verify_base64_decode(sig_b64, sig, sizeof(sig), &sig_len) != 0 ||
        sig_len != 64) {
        set_err(error, error_size, "invalid_deltas_signature");
        set_detail(detail, detail_size, "deltas index signature invalid");
        goto out_idx;
    }
    if (playos_verify_json_canonical(v, "signature", &canon, &canon_len) != 0) {
        set_err(error, error_size, "invalid_deltas_index");
        goto out_idx;
    }
    if (playos_verify_ed25519(sig, (const unsigned char *)canon, canon_len,
                              store_key) != 0) {
        set_err(error, error_size, "invalid_deltas_signature");
        set_detail(detail, detail_size, "deltas index signature verification failed");
        goto out_idx;
    }
    if (expected_store_id && expected_store_id[0] &&
        strcmp(expected_store_id, store_id) != 0) {
        set_err(error, error_size, "invalid_deltas_signature");
        set_detail(detail, detail_size, "deltas store_id mismatch");
        goto out_idx;
    }
    if (out) {
        char *full = NULL;
        size_t full_len = 0;
        if (playos_verify_json_canonical(v, NULL, &full, &full_len) != 0) {
            set_err(error, error_size, "invalid_deltas_index");
            goto out_idx;
        }
        out->canonical = full;
        out->canonical_len = full_len;
    }
    rc = 0;
out_idx:
    free(canon);
    playos_verify_json_free(dom);
    if (rc != 0 && out)
        playos_verify_delta_index_free(out);
    return rc;
}
