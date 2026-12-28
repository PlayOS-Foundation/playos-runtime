/*
 * test_verify.c — host tests for libplayos-verify (Sprint 24)
 *
 * SPDX-License-Identifier: MIT
 */
#include "playos-runtime/verify.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef VERIFY_FIXTURE_DIR
#define VERIFY_FIXTURE_DIR "tests/fixtures"
#endif

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
        failures++; \
    } \
} while (0)

static char *read_file(const char *name, size_t *len_out)
{
    char path[1024];
    FILE *f;
    char *buf;
    long sz;

    snprintf(path, sizeof(path), "%s/%s", VERIFY_FIXTURE_DIR, name);
    f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(f);
    if (len_out)
        *len_out = (size_t)sz;
    return buf;
}

static void fixture_path(char *out, size_t out_sz, const char *name)
{
    snprintf(out, out_sz, "%s/%s", VERIFY_FIXTURE_DIR, name);
}

static void test_primitives(void)
{
    unsigned char key[32], key2[32];
    char b64[64];
    size_t len = 0;
    unsigned char raw[32];
    int i;

    CHECK(playos_verify_pubkey_parse(PLAYOS_VERIFY_DEV_PUBKEY_HEX, key) == 0,
          "dev pubkey hex parses");
    CHECK(playos_verify_pubkey_parse("rJCLx9afOlgsL2LFSyMan/K5gUmDrzNVz/wRRz4MwF0=",
                                     key2) == 0, "dev pubkey base64 parses");
    CHECK(memcmp(key, key2, 32) == 0, "pubkey hex/base64 equal");
    CHECK(playos_verify_pubkey_parse("not-a-key", key2) != 0,
          "invalid pubkey rejected");

    for (i = 0; i < 32; i++)
        raw[i] = (unsigned char)i;
    CHECK(playos_verify_base64_encode(raw, 32, b64, sizeof(b64)) == 44,
          "base64 encode length");
    CHECK(strcmp(b64, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") == 0,
          "base64 encode value");
    CHECK(playos_verify_base64_decode(b64, key2, sizeof(key2), &len) == 0 &&
          len == 32 && memcmp(key2, raw, 32) == 0, "base64 roundtrip");
    CHECK(playos_verify_base64_decode("AAA", key2, sizeof(key2), &len) != 0,
          "base64 rejects bad padding");
    CHECK(playos_verify_base64_decode("AA=A", key2, sizeof(key2), &len) != 0,
          "base64 rejects embedded padding");
    CHECK(playos_verify_base64_encode(raw, 1, b64, sizeof(b64)) == 4 &&
          strcmp(b64, "AA==") == 0, "base64 one-byte padding");
    CHECK(playos_verify_base64_encode(raw, 2, b64, sizeof(b64)) == 4 &&
          strcmp(b64, "AAE=") == 0, "base64 two-byte padding");

    CHECK(playos_verify_safe_id("com.example.game-1") == 1, "safe id ok");
    CHECK(playos_verify_safe_id("..") == 0, "safe id rejects ..");
    CHECK(playos_verify_safe_id("a/b") == 0, "safe id rejects slash");
    CHECK(playos_verify_safe_id("") == 0, "safe id rejects empty");
    CHECK(playos_verify_safe_rel_path("bin/game") == 1, "rel path ok");
    CHECK(playos_verify_safe_rel_path("/abs") == 0, "abs path rejected");
    CHECK(playos_verify_safe_rel_path("../x") == 0, "dotdot path rejected");
    CHECK(playos_verify_safe_rel_path("a//b") == 0, "empty segment rejected");
    CHECK(playos_verify_safe_rel_path("a\\b") == 0, "backslash rejected");
    CHECK(playos_verify_safe_rel_path("a\nb") == 0, "control char rejected");
    CHECK(playos_verify_timestamp("2026-12-27T00:00:00Z") == 1, "timestamp ok");
    CHECK(playos_verify_timestamp("2026-12-27 00:00:00") == 0,
          "timestamp shape rejected");
}

static void check_canonical(const char *input, const char *omit,
                            const char *expected, const char *label)
{
    struct playos_verify_json *v = NULL;
    char err[128] = {0};
    char *out = NULL;
    size_t out_len = 0;
    int rc;

    rc = playos_verify_json_parse(input, strlen(input), &v, err, sizeof(err));
    CHECK(rc == 0 && v != NULL, label);
    if (rc != 0)
        return;
    rc = playos_verify_json_canonical(v, omit, &out, &out_len);
    CHECK(rc == 0 && out != NULL, label);
    if (rc == 0) {
        if (strcmp(out, expected) != 0) {
            fprintf(stderr, "canonical mismatch (%s):\n  got: %s\n  exp: %s\n",
                    label, out, expected);
            failures++;
        }
        CHECK(out_len == strlen(expected), label);
    }
    free(out);
    playos_verify_json_free(v);
}

static void test_json(void)
{
    static const char *bad[] = {
        "{\"a\":1,\"a\":2}",
        "{\"a\":1.5}",
        "{\"a\":1e2}",
        "{\"a\":01}",
        "[1,2",
        "{\"a\":1} trailing",
        "\"\\u0000\"",
        "\"\\ud800\"",
        "{\"a\":\"\xff\"}",
        "{\"a\":}",
        "tru",
        "/*x*/{}",
        NULL
    };
    int i;
    struct playos_verify_json *v = NULL;
    char err[128];

    check_canonical("{\"b\":1,\"a\":[true,null,\"x\\n\\u00e9\"]}", NULL,
                    "{\"a\":[true,null,\"x\\n\xc3\xa9\"],\"b\":1}", "canon 1");
    check_canonical(" { \"z\" : 0, \"a\" : { \"q\" : \"\\u00e9\", "
                    "\"b\" : false }, \"m\": -12 } ", NULL,
                    "{\"a\":{\"b\":false,\"q\":\"\xc3\xa9\"},\"m\":-12,\"z\":0}",
                    "canon 2");
    check_canonical("{\"signature\":\"abc\",\"b\":\"x\",\"a\":1}",
                    "signature", "{\"a\":1,\"b\":\"x\"}", "canon omit");
    check_canonical("{\"s\":\"quote\\\"slash\\\\tab\\t\\u0001\","
                    "\"n\":-9223372036854775808}", NULL,
                    "{\"n\":-9223372036854775808,"
                    "\"s\":\"quote\\\"slash\\\\tab\\t\\u0001\"}",
                    "canon escapes");

    for (i = 0; bad[i]; i++) {
        err[0] = '\0';
        v = NULL;
        CHECK(playos_verify_json_parse(bad[i], strlen(bad[i]), &v, err,
                                       sizeof(err)) != 0,
              bad[i]);
        CHECK(v == NULL, "bad json leaves null");
        playos_verify_json_free(v);
    }
}

static void test_gpk_valid(void)
{
    char path[1024];
    unsigned char devkey[32];
    struct playos_verify_gpk info;
    char err[64] = {0}, detail[256] = {0};
    int rc;

    CHECK(playos_verify_pubkey_parse(PLAYOS_VERIFY_DEV_PUBKEY_HEX, devkey) == 0,
          "dev key parse");
    fixture_path(path, sizeof(path), "fixture.gpk");
    rc = playos_verify_gpk(path, devkey, 1, "x86_64", &info,
                           err, sizeof(err), detail, sizeof(detail));
    CHECK(rc == 0, "valid fixture verifies");
    if (rc != 0) {
        fprintf(stderr, "  err=%s detail=%s\n", err, detail);
        return;
    }
    CHECK(strcmp(info.app_id, "com.playos.s24-verify") == 0, "gpk app_id");
    CHECK(strcmp(info.version, "1.0.0") == 0, "gpk version");
    CHECK(strcmp(info.name, "S24 Verify Fixture") == 0, "gpk name");
    CHECK(strcmp(info.description, "S24 fixture caf\xc3\xa9") == 0, "gpk description");
    CHECK(strcmp(info.type, "game") == 0, "gpk type");
    CHECK(strcmp(info.architecture, "x86_64") == 0, "gpk arch");
    CHECK(strcmp(info.executable, "bin/game") == 0, "gpk executable");
    CHECK(strcmp(info.icon, "assets/icon.png") == 0, "gpk icon");
    CHECK(info.api_version == 1 && info.data_version == 1, "gpk api/data version");
    CHECK(info.file_count == 3, "gpk file count");
    CHECK(info.package_size == 1320, "gpk package size");
    CHECK(strcmp(info.merkle_root,
                 "5c13845452bed2dce37629b7e86a399c7917e671eb031844c853d90c71501b41") == 0,
          "gpk merkle root");
    CHECK(strcmp(info.sha256,
                 "03b66cc732593c5cb72b855dc07644a1ada7086743b2a4b8ab89041574c1f219") == 0,
          "gpk sha256");
    CHECK(info.manifest_json && strstr(info.manifest_json,
                                       "\"id\":\"com.playos.s24-verify\"") != NULL,
          "gpk canonical manifest");
    playos_verify_gpk_free(&info);

    /* max_api/arch skip */
    rc = playos_verify_gpk(path, devkey, 0, NULL, NULL,
                           err, sizeof(err), detail, sizeof(detail));
    CHECK(rc == 0, "valid fixture verifies without compat");
}

struct err_case {
    const char *file;
    const char *expect;
};

static void test_gpk_negative(void)
{
    static const struct err_case cases[] = {
        {"bad_format_field.gpk", "unsupported_format"},
        {"bad_hash.gpk", "hash_mismatch"},
        {"bad_merkle.gpk", "bad_merkle"},
        {"manifest_mismatch.gpk", "manifest_mismatch"},
        {"unsafe_path.gpk", "unsafe_path"},
        {"duplicate_path.gpk", "duplicate_path"},
        {"api_too_new.gpk", "api_too_new"},
        {"arch_mismatch.gpk", "arch_mismatch"},
        {"unsupported_type.gpk", "unsupported_type"},
        {"size_mismatch.gpk", "size_mismatch"},
        {"manifest_missing.gpk", "manifest_missing"},
        {"invalid_manifest.gpk", "invalid_manifest"},
        {"malformed_header.gpk", "invalid_header"},
        {"oversize_header.gpk", "invalid_structure"},
        {NULL, NULL}
    };
    unsigned char devkey[32], wrongkey[32];
    char path[1024], err[64], detail[256];
    int i, rc;

    playos_verify_pubkey_parse(PLAYOS_VERIFY_DEV_PUBKEY_HEX, devkey);
    memset(wrongkey, 0x5a, sizeof(wrongkey));

    for (i = 0; cases[i].file; i++) {
        fixture_path(path, sizeof(path), cases[i].file);
        err[0] = detail[0] = '\0';
        rc = playos_verify_gpk(path, devkey, 1, "x86_64", NULL,
                               err, sizeof(err), detail, sizeof(detail));
        if (rc == 0 || strcmp(err, cases[i].expect) != 0) {
            fprintf(stderr, "negative %s: rc=%d err=%s expect=%s detail=%s\n",
                    cases[i].file, rc, err, cases[i].expect, detail);
            failures++;
        }
    }

    /* wrong key -> invalid_signature */
    fixture_path(path, sizeof(path), "fixture.gpk");
    err[0] = '\0';
    rc = playos_verify_gpk(path, wrongkey, 1, "x86_64", NULL,
                           err, sizeof(err), detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_signature") == 0,
          "wrong platform key rejected");

    /* tamper magic / signature at runtime */
    {
        char src[1024], dst[] = "/tmp/playos-verify-tamper-XXXXXX";
        int fd = mkstemp(dst);
        char *data;
        size_t len = 0;
        int n;

        CHECK(fd >= 0, "mkstemp");
        if (fd >= 0) {
            fixture_path(src, sizeof(src), "fixture.gpk");
            data = read_file("fixture.gpk", &len);
            CHECK(data != NULL, "read fixture");
            if (data) {
                data[0] = 'X';
                n = (int)write(fd, data, len);
                CHECK(n == (int)len, "write tampered");
                close(fd);
                err[0] = '\0';
                rc = playos_verify_gpk(dst, devkey, 1, "x86_64", NULL,
                                       err, sizeof(err), detail, sizeof(detail));
                CHECK(rc != 0 && strcmp(err, "unsupported_format") == 0,
                      "bad magic rejected");
                /* flip signature byte */
                data[0] = 'G';
                data[len - 1] ^= 0x01;
                fd = open(dst, O_WRONLY | O_TRUNC);
                if (fd >= 0) {
                    CHECK(write(fd, data, len) == (int)len, "rewrite tampered");
                    close(fd);
                }
                err[0] = '\0';
                rc = playos_verify_gpk(dst, devkey, 1, "x86_64", NULL,
                                       err, sizeof(err), detail, sizeof(detail));
                CHECK(rc != 0 && strcmp(err, "invalid_signature") == 0,
                      "bad signature rejected");
                free(data);
            }
            unlink(dst);
        }
    }

    /* missing file -> file_not_found */
    err[0] = '\0';
    rc = playos_verify_gpk("/tmp/definitely-missing-s24.gpk", devkey, 1,
                           "x86_64", NULL, err, sizeof(err), detail,
                           sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "file_not_found") == 0, "missing file");
}

static void test_gpk_extract(void)
{
    char tmpl[] = "/tmp/playos-verify-extract-XXXXXX";
    char *dir = mkdtemp(tmpl);
    char path[1024], file[1200], buf[1024];
    unsigned char devkey[32];
    struct playos_verify_gpk info;
    char err[64], detail[256];
    struct stat st;
    FILE *f;
    size_t n;
    int rc;

    CHECK(dir != NULL, "mkdtemp extract");
    if (!dir)
        return;
    playos_verify_pubkey_parse(PLAYOS_VERIFY_DEV_PUBKEY_HEX, devkey);
    fixture_path(path, sizeof(path), "fixture.gpk");
    rc = playos_verify_gpk_extract(path, dir, devkey, 1, "x86_64",
                                   &info, err, sizeof(err),
                                   detail, sizeof(detail));
    CHECK(rc == 0, "extract valid fixture");
    if (rc == 0) {
        snprintf(file, sizeof(file), "%s/bin/game", dir);
        CHECK(stat(file, &st) == 0 && (st.st_mode & 0777) == 0755,
              "executable mode 0755");
        snprintf(file, sizeof(file), "%s/manifest.json", dir);
        CHECK(stat(file, &st) == 0 && (st.st_mode & 0777) == 0644,
              "manifest mode 0644");
        f = fopen(file, "rb");
        CHECK(f != NULL, "manifest present");
        if (f) {
            n = fread(buf, 1, sizeof(buf) - 1, f);
            buf[n] = '\0';
            fclose(f);
            CHECK(strstr(buf, "\"id\":\"com.playos.s24-verify\"") != NULL,
                  "manifest content extracted");
        }
        snprintf(file, sizeof(file), "%s/assets/icon.png", dir);
        CHECK(stat(file, &st) == 0 && st.st_size > 0, "icon extracted");
        playos_verify_gpk_free(&info);
    }
    {
        char tmpl2[] = "/tmp/playos-verify-extract-bad-XXXXXX";
        char *bad = mkdtemp(tmpl2);
        CHECK(bad != NULL, "mkdtemp bad extract");
        if (bad) {
            snprintf(path, sizeof(path), "%s/unsafe_path.gpk",
                     VERIFY_FIXTURE_DIR);
            rc = playos_verify_gpk_extract(path, bad, devkey, 1, "x86_64",
                                           NULL, err, sizeof(err),
                                           detail, sizeof(detail));
            CHECK(rc != 0 && strcmp(err, "unsafe_path") == 0,
                  "unsafe extract rejected");
            snprintf(file, sizeof(file), "%s/bin/game", bad);
            CHECK(stat(file, &st) != 0, "no write on failed extract");
            rmdir(bad);
        }
    }
    snprintf(file, sizeof(file), "%s/bin", dir);
    unlink(file);
    snprintf(file, sizeof(file), "%s/bin/game", dir);
    snprintf(buf, sizeof(buf), "%s/manifest.json", dir);
    unlink(buf);
    snprintf(buf, sizeof(buf), "%s/assets/icon.png", dir);
    unlink(buf);
    snprintf(buf, sizeof(buf), "%s/assets", dir);
    rmdir(buf);
    rmdir(file);
    rmdir(dir);
}

static void test_catalog(void)
{
    unsigned char storekey[32], wrongkey[32];
    char *data;
    size_t len = 0;
    struct playos_verify_catalog cat;
    char err[64], detail[256];
    int rc;

    data = read_file("store.key.pub", &len);
    CHECK(data != NULL && len == 32, "store pubkey fixture");
    if (data)
        memcpy(storekey, data, 32);
    else
        memset(storekey, 0, 32);
    free(data);
    memset(wrongkey, 0x11, sizeof(wrongkey));

    data = read_file("catalog.json", &len);
    CHECK(data != NULL, "catalog fixture");
    if (data) {
        err[0] = detail[0] = '\0';
        rc = playos_verify_catalog(data, len, storekey, "fixture-store",
                                   &cat, err, sizeof(err), detail, sizeof(detail));
        CHECK(rc == 0, "valid catalog verifies");
        if (rc != 0) {
            fprintf(stderr, "  err=%s detail=%s\n", err, detail);
        } else {
            CHECK(strcmp(cat.store_id, "fixture-store") == 0, "catalog store_id");
            CHECK(strcmp(cat.generated_at, "2026-12-27T22:24:00Z") == 0,
                  "catalog generated_at");
            CHECK(cat.item_count == 1, "catalog item count");
            if (cat.item_count == 1) {
                const struct playos_verify_catalog_item *it = &cat.items[0];
                CHECK(strcmp(it->app_id, "com.playos.s24-verify") == 0,
                      "item app_id");
                CHECK(strcmp(it->type, "game") == 0, "item type");
                CHECK(strcmp(it->version, "1.0.0") == 0, "item version");
                CHECK(it->size == 1320, "item size");
                CHECK(strcmp(it->sha256,
                             "03b66cc732593c5cb72b855dc07644a1ada7086743b2a4b8ab89041574c1f219") == 0,
                      "item sha");
                CHECK(strcmp(it->url,
                             "http://127.0.0.1:8080/com.playos.s24-verify-1.0.0.gpk") == 0,
                      "item url");
                CHECK(strcmp(it->name, "S24 Verify Fixture") == 0, "item name");
                CHECK(strcmp(it->description, "S24 fixture caf\xc3\xa9") == 0,
                      "item description");
                CHECK(it->min_api == 1, "item min_api");
            }
            CHECK(cat.canonical && strncmp(cat.canonical, "{\"catalog_version\":1,",
                                           20) == 0,
                  "catalog canonical cache bytes");
            playos_verify_catalog_free(&cat);
        }

        /* wrong expected store id */
        err[0] = '\0';
        rc = playos_verify_catalog(data, len, storekey, "other",
                                   NULL, err, sizeof(err), detail, sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "invalid_catalog_signature") == 0,
              "catalog store id mismatch rejected");
        /* wrong key */
        err[0] = '\0';
        rc = playos_verify_catalog(data, len, wrongkey, "fixture-store",
                                   NULL, err, sizeof(err), detail, sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "invalid_catalog_signature") == 0,
              "catalog wrong key rejected");
        /* oversized input */
        err[0] = '\0';
        rc = playos_verify_catalog(data, PLAYOS_VERIFY_CATALOG_MAX + 1, storekey,
                                   "fixture-store", NULL, err, sizeof(err),
                                   detail, sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "invalid_catalog") == 0,
              "catalog size cap rejected");
        free(data);
    }

    {
        static const struct err_case ccases[] = {
            {"catalog_bad_sig.json", "invalid_catalog_signature"},
            {"catalog_unsigned.json", "invalid_catalog_signature"},
            {"catalog_extra_key.json", "invalid_catalog"},
            {"catalog_bad_item.json", "invalid_catalog"},
            {"catalog_wrong_store_id.json", "invalid_catalog_signature"},
            {NULL, NULL}
        };
        int i;
        for (i = 0; ccases[i].file; i++) {
            data = read_file(ccases[i].file, &len);
            CHECK(data != NULL, ccases[i].file);
            if (!data)
                continue;
            err[0] = detail[0] = '\0';
            rc = playos_verify_catalog(data, len, storekey, "fixture-store",
                                       NULL, err, sizeof(err), detail,
                                       sizeof(detail));
            if (rc == 0 || strcmp(err, ccases[i].expect) != 0) {
                fprintf(stderr, "catalog negative %s: rc=%d err=%s expect=%s detail=%s\n",
                        ccases[i].file, rc, err, ccases[i].expect, detail);
                failures++;
            }
            free(data);
        }
    }
}

static void test_entitlement(void)
{
    unsigned char key[32];
    char rec[512], out_sha[65];
    char err[64], detail[256];
    static const char *expect_rec =
        "{\"app_id\":\"com.playos.s24-verify\",\"grant\":\"free\","
        "\"granted_at\":\"2026-12-27T00:00:00Z\","
        "\"mac\":\"UaeCB2Y6ODvUpjgnqP+fEuPWEjFVOUDrElGhLu5B6us=\","
        "\"package_sha256\":\"03b66cc732593c5cb72b855dc07644a1ada7086743b2a4b8ab89041574c1f219\","
        "\"store_id\":\"official\",\"v\":1}";
    const char *sha =
        "03b66cc732593c5cb72b855dc07644a1ada7086743b2a4b8ab89041574c1f219";
    int i, rc;

    for (i = 0; i < 32; i++)
        key[i] = (unsigned char)i;
    rc = playos_verify_entitlement_build("com.playos.s24-verify", "official",
                                         sha, "2026-12-27T00:00:00Z", key,
                                         rec, sizeof(rec));
    CHECK(rc == 0, "entitlement build");
    if (rc == 0 && strcmp(rec, expect_rec) != 0) {
        fprintf(stderr, "entitlement record mismatch:\n  got: %s\n  exp: %s\n",
                rec, expect_rec);
        failures++;
    }
    CHECK(playos_verify_entitlement_build("bad/id", "official", sha,
                                          "2026-12-27T00:00:00Z", key,
                                          rec, sizeof(rec)) != 0,
          "entitlement build rejects unsafe id");
    CHECK(playos_verify_entitlement_build("com.playos.s24-verify", "official",
                                          sha, "bad-time", key,
                                          rec, sizeof(rec)) != 0,
          "entitlement build rejects bad timestamp");

    rc = playos_verify_entitlement_build("com.playos.s24-verify", "official",
                                         sha, "2026-12-27T00:00:00Z", key,
                                         rec, sizeof(rec));
    out_sha[0] = '\0';
    rc = playos_verify_entitlement_check(rec, strlen(rec),
                                         "com.playos.s24-verify", "official",
                                         key, out_sha, sizeof(out_sha),
                                         err, sizeof(err), detail, sizeof(detail));
    CHECK(rc == 0 && strcmp(out_sha, sha) == 0, "entitlement check ok");

    /* wrong app/store */
    rc = playos_verify_entitlement_check(rec, strlen(rec),
                                         "com.other", "official",
                                         key, NULL, 0, err, sizeof(err),
                                         detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_entitlement") == 0,
          "entitlement app mismatch rejected");
    rc = playos_verify_entitlement_check(rec, strlen(rec),
                                         "com.playos.s24-verify", "other",
                                         key, NULL, 0, err, sizeof(err),
                                         detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_entitlement") == 0,
          "entitlement store mismatch rejected");

    /* tampered mac */
    rec[strlen(rec) - 30] ^= 0x01;
    rc = playos_verify_entitlement_check(rec, strlen(rec),
                                         "com.playos.s24-verify", "official",
                                         key, NULL, 0, err, sizeof(err),
                                         detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_entitlement") == 0,
          "entitlement tampered mac rejected");

    /* malformed */
    rc = playos_verify_entitlement_check("{\"v\":1}", 7,
                                         "com.playos.s24-verify", "official",
                                         key, NULL, 0, err, sizeof(err),
                                         detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_entitlement") == 0,
          "entitlement schema rejected");

    /* wrong key */
    rc = playos_verify_entitlement_build("com.playos.s24-verify", "official",
                                         sha, "2026-12-27T00:00:00Z", key,
                                         rec, sizeof(rec));
    key[0] ^= 0x01;
    rc = playos_verify_entitlement_check(rec, strlen(rec),
                                         "com.playos.s24-verify", "official",
                                         key, NULL, 0, err, sizeof(err),
                                         detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_entitlement") == 0,
          "entitlement wrong key rejected");
}


static void test_delta(void)
{
    unsigned char devkey[32], wrongkey[32];
    char path[1024], file[4096], base[1024], dest[1024];
    char err[64], detail[256];
    char tmpl[] = "/tmp/playos-verify-delta-XXXXXX";
    char *dir;
    struct playos_verify_delta info;
    struct playos_verify_gpk ginfo;
    struct playos_verify_delta_index idx;
    char *data;
    size_t len = 0;
    int rc;

    playos_verify_pubkey_parse(PLAYOS_VERIFY_DEV_PUBKEY_HEX, devkey);
    memset(wrongkey, 0x5a, sizeof(wrongkey));
    fixture_path(path, sizeof(path), "fixture-to-1.0.1.gpd");
    rc = playos_verify_delta(path, devkey, 1, "x86_64", &info,
                             err, sizeof(err), detail, sizeof(detail));
    CHECK(rc == 0, "valid delta verifies");
    if (rc == 0) {
        CHECK(strcmp(info.app_id, "com.playos.s24-verify") == 0, "delta app_id");
        CHECK(strcmp(info.from_version, "1.0.0") == 0, "delta from_version");
        CHECK(strcmp(info.to_version, "1.0.1") == 0, "delta to_version");
        CHECK(info.file_count == 3, "delta file_count");
    }
    rc = playos_verify_delta(path, wrongkey, 1, "x86_64", NULL,
                             err, sizeof(err), detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "invalid_signature") == 0,
          "delta wrong key rejected");
    rc = playos_verify_delta(path, devkey, 1, "aarch64", NULL,
                             err, sizeof(err), detail, sizeof(detail));
    CHECK(rc != 0 && strcmp(err, "arch_mismatch") == 0,
          "delta arch rejected");

    dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp delta");
    if (dir) {
        snprintf(base, sizeof(base), "%s/base", dir);
        snprintf(dest, sizeof(dest), "%s/dest", dir);
        fixture_path(path, sizeof(path), "fixture.gpk");
        rc = playos_verify_gpk_extract(path, base, devkey, 1, "x86_64",
                                       &ginfo, err, sizeof(err),
                                       detail, sizeof(detail));
        CHECK(rc == 0, "delta base extract");
        if (rc == 0)
            playos_verify_gpk_free(&ginfo);
        fixture_path(path, sizeof(path), "fixture-to-1.0.1.gpd");
        memset(&info, 0, sizeof(info));
        rc = playos_verify_delta_apply(path, base, dest, devkey, 1,
                                       "x86_64", "com.playos.s24-verify",
                                       "1.0.0", "1.0.1", NULL, NULL,
                                       &info, err, sizeof(err), detail,
                                       sizeof(detail));
        CHECK(rc == 0, "delta apply succeeds");
        if (rc == 0) {
            struct stat st;
            snprintf(file, sizeof(file), "%s/bin/game", dest);
            CHECK(stat(file, &st) == 0 && (st.st_mode & 0777) == 0755,
                  "delta applies executable mode");
            snprintf(file, sizeof(file), "%s/manifest.json", dest);
            CHECK(stat(file, &st) == 0 && st.st_size > 0,
                  "delta applies manifest");
            CHECK(strcmp(info.to_version, "1.0.1") == 0, "delta apply info");
        }
        /* Tamper base file -> base_mismatch and dest cleaned. */
        snprintf(file, sizeof(file), "%s/assets/icon.png", base);
        {
            FILE *f = fopen(file, "wb");
            if (f) {
                fwrite("tamper", 1, 6, f);
                fclose(f);
            }
        }
        rc = playos_verify_delta_apply(path, base, dest, devkey, 1, "x86_64",
                                       "com.playos.s24-verify", "1.0.0",
                                       "1.0.1", NULL, NULL, NULL,
                                       err, sizeof(err), detail, sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "base_mismatch") == 0,
              "delta base mismatch rejected");
        {
            struct stat st;
            CHECK(stat(dest, &st) != 0, "delta failure cleans dest");
        }
        /* Tampered delta signature -> invalid_signature. */
        {
            size_t glen = 0;
            char *g = read_file("fixture-to-1.0.1.gpd", &glen);
            if (g) {
                snprintf(file, sizeof(file), "%s/bad.gpd", dir);
                g[glen - 1] ^= 0x01;
                {
                    FILE *tf = fopen(file, "wb");
                    if (tf) {
                        fwrite(g, 1, glen, tf);
                        fclose(tf);
                    }
                }
                free(g);
                rc = playos_verify_delta(file, devkey, 1, "x86_64", NULL,
                                         err, sizeof(err), detail,
                                         sizeof(detail));
                CHECK(rc != 0 && strcmp(err, "invalid_signature") == 0,
                      "tampered delta signature rejected");
            }
        }
        {
            char cmd[1400];
            snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
            if (system(cmd) != 0) { /* best effort */ }
        }
    }

    /* deltas-v1 signed index */
    data = read_file("deltas.json", &len);
    CHECK(data != NULL, "deltas index fixture");
    if (data) {
        char *pk = read_file("deltas.key.pub", NULL);
        unsigned char storekey[32];
        if (pk) {
            memcpy(storekey, pk, 32);
            free(pk);
        } else {
            memset(storekey, 0, 32);
        }
        memset(&idx, 0, sizeof(idx));
        rc = playos_verify_deltas_index(data, len, storekey, "fixture-store",
                                        &idx, err, sizeof(err), detail,
                                        sizeof(detail));
        CHECK(rc == 0, "deltas index verifies");
        if (rc == 0) {
            CHECK(idx.deltas_version == 1 && idx.item_count == 1,
                  "deltas index item count");
            if (idx.item_count == 1)
                CHECK(strcmp(idx.items[0].to_version, "1.0.1") == 0,
                      "deltas index item fields");
            playos_verify_delta_index_free(&idx);
        }
        rc = playos_verify_deltas_index(data, len, wrongkey, "fixture-store",
                                        NULL, err, sizeof(err), detail,
                                        sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "invalid_deltas_signature") == 0,
              "deltas index wrong key rejected");
        rc = playos_verify_deltas_index(data, len, storekey, "other",
                                        NULL, err, sizeof(err), detail,
                                        sizeof(detail));
        CHECK(rc != 0 && strcmp(err, "invalid_deltas_signature") == 0,
              "deltas index store mismatch rejected");
        free(data);
    }
}

int main(void)
{
    test_primitives();
    test_json();
    test_gpk_valid();
    test_gpk_negative();
    test_gpk_extract();
    test_catalog();
    test_entitlement();
    test_delta();
    if (failures) {
        fprintf(stderr, "test_verify: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_verify: OK\n");
    return 0;
}
