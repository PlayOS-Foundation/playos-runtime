/**
 * verify.h — PlayOS package/catalog verification (Sprint 24)
 *
 * Shared host/device verifier for `.gpk` packages (Part X), signed store
 * catalogs (Part XI) and v1 device-local HMAC entitlement records. It mirrors
 * the Sprint 93 host tooling (`playos_cli/package.py`, `store.py`) so the
 * device worker rejects exactly what `playos pkg verify`/`store verify` reject.
 *
 * This is an internal PlayOS library (`libplayos-verify`), not public SDK ABI.
 * Error strings use the canonical names from `package-format.md` §10 and
 * `store-client.md` §6; callers map them for the user surface.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef PLAYOS_RUNTIME_VERIFY_H
#define PLAYOS_RUNTIME_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAYOS_VERIFY_HEADER_MAX    (16u * 1024u * 1024u)
#define PLAYOS_VERIFY_CATALOG_MAX   (4u * 1024u * 1024u)
#define PLAYOS_VERIFY_DELTA_HEADER_MAX (16u * 1024u * 1024u)
#define PLAYOS_VERIFY_DELTA_MAX_FILES 4096u
#define PLAYOS_VERIFY_DELTA_MAX_OPS 1000000u
#define PLAYOS_VERIFY_DELTAS_MAX_ITEMS 4096u
#define PLAYOS_VERIFY_MANIFEST_MAX  (64u * 1024u)
#define PLAYOS_VERIFY_ERROR_MAX     64
#define PLAYOS_VERIFY_DETAIL_MAX    256

#define PLAYOS_VERIFY_APP_ID_MAX    128
#define PLAYOS_VERIFY_VERSION_MAX   64
#define PLAYOS_VERIFY_NAME_MAX      128
#define PLAYOS_VERIFY_DESC_MAX      256
#define PLAYOS_VERIFY_URL_MAX       512
#define PLAYOS_VERIFY_ID_MAX        64
#define PLAYOS_VERIFY_PATH_MAX      512
#define PLAYOS_VERIFY_SHA256_MAX    65
#define PLAYOS_VERIFY_KEY_TEXT_MAX  128
#define PLAYOS_VERIFY_ALG_MAX       32

#define PLAYOS_VERIFY_HASH_LEN      32
#define PLAYOS_VERIFY_SIG_LEN       64
#define PLAYOS_VERIFY_PUBKEY_LEN    32
#define PLAYOS_VERIFY_HMAC_LEN      32

/* Development manifest/package key (matches playos-init game_key.h). */
#define PLAYOS_VERIFY_DEV_PUBKEY_HEX \
    "ac908bc7d69f3a582c2f62c54b231a9ff2b9814983af3355cffc11473e0cc05d"

/* ── Primitives ────────────────────────────────────────────────────── */

/** Lowercase hex SHA-256 of `data` (`out` is 65 bytes incl. NUL). */
void playos_verify_sha256_hex(const unsigned char *data, size_t len,
                              char out[65]);

/** HMAC-SHA256 (key, data) into `out` (32 bytes). */
void playos_verify_hmac_sha256(const unsigned char *key, size_t key_len,
                               const unsigned char *data, size_t data_len,
                               unsigned char out[32]);

/** Verify a raw 64-byte Ed25519 signature over `msg`. 0 valid, -1 invalid. */
int playos_verify_ed25519(const unsigned char *sig, const unsigned char *msg,
                          size_t msglen, const unsigned char *pk);

/** Strict standard-base64 decode. 0 on success, -1 on invalid input. */
int playos_verify_base64_decode(const char *in, unsigned char *out,
                                size_t out_max, size_t *out_len);

/** Standard-base64 encode with padding. Returns length or -1 on overflow. */
int playos_verify_base64_encode(const unsigned char *in, size_t len,
                                char *out, size_t out_size);

/**
 * Parse an Ed25519 public key from a base64 or 64-hex string (32 bytes).
 * Returns 0 on success, -1 on invalid input.
 */
int playos_verify_pubkey_parse(const char *text, unsigned char out[32]);

/** Standard-base64 encode a 32-byte public key (`out` is 45 bytes incl NUL). */
void playos_verify_pubkey_b64(const unsigned char key[32], char out[45]);

/** Path-safe app/store id: `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no "..". */
int playos_verify_safe_id(const char *id);

/** Safe relative package/install path (no absolute/.. /backslash/control). */
int playos_verify_safe_rel_path(const char *path);

/** YYYY-MM-DDTHH:MM:SSZ timestamp check. */
int playos_verify_timestamp(const char *ts);

/* ── JSON DOM + canonical serialization ────────────────────────────── */

enum playos_verify_json_type {
    PLAYOS_VERIFY_JSON_NULL = 0,
    PLAYOS_VERIFY_JSON_BOOL,
    PLAYOS_VERIFY_JSON_INT,
    PLAYOS_VERIFY_JSON_STRING,
    PLAYOS_VERIFY_JSON_ARRAY,
    PLAYOS_VERIFY_JSON_OBJECT
};

struct playos_verify_json {
    int                           type;
    int                           boolean;
    long long                     integer;
    char                         *string;
    size_t                        string_len;
    struct playos_verify_json   **items;
    size_t                        item_count;
    char                        **keys;
    size_t                       *key_lens;
    struct playos_verify_json   **values;
    size_t                        member_count;
};

/**
 * Parse bounded JSON (integers, strings, bools, null, arrays, objects; no
 * floats, duplicate keys, invalid UTF-8 or embedded NUL). `error` receives
 * "invalid_json" on failure.
 */
int playos_verify_json_parse(const char *data, size_t len,
                             struct playos_verify_json **out,
                             char *error, size_t error_size);

void playos_verify_json_free(struct playos_verify_json *v);

/** Look up an object member by NUL-terminated key (NULL if absent). */
const struct playos_verify_json *playos_verify_json_get(
    const struct playos_verify_json *obj, const char *key);

/**
 * Serialize a DOM value as canonical JSON (sorted keys recursively, compact
 * separators, UTF-8, no trailing newline). When `omit_top_key` is non-NULL,
 * that member is omitted from the top-level object (used for signatures).
 * The result is malloc'd; caller frees.
 */
int playos_verify_json_canonical(const struct playos_verify_json *v,
                                 const char *omit_top_key,
                                 char **out, size_t *out_len);

/* ── GPK1 package verification ─────────────────────────────────────── */

struct playos_verify_gpk {
    char     app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char     type[PLAYOS_VERIFY_ALG_MAX];
    char     version[PLAYOS_VERIFY_VERSION_MAX];
    char     name[PLAYOS_VERIFY_NAME_MAX];
    char     description[PLAYOS_VERIFY_DESC_MAX];
    char     architecture[PLAYOS_VERIFY_ALG_MAX];
    char     executable[PLAYOS_VERIFY_PATH_MAX];
    char     icon[PLAYOS_VERIFY_PATH_MAX];
    int      api_version;
    int      data_version;
    size_t   file_count;
    uint64_t payload_size;
    uint64_t package_size;
    char     merkle_root[PLAYOS_VERIFY_SHA256_MAX];
    char     sha256[PLAYOS_VERIFY_SHA256_MAX];
    char    *manifest_json;   /* canonical manifest.json bytes (malloc'd) */
    size_t   manifest_len;
};

void playos_verify_gpk_free(struct playos_verify_gpk *info);

/**
 * Verify a `.gpk` file end to end: structure → header/schema → compatibility
 * (max_api_version, expected_arch; pass 0/NULL to skip) → Ed25519 signature
 * with `platform_key` → per-file size/SHA-256 → Merkle root → canonical
 * `manifest.json` equality and id/executable/icon checks.
 *
 * `info` is optional (populated on success). `error` receives a canonical
 * `package-format.md` §10 error name; `detail` optional human text.
 * Returns 0 on success, -1 on failure.
 */
int playos_verify_gpk(const char *path,
                      const unsigned char platform_key[32],
                      int max_api_version,
                      const char *expected_arch,
                      struct playos_verify_gpk *info,
                      char *error, size_t error_size,
                      char *detail, size_t detail_size);

/**
 * Verify then extract a `.gpk` into `dest_dir` (which must already exist or
 * be creatable). Only regular files; the manifest executable is written 0755
 * and every other file 0644, directories 0755. No writes happen unless
 * verification succeeds. Returns 0 on success, -1 on failure with `error`.
 */
int playos_verify_gpk_extract(const char *gpk_path, const char *dest_dir,
                              const unsigned char platform_key[32],
                              int max_api_version,
                              const char *expected_arch,
                              struct playos_verify_gpk *info,
                              char *error, size_t error_size,
                              char *detail, size_t detail_size);

/* ── Delta packages (.gpd) and deltas-v1 index (Sprint 132) ────────── */

struct playos_verify_delta {
    char     app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char     from_version[PLAYOS_VERIFY_VERSION_MAX];
    char     to_version[PLAYOS_VERIFY_VERSION_MAX];
    char     from_sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     to_sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     architecture[PLAYOS_VERIFY_ALG_MAX];
    int      api_version;
    uint64_t payload_size;
    size_t   file_count;
};

struct playos_verify_delta_index_item {
    char     app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char     from_version[PLAYOS_VERIFY_VERSION_MAX];
    char     from_sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     to_version[PLAYOS_VERIFY_VERSION_MAX];
    char     to_sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     format[PLAYOS_VERIFY_ALG_MAX];
    uint64_t size;
    char     sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     url[PLAYOS_VERIFY_URL_MAX];
};

struct playos_verify_delta_index {
    int    deltas_version;
    char   store_id[PLAYOS_VERIFY_ID_MAX];
    char   generated_at[32];
    struct playos_verify_delta_index_item *items;
    size_t item_count;
    char  *canonical;
    size_t canonical_len;
};

void playos_verify_delta_free(struct playos_verify_delta *info);
void playos_verify_delta_index_free(struct playos_verify_delta_index *idx);

/**
 * Verify a .gpd container structure/header/signature/insert blobs and
 * compatibility. Returns 0 on success, -1 with a canonical delta error code.
 */
int playos_verify_delta(const char *delta_path,
                        const unsigned char platform_key[32],
                        int max_api_version,
                        const char *expected_arch,
                        struct playos_verify_delta *info,
                        char *error, size_t error_size,
                        char *detail, size_t detail_size);

/**
 * Verify a .gpd delta against an installed base directory, apply recipes into
 * dest_dir, verify target files/Merkle/canonical manifest and expected
 * catalog/entitlement bindings. dest_dir is removed on failure. Writes
 * manifest executable 0755, other files 0644, directories 0755.
 */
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
                              char *detail, size_t detail_size);

/**
 * Parse and verify a signed deltas-v1 document with the store key.
 * Errors: invalid_deltas_index or invalid_deltas_signature.
 */
int playos_verify_deltas_index(const char *data, size_t len,
                               const unsigned char store_key[32],
                               const char *expected_store_id,
                               struct playos_verify_delta_index *out,
                               char *error, size_t error_size,
                               char *detail, size_t detail_size);

/* ── Store catalog verification ────────────────────────────────────── */

struct playos_verify_catalog_item {
    char     app_id[PLAYOS_VERIFY_APP_ID_MAX];
    char     type[PLAYOS_VERIFY_ALG_MAX];
    char     name[PLAYOS_VERIFY_NAME_MAX];
    char     description[PLAYOS_VERIFY_DESC_MAX];
    char     version[PLAYOS_VERIFY_VERSION_MAX];
    uint64_t size;
    char     sha256[PLAYOS_VERIFY_SHA256_MAX];
    char     url[PLAYOS_VERIFY_URL_MAX];
    char     icon_url[PLAYOS_VERIFY_URL_MAX];
    int      min_api;
};

struct playos_verify_catalog {
    int    catalog_version;
    char   store_id[PLAYOS_VERIFY_ID_MAX];
    char   generated_at[32];
    struct playos_verify_catalog_item *items;
    size_t item_count;
    char  *canonical;      /* canonical signed catalog JSON (malloc'd) */
    size_t canonical_len;
};

void playos_verify_catalog_free(struct playos_verify_catalog *cat);

/**
 * Parse and verify a signed catalog-v1 document with `store_key`.
 * `expected_store_id` (optional) must match `store_id` when non-NULL/non-empty.
 * Errors: `invalid_catalog` (schema/format) or `invalid_catalog_signature`
 * (missing/bad base64/signature/mismatched store id).
 * Returns 0 on success, -1 on failure.
 */
int playos_verify_catalog(const char *data, size_t len,
                          const unsigned char store_key[32],
                          const char *expected_store_id,
                          struct playos_verify_catalog *out,
                          char *error, size_t error_size,
                          char *detail, size_t detail_size);

/* ── Entitlement records (v1 free content, HMAC-SHA256) ───────────── */

/**
 * Build a canonical HMAC-protected entitlement record (as JSON string in
 * `out`, NUL-terminated). `granted_at` must be YYYY-MM-DDTHH:MM:SSZ.
 * Returns 0 on success, -1 on invalid input/overflow.
 */
int playos_verify_entitlement_build(const char *app_id, const char *store_id,
                                    const char *package_sha256,
                                    const char *granted_at,
                                    const unsigned char key[32],
                                    char *out, size_t out_size);

/**
 * Validate a stored entitlement record: schema, grant "free", expected
 * app_id/store_id, and HMAC with `key`. On success writes the record's
 * package_sha256 into `out_sha256` (optional, 65 bytes) and returns 0.
 * Returns -1 on invalid/corrupt records (`error` = `invalid_entitlement`).
 */
int playos_verify_entitlement_check(const char *json, size_t len,
                                    const char *expect_app_id,
                                    const char *expect_store_id,
                                    const unsigned char key[32],
                                    char *out_sha256, size_t out_sha256_size,
                                    char *error, size_t error_size,
                                    char *detail, size_t detail_size);

#ifdef __cplusplus
}
#endif

#endif /* PLAYOS_RUNTIME_VERIFY_H */
