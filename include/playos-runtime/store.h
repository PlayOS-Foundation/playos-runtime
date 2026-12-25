/**
 * store.h — PlayOS shared durable store (Sprint 102)
 *
 * Versioned, checksummed, atomically written JSON store used for global and
 * per-profile state. Internal PlayOS library (not public SDK ABI).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef PLAYOS_RUNTIME_STORE_H
#define PLAYOS_RUNTIME_STORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAYOS_STORE_DEFAULT_MAX      65536U
#define PLAYOS_STORE_PATH_MAX         512U
#define PLAYOS_STORE_DEFAULT_LOCK_MS  250

enum playos_store_result {
    PLAYOS_STORE_OK = 0,
    PLAYOS_STORE_MISSING,
    PLAYOS_STORE_RECOVERED_BAK,
    PLAYOS_STORE_RECOVERED_PREV,
    PLAYOS_STORE_CORRUPT,
    PLAYOS_STORE_VERSION,
    PLAYOS_STORE_IO,
    PLAYOS_STORE_ENOSPC,
    PLAYOS_STORE_LOCKED,
    PLAYOS_STORE_TOO_LARGE,
    PLAYOS_STORE_INVALID
};

/* Test-only fault injection bits for playos_store.faults. */
#define PLAYOS_STORE_FAULT_WRITE_ENOSPC   (1u << 0)
#define PLAYOS_STORE_FAULT_WRITE_PARTIAL  (1u << 1)
#define PLAYOS_STORE_FAULT_FSYNC          (1u << 2)
#define PLAYOS_STORE_FAULT_RENAME         (1u << 3)
#define PLAYOS_STORE_FAULT_CRASH_AFTER_TMP    (1u << 4)
#define PLAYOS_STORE_FAULT_CRASH_AFTER_BACKUP (1u << 5)

struct playos_store {
    char path[PLAYOS_STORE_PATH_MAX];
    size_t max_bytes;          /* payload bound, 0 => PLAYOS_STORE_DEFAULT_MAX */
    unsigned mode;             /* file mode, 0 => 0644 */
    int lock_timeout_ms;       /* 0 => no lock; negative => default (250 ms) */
    unsigned faults;           /* test-only fault injection bits */
    void (*log_fn)(void *uc, const char *line);
    void *log_uc;
};

/** Initialise a store descriptor for `path`. */
int playos_store_init(struct playos_store *st, const char *path,
                      unsigned mode, size_t max_bytes);

/** Optional logger callback for recovery/quarantine/legacy messages. */
void playos_store_set_logger(struct playos_store *st,
                             void (*fn)(void *uc, const char *line),
                             void *uc);

/**
 * Load the payload JSON.
 * Returns PLAYOS_STORE_OK (envelope or legacy plain v1 file),
 * PLAYOS_STORE_MISSING, or a RECOVERED_* / error code.
 * The payload is the inner `data` JSON (or the legacy file bytes).
 */
int playos_store_load(struct playos_store *st, char *payload, size_t payload_sz,
                      size_t *out_len, char *detail, size_t detail_sz);

/** Atomically write an envelope around `payload` (CRC32 over exact bytes). */
int playos_store_save(struct playos_store *st, const char *payload, size_t len);

/** Atomic binary write helper (temp + fsync + rename + dir fsync). No envelope. */
int playos_store_write_atomic(const char *path, const void *data, size_t len,
                              unsigned mode, char *detail, size_t detail_sz);

/** IEEE CRC-32. */
uint32_t playos_store_crc32(const void *data, size_t len);

/** Path helpers: validate profile ids / names and reject traversal. */
int playos_store_path_global(const char *root, const char *name,
                             char *out, size_t out_sz);
int playos_store_path_profile(const char *profiles_root, const char *profile_id,
                              const char *subdir, const char *name,
                              char *out, size_t out_sz);

#ifdef __cplusplus
}
#endif

#endif /* PLAYOS_RUNTIME_STORE_H */
