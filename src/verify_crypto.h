/* SPDX-License-Identifier: MIT */
/*
 * verify_crypto.h — internal crypto primitives for libplayos-verify (S24).
 *
 * Self-contained SHA-256/512, HMAC-SHA256 and Ed25519 copied from
 * playos-init (renamed symbols) so the store worker and host tests do not
 * depend on playos-init object files.
 */
#ifndef PLAYOS_RUNTIME_VERIFY_CRYPTO_H
#define PLAYOS_RUNTIME_VERIFY_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ── SHA-256 / HMAC-SHA256 ─────────────────────────────────────────── */

typedef struct {
    uint32_t      state[8];
    uint64_t      bitlen;
    unsigned char buffer[64];
    size_t        buflen;
} playos_vc_sha256_ctx;

void playos_vc_sha256_init(playos_vc_sha256_ctx *ctx);
void playos_vc_sha256_update(playos_vc_sha256_ctx *ctx,
                                 const unsigned char *data, size_t len);
void playos_vc_sha256_final(playos_vc_sha256_ctx *ctx,
                                unsigned char out[32]);
void playos_vc_sha256_hex(const unsigned char *data, size_t len,
                              char out[65]);

typedef struct {
    playos_vc_sha256_ctx inner;
    unsigned char            opad[64];
} playos_vc_hmac_sha256_ctx;

void playos_vc_hmac_sha256_init(playos_vc_hmac_sha256_ctx *ctx,
                                    const unsigned char *key, size_t key_len);
void playos_vc_hmac_sha256_update(playos_vc_hmac_sha256_ctx *ctx,
                                      const unsigned char *data, size_t len);
void playos_vc_hmac_sha256_final(playos_vc_hmac_sha256_ctx *ctx,
                                     unsigned char out[32]);
void playos_vc_hmac_sha256(const unsigned char *key, size_t key_len,
                               const unsigned char *data, size_t data_len,
                               unsigned char out[32]);

/* ── SHA-512 ───────────────────────────────────────────────────────── */

typedef struct {
    uint64_t      state[8];
    unsigned char buffer[128];
    size_t        buflen;
    uint64_t      total_bits;
} playos_vc_sha512_ctx;

void playos_vc_sha512_init(playos_vc_sha512_ctx *ctx);
void playos_vc_sha512_update(playos_vc_sha512_ctx *ctx,
                                 const unsigned char *data, size_t len);
void playos_vc_sha512_final(playos_vc_sha512_ctx *ctx,
                                unsigned char out[64]);
void playos_vc_sha512(unsigned char *out, const unsigned char *in,
                          size_t inlen);

/* ── Ed25519 ───────────────────────────────────────────────────────── */

typedef int (*playos_verify_read_fn)(void *ctx, unsigned char *buf,
                                     size_t n, size_t *got);

int playos_vc_ed25519(const unsigned char *sig, const unsigned char *msg,
                          size_t msglen, const unsigned char *pk);
int playos_vc_ed25519_stream(const unsigned char *sig,
                                 const unsigned char *pk,
                                 playos_verify_read_fn read_fn, void *ctx,
                                 uint64_t msglen);

/* Test-only helpers (used by host tests to sign fixtures). */
void playos_vc_ed25519_keypair(unsigned char *pk, unsigned char *sk);
void playos_vc_ed25519_sign(unsigned char *sig, const unsigned char *msg,
                                size_t msglen, const unsigned char *sk);

#endif /* PLAYOS_RUNTIME_VERIFY_CRYPTO_H */
