/* SPDX-License-Identifier: MIT */
/* Host + fault-injection tests for libplayos-store (Sprint 102). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "playos-runtime/store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); failures++; } \
} while (0)

static char logbuf[4096];
static void cap_log(void *uc, const char *line) {
    (void)uc;
    size_t n = strlen(logbuf);
    snprintf(logbuf + n, sizeof(logbuf) - n, "%s\n", line);
}

static void write_file(const char *path, const char *s) {
    FILE *f = fopen(path, "w");
    if (f) { fputs(s, f); fclose(f); }
}

static int read_file(const char *path, char *out, size_t outsz) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(out, 1, outsz - 1, f);
    fclose(f);
    out[n] = '\0';
    return 0;
}

int main(void) {
    CHECK(playos_store_crc32("123456789", 9) == 0xCBF43926u, "crc32 vector");

    char dir[] = "/tmp/playos-store-XXXXXX";
    CHECK(mkdtemp(dir) != NULL, "mkdtemp");
    char path[400];
    snprintf(path, sizeof(path), "%s/state.json", dir);
    struct playos_store st;
    char buf[4096], detail[128];
    size_t len = 0;
    char log_target[64];
    snprintf(log_target, sizeof(log_target), "%s", dir);
    playos_store_set_logger(&st, cap_log, NULL);
    (void)log_target;
    logbuf[0] = '\0';

    /* Init + path helpers */
    CHECK(playos_store_init(&st, path, 0600, 4096) == PLAYOS_STORE_OK, "init");
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_MISSING, "missing store");
    CHECK(playos_store_path_global("/data/config", "downloads.json",
                                   buf, sizeof(buf)) == PLAYOS_STORE_OK &&
          strcmp(buf, "/data/config/downloads.json") == 0, "global path");
    CHECK(playos_store_path_global("/data/config", "../evil",
                                   buf, sizeof(buf)) != PLAYOS_STORE_OK, "reject traversal name");
    CHECK(playos_store_path_profile("/data/profiles", "default", "settings",
                                    "settings.json", buf, sizeof(buf)) == PLAYOS_STORE_OK &&
          strcmp(buf, "/data/profiles/default/settings/settings.json") == 0,
          "profile path");
    CHECK(playos_store_path_profile("/data/profiles", "../x", "settings",
                                    "settings.json", buf, sizeof(buf)) != PLAYOS_STORE_OK,
          "reject bad profile id");
    CHECK(playos_store_path_profile("/data/profiles", "default", "a/b",
                                    "x", buf, sizeof(buf)) != PLAYOS_STORE_OK,
          "reject nested subdir");

    /* Save/load round trip (mode 0600, envelope, no tmp left) */
    playos_store_set_logger(&st, cap_log, NULL);
    CHECK(playos_store_save(&st, "{\"v\":1,\"theme\":\"blue\"}", strlen("{\"v\":1,\"theme\":\"blue\"}")) == PLAYOS_STORE_OK,
          "save payload");
    CHECK(read_file(path, buf, sizeof(buf)) == 0 &&
          strstr(buf, "\"format\":\"playos-store\"") &&
          strstr(buf, "\"crc32\":\""), "envelope written");
    {
        char tmp[420];
        snprintf(tmp, sizeof(tmp), "%s.tmp", path);
        CHECK(access(tmp, F_OK) != 0, "no tmp left after save");
    }
    {
        struct stat sb;
        CHECK(stat(path, &sb) == 0 && (sb.st_mode & 0777) == 0600, "store mode 0600");
    }
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_OK && strcmp(buf, "{\"v\":1,\"theme\":\"blue\"}") == 0,
          "round trip payload");

    /* Legacy plain JSON migration */
    snprintf(path, sizeof(path), "%s/legacy.json", dir);
    write_file(path, "{\"v\":1,\"theme\":\"amber\"}");
    CHECK(playos_store_init(&st, path, 0644, 4096) == PLAYOS_STORE_OK, "legacy init");
    playos_store_set_logger(&st, cap_log, NULL);
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_OK && strcmp(buf, "{\"v\":1,\"theme\":\"amber\"}") == 0,
          "legacy load");
    {
        char leg[420];
        snprintf(leg, sizeof(leg), "%s.legacy", path);
        CHECK(access(leg, F_OK) == 0, "legacy copy kept");
    }
    CHECK(playos_store_save(&st, buf, len) == PLAYOS_STORE_OK, "legacy save envelope");
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_OK && strstr(buf, "amber") != NULL, "legacy migrated read");

    /* Generations: main=p3, .bak=p2, .prev=p1 */
    snprintf(path, sizeof(path), "%s/gen.json", dir);
    CHECK(playos_store_init(&st, path, 0644, 4096) == PLAYOS_STORE_OK, "gen init");
    playos_store_set_logger(&st, cap_log, NULL);
    CHECK(playos_store_save(&st, "{\"v\":1,\"n\":1}", strlen("{\"v\":1,\"n\":1}")) == PLAYOS_STORE_OK, "save n1");
    CHECK(playos_store_save(&st, "{\"v\":1,\"n\":2}", strlen("{\"v\":1,\"n\":2}")) == PLAYOS_STORE_OK, "save n2");
    CHECK(playos_store_save(&st, "{\"v\":1,\"n\":3}", strlen("{\"v\":1,\"n\":3}")) == PLAYOS_STORE_OK, "save n3");

    write_file(path, "{broken");
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_RECOVERED_BAK, "recover from bak");
    CHECK(strcmp(buf, "{\"v\":1,\"n\":2}") == 0, "bak payload n2");
    {
        char bad[420];
        snprintf(bad, sizeof(bad), "%s.bad", path);
        CHECK(access(bad, F_OK) == 0, "corrupt quarantined .bad");
    }
    /* Now main is missing after quarantine; restore a corrupt main + corrupt bak
     * to force recovery from .prev (n1). */
    write_file(path, "{broken2");
    {
        char bak[420];
        snprintf(bak, sizeof(bak), "%s.bak", path);
        write_file(bak, "{brokenbak");
    }
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_RECOVERED_PREV, "recover from prev");
    CHECK(strcmp(buf, "{\"v\":1,\"n\":1}") == 0, "prev payload n1");
    {
        char bad1[440];
        snprintf(bad1, sizeof(bad1), "%s.bad.1", path);
        CHECK(access(bad1, F_OK) == 0, "previous .bad rotated to .bad.1");
    }
    CHECK(strstr(logbuf, "store: quarantined") != NULL &&
          strstr(logbuf, "store: recovered") != NULL, "recovery logged");

    /* Unsupported envelope version is rejected without quarantine */
    snprintf(path, sizeof(path), "%s/ver.json", dir);
    write_file(path, "{\"format\":\"playos-store\",\"v\":9,\"crc32\":\"00000000\",\"data\":{}}");
    CHECK(playos_store_init(&st, path, 0644, 4096) == PLAYOS_STORE_OK, "ver init");
    CHECK(playos_store_load(&st, buf, sizeof(buf), &len, detail, sizeof(detail)) ==
          PLAYOS_STORE_VERSION, "unsupported version rejected");
    CHECK(access(path, F_OK) == 0, "version file kept");

    /* Too large payload refused */
    snprintf(path, sizeof(path), "%s/small.json", dir);
    CHECK(playos_store_init(&st, path, 0644, 64) == PLAYOS_STORE_OK, "small init");
    char big[200];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    CHECK(playos_store_save(&st, big, sizeof(big) - 1) == PLAYOS_STORE_TOO_LARGE,
          "too large refused");

    /* Fault injection: existing good state stays intact and loadable */
    snprintf(path, sizeof(path), "%s/fault.json", dir);
    CHECK(playos_store_init(&st, path, 0644, 4096) == PLAYOS_STORE_OK, "fault init");
    CHECK(playos_store_save(&st, "{\"v\":1,\"good\":true}", strlen("{\"v\":1,\"good\":true}")) == PLAYOS_STORE_OK,
          "fault baseline save");
    struct { unsigned fault; int expect; const char *name; } faults[] = {
        { PLAYOS_STORE_FAULT_WRITE_ENOSPC, PLAYOS_STORE_ENOSPC, "enospc" },
        { PLAYOS_STORE_FAULT_WRITE_PARTIAL, PLAYOS_STORE_IO, "partial" },
        { PLAYOS_STORE_FAULT_FSYNC, PLAYOS_STORE_IO, "fsync" },
        { PLAYOS_STORE_FAULT_RENAME, PLAYOS_STORE_IO, "rename" },
        { PLAYOS_STORE_FAULT_CRASH_AFTER_TMP, PLAYOS_STORE_IO, "crash-tmp" },
        { PLAYOS_STORE_FAULT_CRASH_AFTER_BACKUP, PLAYOS_STORE_IO, "crash-backup" },
    };
    for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        struct playos_store fst;
        playos_store_init(&fst, path, 0644, 4096);
        fst.faults = faults[i].fault;
        int rc = playos_store_save(&fst, "{\"v\":1,\"bad\":true}", strlen("{\"v\":1,\"bad\":true}"));
        CHECK(rc == faults[i].expect, faults[i].name);
        playos_store_init(&fst, path, 0644, 4096);
        rc = playos_store_load(&fst, buf, sizeof(buf), &len, detail, sizeof(detail));
        CHECK(rc == PLAYOS_STORE_OK && strstr(buf, "good") != NULL,
              faults[i].name);
        if (faults[i].fault != PLAYOS_STORE_FAULT_CRASH_AFTER_TMP) {
            char tmp[420];
            snprintf(tmp, sizeof(tmp), "%s.tmp", path);
            CHECK(access(tmp, F_OK) != 0, faults[i].name);
        } else {
            char tmp[420];
            snprintf(tmp, sizeof(tmp), "%s.tmp", path);
            unlink(tmp);
        }
    }

    /* Lock contention */
    snprintf(path, sizeof(path), "%s/lock.json", dir);
    char lockpath[430];
    snprintf(lockpath, sizeof(lockpath), "%s.lock", path);
    int lfd = open(lockpath, O_RDWR | O_CREAT, 0600);
    CHECK(lfd >= 0 && flock(lfd, LOCK_EX | LOCK_NB) == 0, "hold lock");
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        struct playos_store cst;
        playos_store_init(&cst, path, 0644, 4096);
        cst.lock_timeout_ms = 60;
        int rc = playos_store_save(&cst, "{\"v\":1}", strlen("{\"v\":1}"));
        char out = (char)rc;
        (void)write(pfd[1], &out, 1);
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    char got = 0;
    CHECK(read(pfd[0], &got, 1) == 1 && (unsigned char)got == PLAYOS_STORE_LOCKED,
          "lock contention returns STORE_LOCKED");
    close(pfd[0]);
    waitpid(pid, NULL, 0);
    flock(lfd, LOCK_UN);
    close(lfd);
    {
        struct playos_store okst;
        playos_store_init(&okst, path, 0644, 4096);
        okst.lock_timeout_ms = 250;
        CHECK(playos_store_save(&okst, "{\"v\":1}", strlen("{\"v\":1}")) == PLAYOS_STORE_OK,
              "save after lock released");
    }

    /* Atomic binary write helper */
    snprintf(path, sizeof(path), "%s/blob.bin", dir);
    const char bin[] = { 0x00, 0x01, 0x02, 0x7f, 0x00 };
    CHECK(playos_store_write_atomic(path, bin, sizeof(bin), 0600,
                                    detail, sizeof(detail)) == PLAYOS_STORE_OK,
          "binary atomic write");
    {
        struct stat sb;
        CHECK(stat(path, &sb) == 0 && (sb.st_mode & 0777) == 0600, "binary mode");
        char rd[16];
        CHECK(read_file(path, rd, sizeof(rd)) == 0 && memcmp(rd, bin, sizeof(bin)) == 0,
              "binary content");
    }

    if (failures) {
        fprintf(stderr, "test_store: %d failure(s)\n", failures);
        return 1;
    }
    puts("test_store: OK");
    return 0;
}
