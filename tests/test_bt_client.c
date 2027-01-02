/* SPDX-License-Identifier: MIT */
/*
 * test_bt_client.c — Sprint 99 trusted-control Bluetooth bridge wrappers.
 */
#define _GNU_SOURCE
#include "ipc.h"
#include "playos-runtime/trusted_control.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_SOCK "/tmp/playos-bt-test.sock"

static int failures = 0;

#define CHECK(cond, what)                                                     \
    do {                                                                      \
        if (cond)                                                             \
            printf("PASS: %s\n", (what));                                     \
        else {                                                                \
            printf("FAIL: %s\n", (what));                                     \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static int
run_server(int listen_fd)
{
    static const char *expect_type[8] = {
        "BtStatus", "BtSetPowered", "BtStartDiscovery", "BtStopDiscovery",
        "BtPair", "BtConnect", "BtDisconnect", "BtForget"
    };
    static const char *expect_frag[8] = {
        NULL, "\"enabled\":true", "\"seconds\":25", NULL,
        "AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF",
        "AA:BB:CC:DD:EE:FF"
    };
    static const char *reply[8] = {
        "{\"v\":1,\"type\":\"BtStatusReport\",\"supported\":true,"
        "\"present\":true,\"adapter\":\"hci0\",\"powered\":true,"
        "\"discovering\":false,\"rfkill_blocked\":false,\"devices\":[]}",
        "{\"v\":1,\"type\":\"BtSetPowered\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"BtStartDiscovery\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"BtStopDiscovery\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"BtPair\",\"accepted\":false,"
        "\"reason\":\"rfkill_blocked\"}",
        "{\"v\":1,\"type\":\"BtConnect\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"BtDisconnect\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"BtForget\",\"accepted\":false,"
        "\"reason\":\"not_found\"}"
    };

    for (int i = 0; i < 8; i++) {
        int cfd = accept(listen_fd, NULL, NULL);
        unsigned char buf[4096];
        int n;
        struct playos_ipc_message msg, resp;

        if (cfd < 0)
            return 1;
        n = playos_ipc_frame_read(cfd, (struct playos_ipc_frame *)buf,
                                  sizeof(buf));
        if (n <= 0)
            return 2;
        memset(&msg, 0, sizeof(msg));
        {
            struct playos_ipc_frame *fr = (struct playos_ipc_frame *)buf;
            if (playos_ipc_message_parse(fr->body, fr->length, &msg) != 0)
                return 3;
        }
        if (!msg.type || strcmp(msg.type, expect_type[i]) != 0) {
            fprintf(stderr, "server: expected %s got %s\n", expect_type[i],
                    msg.type ? msg.type : "(null)");
            return 4;
        }
        if (expect_frag[i] && strstr(msg.json_raw, expect_frag[i]) == NULL) {
            fprintf(stderr, "server: missing %s in %s\n", expect_frag[i],
                    msg.json_raw);
            return 5;
        }
        memset(&resp, 0, sizeof(resp));
        resp.json_raw = (char *)reply[i];
        resp.json_len = strlen(reply[i]);
        if (playos_ipc_frame_write(cfd, &resp) != 0)
            return 6;
        playos_ipc_message_free(&msg);
        close(cfd);
    }
    return 0;
}

int
main(void)
{
    struct sockaddr_un addr;
    int fd, status;
    pid_t pid;
    char buf[1024], reason[64];

    printf("== playos-runtime Sprint 99 Bluetooth bridge client tests ==\n");
    unlink(TEST_SOCK);
    fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", TEST_SOCK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 8) != 0) {
        perror("bind/listen");
        return 1;
    }

    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0)
        _exit(run_server(fd));

    CHECK(playos_trusted_bt_status(-1, buf, sizeof(buf)) == 0 &&
          strstr(buf, "BtStatusReport") != NULL &&
          strstr(buf, "\"adapter\":\"hci0\"") != NULL,
          "BtStatus returns BtStatusReport");
    CHECK(playos_trusted_bt_set_powered(-1, 1, reason, sizeof(reason)) == 0,
          "BtSetPowered accepted");
    CHECK(playos_trusted_bt_start_discovery(-1, 25, reason,
                                            sizeof(reason)) == 0,
          "BtStartDiscovery accepted");
    reason[0] = '\0';
    CHECK(playos_trusted_bt_start_discovery(-1, 5, reason,
                                            sizeof(reason)) == -1 &&
          strcmp(reason, "invalid") == 0,
          "BtStartDiscovery rejects out-of-range seconds client-side");
    CHECK(playos_trusted_bt_stop_discovery(-1, reason, sizeof(reason)) == 0,
          "BtStopDiscovery accepted");
    reason[0] = '\0';
    CHECK(playos_trusted_bt_pair(-1, "AA:BB:CC:DD:EE:FF", reason,
                                 sizeof(reason)) == -1 &&
          strcmp(reason, "rfkill_blocked") == 0,
          "BtPair carries rfkill_blocked reason");
    CHECK(playos_trusted_bt_connect(-1, "AA:BB:CC:DD:EE:FF", reason,
                                    sizeof(reason)) == 0,
          "BtConnect accepted");
    CHECK(playos_trusted_bt_disconnect(-1, "AA:BB:CC:DD:EE:FF", reason,
                                       sizeof(reason)) == 0,
          "BtDisconnect accepted");
    reason[0] = '\0';
    CHECK(playos_trusted_bt_forget(-1, "AA:BB:CC:DD:EE:FF", reason,
                                   sizeof(reason)) == -1 &&
          strcmp(reason, "not_found") == 0,
          "BtForget carries not_found reason");
    close(fd);
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fake server saw the eight expected requests");
    unlink(TEST_SOCK);
    if (failures) {
        printf("RESULT: %d failure(s)\n", failures);
        return 1;
    }
    printf("RESULT: all bt client tests passed\n");
    return 0;
}
