/* SPDX-License-Identifier: MIT */
/*
 * test_eject_removable_client.c — Sprint 140 trusted-control eject wrapper.
 *
 * Fake control server verifies the EjectRemovable request and the
 * accepted/rejected reason handling (no_card, busy).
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

#define TEST_SOCK "/tmp/playos-eject-test.sock"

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
    static const char *reply[3] = {
        "{\"v\":1,\"type\":\"EjectRemovable\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"EjectRemovable\",\"accepted\":false,"
        "\"reason\":\"busy\"}",
        "{\"v\":1,\"type\":\"EjectRemovable\",\"accepted\":false,"
        "\"reason\":\"no_card\"}"
    };

    for (int i = 0; i < 3; i++) {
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
        if (!msg.type || strcmp(msg.type, "EjectRemovable") != 0) {
            fprintf(stderr, "server: expected EjectRemovable got %s\n",
                    msg.type ? msg.type : "(null)");
            return 4;
        }
        memset(&resp, 0, sizeof(resp));
        resp.json_raw = (char *)reply[i];
        resp.json_len = strlen(reply[i]);
        if (playos_ipc_frame_write(cfd, &resp) != 0)
            return 5;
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
    char reason[64];

    printf("== playos-runtime Sprint 140 removable-eject client tests ==\n");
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

    CHECK(playos_trusted_eject_removable(-1, reason, sizeof(reason)) == 0,
          "eject accepted");
    reason[0] = '\0';
    CHECK(playos_trusted_eject_removable(-1, reason, sizeof(reason)) == -1 &&
          strcmp(reason, "busy") == 0,
          "eject rejection carries busy");
    reason[0] = '\0';
    CHECK(playos_trusted_eject_removable(-1, reason, sizeof(reason)) == -1 &&
          strcmp(reason, "no_card") == 0,
          "eject rejection carries no_card");

    close(fd);
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fake server saw the three expected requests");

    unlink(TEST_SOCK);
    if (failures) {
        printf("RESULT: %d failure(s)\n", failures);
        return 1;
    }
    printf("RESULT: all removable-eject client tests passed\n");
    return 0;
}
