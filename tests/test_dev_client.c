/* SPDX-License-Identifier: MIT */
/*
 * test_dev_client.c — Sprint 114 trusted-control developer companion wrappers.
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

#define TEST_SOCK "/tmp/playos-dev-test.sock"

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
    static const char *expect_type[6] = {
        "DevStatus", "DevSetSsh", "DevRestartSsh",
        "DevSetDevd", "DevRestartDevd", "NetworkRestart"
    };
    static const char *expect_frag[6] = {
        NULL, "\"enabled\":true", NULL, "\"enabled\":false", NULL, NULL
    };
    static const char *reply[6] = {
        "{\"v\":1,\"type\":\"DevStatusReport\",\"supported\":true,"
        "\"dev_image\":true,\"ssh_supported\":true,\"ssh_enabled\":true,"
        "\"ssh_running\":true,\"devd_supported\":true,\"devd_enabled\":true,"
        "\"devd_running\":true}",
        "{\"v\":1,\"type\":\"DevSetSsh\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"DevRestartSsh\",\"accepted\":false,"
        "\"reason\":\"ssh_disabled\"}",
        "{\"v\":1,\"type\":\"DevSetDevd\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"DevRestartDevd\",\"accepted\":true}",
        "{\"v\":1,\"type\":\"NetworkRestart\",\"accepted\":true}"
    };

    for (int i = 0; i < 6; i++) {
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

    printf("== playos-runtime Sprint 114 dev client tests ==\n");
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

    CHECK(playos_trusted_dev_status(-1, buf, sizeof(buf)) == 0 &&
          strstr(buf, "DevStatusReport") != NULL &&
          strstr(buf, "\"ssh_enabled\":true") != NULL,
          "DevStatus returns DevStatusReport");
    CHECK(playos_trusted_dev_set_ssh(-1, 1, reason, sizeof(reason)) == 0,
          "DevSetSsh accepted");
    reason[0] = '\0';
    CHECK(playos_trusted_dev_restart_ssh(-1, reason, sizeof(reason)) == -1 &&
          strcmp(reason, "ssh_disabled") == 0,
          "DevRestartSsh carries ssh_disabled reason");
    CHECK(playos_trusted_dev_set_devd(-1, 0, reason, sizeof(reason)) == 0,
          "DevSetDevd accepted");
    CHECK(playos_trusted_dev_restart_devd(-1, reason, sizeof(reason)) == 0,
          "DevRestartDevd accepted");
    CHECK(playos_trusted_restart_network(-1, reason, sizeof(reason)) == 0,
          "NetworkRestart accepted");

    close(fd);
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fake server saw the six expected requests");
    unlink(TEST_SOCK);
    if (failures) {
        printf("RESULT: %d failure(s)\n", failures);
        return 1;
    }
    printf("RESULT: all dev client tests passed\n");
    return 0;
}
