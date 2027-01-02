/* SPDX-License-Identifier: MIT */
/*
 * test_profile_client.c — Sprint 21 trusted-control profile wrappers.
 *
 * Starts a fake control server on a private SOCK_SEQPACKET socket and checks
 * that each wrapper sends the right message type/fields, returns 0 on the
 * success reply, and returns -1 on ProfileError while preserving the body.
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

#define TEST_SOCK "/tmp/playos-profile-test.sock"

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
        "ListProfiles", "CreateProfile", "UpdateProfile",
        "DeleteProfile", "SetActiveProfile", "CreateProfile"
    };
    static const char *reply[6] = {
        "{\"v\":1,\"type\":\"ProfilesReport\",\"active\":\"default\","
        "\"profiles\":[]}",
        "{\"v\":1,\"type\":\"ProfileCreated\",\"profile\":{\"id\":\"u2\"}}",
        "{\"v\":1,\"type\":\"ProfileUpdated\",\"profile\":{\"id\":\"u2\"}}",
        "{\"v\":1,\"type\":\"ProfileDeleted\",\"id\":\"u2\",\"active\":\"default\"}",
        "{\"v\":1,\"type\":\"ActiveProfileChanged\",\"active\":\"guest\"}",
        "{\"v\":1,\"type\":\"ProfileError\",\"reason\":\"invalid_name\"}"
    };
    static const char *expect_frag[6] = {
        NULL,
        "\"name\":\"Al\\\"ex\",\"color\":\"teal\"",
        "\"id\":\"u2\",\"name\":\"Alexandra\",\"color\":\"violet\"",
        "\"id\":\"u2\",\"delete_data\":true",
        "\"id\":\"guest\"",
        "\"color\":\"blue\""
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
            fprintf(stderr, "server: missing fragment %s in %s\n",
                    expect_frag[i], msg.json_raw);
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
    char buf[1024];

    printf("== playos-runtime Sprint 21 profile client tests ==\n");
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
    if (pid == 0) {
        _exit(run_server(fd));
    }

    CHECK(playos_trusted_list_profiles(-1, buf, sizeof(buf)) == 0 &&
          strstr(buf, "ProfilesReport") != NULL,
          "ListProfiles returns ProfilesReport");
    CHECK(playos_trusted_create_profile(-1, "Al\"ex", "teal", buf,
                                        sizeof(buf)) == 0 &&
          strstr(buf, "ProfileCreated") != NULL,
          "CreateProfile escapes name and returns ProfileCreated");
    CHECK(playos_trusted_update_profile(-1, "u2", "Alexandra", "violet", buf,
                                        sizeof(buf)) == 0 &&
          strstr(buf, "ProfileUpdated") != NULL,
          "UpdateProfile sends id/name/color");
    CHECK(playos_trusted_delete_profile(-1, "u2", 1, buf, sizeof(buf)) == 0 &&
          strstr(buf, "ProfileDeleted") != NULL,
          "DeleteProfile sends delete_data and returns ProfileDeleted");
    CHECK(playos_trusted_set_active_profile(-1, "guest", buf, sizeof(buf)) == 0 &&
          strstr(buf, "ActiveProfileChanged") != NULL,
          "SetActiveProfile returns ActiveProfileChanged");
    CHECK(playos_trusted_create_profile(-1, "", "blue", buf, sizeof(buf)) != 0 &&
          strstr(buf, "invalid_name") != NULL,
          "ProfileError returns -1 and keeps the error body");

    waitpid(pid, &status, 0);
    close(fd);
    unlink(TEST_SOCK);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fake server saw the expected requests");
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        printf("    server status: %d\n",
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    if (failures) {
        printf("RESULT: %d failure(s)\n", failures);
        return 1;
    }
    printf("RESULT: all profile client tests passed\n");
    return 0;
}
