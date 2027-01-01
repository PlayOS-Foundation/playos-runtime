/**
 * trusted_control.c — PlayOS Trusted Control IPC Client
 *
 * Sends commands over /run/playos/control.sock to playos-init.
 * Each operation is a separate connect→send→recv→close cycle.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

/* IPC framing — bundled from playos-refdistro/src/playos-init/ipc/ */
#include "ipc.h"

#include "playos-runtime/trusted_control.h"

/* ── Internal helpers ────────────────────────────────────────────── */

/** Default control socket path. */
#define PLAYOS_NET_FIELDS_MAX 320
#ifdef CONTROL_SOCK_PATH
/* Compile-time override (host tests). */
static const char *
control_sock_path(void)
{
    return CONTROL_SOCK_PATH;
}
#else
/* Sprint 135: PlayOS session honours PLAYOS_RUNTIME_DIR (default /run/playos).
 * All callers go through this resolver so the device default is unchanged. */
static const char *
control_sock_path(void)
{
    static char path[512];
    const char *dir = getenv("PLAYOS_RUNTIME_DIR");
    snprintf(path, sizeof(path), "%s/control.sock",
             (dir && dir[0]) ? dir : "/run/playos");
    return path;
}
#endif

/** Max frame buffer: header + 64 KiB body. */
#define FRAME_BUF_SIZE (sizeof(struct playos_ipc_frame) + PLAYOS_IPC_MAX_BODY)

/**
 * Send a message and wait for a response.
 *
 * Opens a fresh connection, sends `msg`, receives response into `buf`.
 * Server closes after one request — we close our end too.
 *
 * @param msg   Message to send (caller must free after).
 * @param buf   Buffer for the response body (at least bufsz bytes).
 * @param bufsz Size of buf.
 * @return      0 on success, -1 on error.
 */
static int
send_and_recv(struct playos_ipc_message *msg, char *buf, size_t bufsz)
{
    int ret = -1;
    int fd = playos_ipc_client_connect(control_sock_path());
    if (fd < 0) {
        fprintf(stderr, "[E] trusted_control: connect to %s failed: %s\n",
                control_sock_path(), strerror(errno));
        goto done;
    }

    /* Send */
    if (playos_ipc_client_send(fd, msg) != 0) {
        fprintf(stderr, "[E] trusted_control: send failed\n");
        goto close_fd;
    }

    /* Receive response */
    struct playos_ipc_message resp;
    memset(&resp, 0, sizeof(resp));
    int n = playos_ipc_client_recv(fd, &resp, FRAME_BUF_SIZE);
    if (n <= 0) {
        fprintf(stderr, "[E] trusted_control: recv failed (n=%d)\n", n);
        goto close_fd;
    }

    /* Copy response body to caller buffer */
    if (buf && bufsz > 0) {
        size_t copy_len = resp.json_len < bufsz - 1 ? resp.json_len : bufsz - 1;
        memcpy(buf, resp.json_raw, copy_len);
        buf[copy_len] = '\0';
    }

    /* Check for error response */
    if (resp.type && strcmp(resp.type, PLAYOS_IPC_TYPE_ERROR) == 0) {
        fprintf(stderr, "[E] trusted_control: server returned Error\n");
        playos_ipc_message_free(&resp);
        goto close_fd;
    }
    if (resp.type && strcmp(resp.type, PLAYOS_IPC_TYPE_LAUNCH_GAME_ERROR) == 0) {
        fprintf(stderr, "[E] trusted_control: LaunchGameError: %s\n",
                buf ? buf : "(no details)");
        playos_ipc_message_free(&resp);
        goto close_fd;
    }
    if (resp.type && strcmp(resp.type, "ApplyUpdateError") == 0) {
        fprintf(stderr, "[E] trusted_control: ApplyUpdateError: %s\n",
                buf ? buf : "(no details)");
        playos_ipc_message_free(&resp);
        goto close_fd;
    }

    playos_ipc_message_free(&resp);
    ret = 0;

close_fd:
    close(fd);
done:
    return ret;
}

/**
 * Send a message and close the connection without waiting for a response.
 *
 * For fire-and-forget requests (e.g. Suspend) where playos-init performs the
 * action synchronously and sends no reply.
 *
 * @param msg   Message to send (caller must free after).
 * @return      0 if the message was sent, -1 on error.
 */
static int
send_only(struct playos_ipc_message *msg)
{
    int ret = -1;
    int fd = playos_ipc_client_connect(control_sock_path());
    if (fd < 0) {
        fprintf(stderr, "[E] trusted_control: connect to %s failed: %s\n",
                control_sock_path(), strerror(errno));
        return -1;
    }

    if (playos_ipc_client_send(fd, msg) != 0)
        fprintf(stderr, "[E] trusted_control: send failed\n");
    else
        ret = 0;

    close(fd);
    return ret;
}

/* ── Connection management ──────────────────────────────────────── */

int
playos_trusted_connect(void)
{
    return playos_ipc_client_connect(control_sock_path());
}

void
playos_trusted_disconnect(int fd)
{
    if (fd >= 0)
        close(fd);
}

int
playos_trusted_register_shell(void)
{
    int fd = playos_ipc_client_connect(control_sock_path());
    if (fd < 0) {
        fprintf(stderr, "[E] trusted_control: shell register connect to %s failed: %s\n",
                control_sock_path(), strerror(errno));
        return -1;
    }

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SHELL_READY,
                                     NULL, &msg) != 0) {
        close(fd);
        return -1;
    }

    if (playos_ipc_client_send(fd, &msg) != 0) {
        fprintf(stderr, "[E] trusted_control: ShellReady send failed: %s\n",
                strerror(errno));
        playos_ipc_message_free(&msg);
        close(fd);
        return -1;
    }
    playos_ipc_message_free(&msg);

    /* Keep this connection open: playos-init promotes it to the persistent
     * shell listener and streams GameStarted/GameExited/GameCrashed here.
     * The caller owns the fd and must poll it via
     * playos_trusted_shell_poll() and close it with
     * playos_trusted_disconnect(). */
    return fd;
}

int
playos_trusted_shell_poll(int fd, char *type_buf, size_t type_bufsz)
{
    if (fd < 0)
        return 0;

    /* Polled from the shell's render loop — make the fd non-blocking so a
     * slow/missing event never stalls a frame. */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));

    int n = playos_ipc_client_recv(fd, &msg, FRAME_BUF_SIZE);
    if (n == 0) {
        /* Server closed the listener connection. */
        return -1;
    }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;   /* no event pending */
        return -1;
    }

    if (type_buf && type_bufsz > 0 && msg.type)
        snprintf(type_buf, type_bufsz, "%s", msg.type);

    playos_ipc_message_free(&msg);
    return 1;
}

/* ── Operations ─────────────────────────────────────────────────── */

int
playos_trusted_launch_game(int fd, const char *game_id)
{
    (void)fd; /* We open our own connection per operation */

    char extra[256];
    int n = snprintf(extra, sizeof(extra),
                     "\"game_id\":\"%s\",\"manifest_path\":\"\"",
                     game_id);
    if (n < 0 || (size_t)n >= sizeof(extra))
        return -1;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_LAUNCH_GAME,
                                     extra, &msg) != 0)
        return -1;

    char buf[512] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);

    if (ret == 0) {
        fprintf(stderr, "[I] trusted_control: LaunchGame '%s' → %s\n",
                game_id, buf);
    }
    return ret;
}

int
playos_trusted_terminate_game(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_TERMINATE_GAME,
                                     NULL, &msg) != 0)
        return -1;

    char buf[256] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_query_status(int fd, char *status_buf, size_t bufsz)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_QUERY_STATUS,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, status_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

/* ── Networking (Sprint 16, T6) ──────────────────────────────────────────
 * Same shape as every other request. init relays these to the trusted
 * playos-net bridge and hands the bridge's reply back unchanged, so the shell
 * never opens the bridge socket — and could not, being outside its trust. */

int
playos_trusted_scan_networks(int fd, char *json_buf, size_t bufsz)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SCAN_NETWORKS,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_connect_network(int fd, const char *ssid, const char *psk,
                               const char *security,
                               char *json_buf, size_t bufsz)
{
    (void)fd;
    if (!ssid || !ssid[0])
        return -1;

    char extra[512];
    snprintf(extra, sizeof(extra),
             "\"ssid\":\"%s\",\"psk\":\"%s\",\"security\":\"%s\"",
             ssid, psk ? psk : "", security ? security : "wpa2");

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_CONNECT_NETWORK,
                                     extra, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_disconnect_network(int fd, char *json_buf, size_t bufsz)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_DISCONNECT_NETWORK,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_forget_network(int fd, const char *ssid, char *json_buf,
                              size_t bufsz)
{
    (void)fd;

    char fields[PLAYOS_NET_FIELDS_MAX];
    struct playos_ipc_message msg;

    if (!ssid || !ssid[0])
        return -1;
    snprintf(fields, sizeof(fields), "\"ssid\":\"%s\"", ssid);
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_FORGET_NETWORK,
                                     fields, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_network_status(int fd, char *json_buf, size_t bufsz)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_NETWORK_STATUS,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_time_status(int fd, char *json_buf, size_t bufsz)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_TIME_STATUS,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_sync_clock(int fd, int force, char *json_buf, size_t bufsz)
{
    (void)fd;

    char fields[48];
    struct playos_ipc_message msg;

    snprintf(fields, sizeof(fields), "\"force\":%d", force ? 1 : 0);
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SYNC_CLOCK,
                                     fields, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_set_clock(int fd, long long epoch, char *json_buf, size_t bufsz)
{
    (void)fd;

    char fields[64];
    struct playos_ipc_message msg;

    snprintf(fields, sizeof(fields), "\"epoch\":%lld", epoch);
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SET_CLOCK,
                                     fields, &msg) != 0)
        return -1;

    int ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_shutdown(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SHUTDOWN,
                                     NULL, &msg) != 0)
        return -1;

    char buf[128] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_reboot(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_REBOOT,
                                     NULL, &msg) != 0)
        return -1;

    char buf[128] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_start_installer(int fd)
{
    return playos_trusted_start_installer_target(fd, NULL, NULL);
}

/* S14-T10: the shell's installer front-end picks the target disk and passes it
 * here, so init can start the destructive phase without the installer asking
 * the user a second time. A NULL/empty target keeps the old behaviour: the
 * installer shows its own disk picker. */
int
playos_trusted_start_installer_target(int fd, const char *target_disk,
                                      const char *payload_device)
{
    (void)fd;

    char extra[256];
    extra[0] = '\0';
    if (target_disk && target_disk[0])
        snprintf(extra, sizeof(extra), "\"target_disk\":\"%s\"", target_disk);
    if (payload_device && payload_device[0]) {
        size_t used = strlen(extra);
        snprintf(extra + used, sizeof(extra) - used,
                 "%s\"payload_device\":\"%s\"", used ? "," : "", payload_device);
    }

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_START_INSTALLER,
                                     extra[0] ? extra : NULL, &msg) != 0)
        return -1;

    /* Synchronous since S14.5-T4: the shell must not switch to a progress screen
     * unless the worker is actually running. */
    char body[256] = {0};
    return send_and_recv(&msg, body, sizeof(body));
}

static const char *
perf_profile_wire_name(int profile)
{
    switch (profile) {
    case 1:  return "power_save";
    case 2:  return "performance";
    case 0:
    default: return "balanced";
    }
}

int
playos_trusted_set_perf_profile(int fd, int profile)
{
    (void)fd;

    if (profile < 0 || profile > 2)
        return -1;

    char extra[128];
    int n = snprintf(extra, sizeof(extra), "\"profile\":\"%s\"",
                     perf_profile_wire_name(profile));
    if (n < 0 || (size_t)n >= sizeof(extra))
        return -1;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SET_PERF_PROFILE,
                                     extra, &msg) != 0)
        return -1;

    char buf[256] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);

    if (ret == 0 && strstr(buf, "\"accepted\":false") != NULL)
        ret = -1;
    return ret;
}

static void
extract_reason(const char *buf, char *reason, size_t reason_sz)
{
    const char *p, *start, *end;
    size_t len;

    if (!buf || !reason || reason_sz == 0)
        return;
    reason[0] = '\0';
    p = strstr(buf, "\"reason\"");
    if (!p)
        return;
    p = strchr(p + 8, ':');
    if (!p)
        return;
    start = strchr(p, '"');
    if (!start)
        return;
    start++;
    end = strchr(start, '"');
    if (!end)
        return;
    len = (size_t)(end - start);
    if (len >= reason_sz)
        len = reason_sz - 1;
    memcpy(reason, start, len);
    reason[len] = '\0';
}

int
playos_trusted_set_hardware_policy(int fd, const char *field,
                                   const char *value, char *reason,
                                   size_t reason_sz)
{
    char extra[192];
    int n;

    (void)fd;
    if (reason && reason_sz)
        reason[0] = '\0';
    if (!field || !value || !value[0])
        return -1;

    if (strcmp(field, "battery_limit") == 0 ||
        strcmp(field, "panel_overdrive") == 0) {
        char *end = NULL;
        long v;

        errno = 0;
        v = strtol(value, &end, 10);
        if (errno != 0 || end == value || *end != '\0')
            return -1;
        n = snprintf(extra, sizeof(extra), "\"%s\":%ld", field, v);
    } else if (strcmp(field, "tdp_preset") == 0) {
        if (strchr(value, '"') || strchr(value, '\\'))
            return -1;
        n = snprintf(extra, sizeof(extra), "\"%s\":\"%s\"", field,
                     value);
    } else {
        return -1;
    }
    if (n <= 0 || (size_t)n >= sizeof(extra))
        return -1;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SET_HARDWARE_POLICY,
                                     extra, &msg) != 0)
        return -1;

    char buf[512] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    if (ret != 0)
        return -1;
    if (strstr(buf, "\"accepted\":true") != NULL)
        return 0;
    extract_reason(buf, reason, reason_sz);
    if (reason && reason_sz && !reason[0])
        snprintf(reason, reason_sz, "rejected");
    return -1;
}

/* ── Developer companion (Sprint 114) ─────────────────────────────── */

static int
dev_command(const char *type, const char *extra, char *reason,
            size_t reason_sz)
{
    struct playos_ipc_message msg;
    char buf[512] = {0};
    int ret;

    if (reason && reason_sz)
        reason[0] = '\0';
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION, type,
                                     extra, &msg) != 0)
        return -1;
    ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    if (ret != 0)
        return -1;
    if (strstr(buf, "\"accepted\":true") != NULL)
        return 0;
    extract_reason(buf, reason, reason_sz);
    if (reason && reason_sz && !reason[0])
        snprintf(reason, reason_sz, "failed");
    return -1;
}

int
playos_trusted_dev_status(int fd, char *json_buf, size_t bufsz)
{
    struct playos_ipc_message msg;
    int ret;

    (void)fd;
    if (json_buf && bufsz)
        json_buf[0] = '\0';
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_DEV_STATUS, NULL,
                                     &msg) != 0)
        return -1;
    ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret == 0 ? 0 : -1;
}

int
playos_trusted_dev_set_ssh(int fd, int enabled, char *reason,
                           size_t reason_sz)
{
    (void)fd;
    return dev_command(PLAYOS_IPC_TYPE_DEV_SET_SSH,
                       enabled ? "\"enabled\":true" : "\"enabled\":false",
                       reason, reason_sz);
}

int
playos_trusted_dev_restart_ssh(int fd, char *reason, size_t reason_sz)
{
    (void)fd;
    return dev_command(PLAYOS_IPC_TYPE_DEV_RESTART_SSH, NULL, reason,
                       reason_sz);
}

int
playos_trusted_dev_set_devd(int fd, int enabled, char *reason,
                            size_t reason_sz)
{
    (void)fd;
    return dev_command(PLAYOS_IPC_TYPE_DEV_SET_DEVD,
                       enabled ? "\"enabled\":true" : "\"enabled\":false",
                       reason, reason_sz);
}

int
playos_trusted_dev_restart_devd(int fd, char *reason, size_t reason_sz)
{
    (void)fd;
    return dev_command(PLAYOS_IPC_TYPE_DEV_RESTART_DEVD, NULL, reason,
                       reason_sz);
}

int
playos_trusted_restart_network(int fd, char *reason, size_t reason_sz)
{
    (void)fd;
    return dev_command(PLAYOS_IPC_TYPE_NETWORK_RESTART, NULL, reason,
                       reason_sz);
}

/* ── Bluetooth (Sprint 99, ADR-0025) ─────────────────────────────── */

static int
bt_command(const char *type, const char *extra, char *reason,
           size_t reason_sz)
{
    struct playos_ipc_message msg;
    char buf[512] = {0};
    int ret;

    if (reason && reason_sz)
        reason[0] = '\0';
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION, type,
                                     extra, &msg) != 0)
        return -1;
    ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    if (ret != 0)
        return -1;
    if (strstr(buf, "\"accepted\":true") != NULL)
        return 0;
    extract_reason(buf, reason, reason_sz);
    if (reason && reason_sz && !reason[0])
        snprintf(reason, reason_sz, "%s", "failed");
    return -1;
}

static int
bt_address_command(const char *type, const char *address, char *reason,
                   size_t reason_sz)
{
    char extra[96];

    if (!address || !address[0] || strlen(address) >= 32 ||
        strchr(address, '"') || strchr(address, '\\'))
        return -1;
    snprintf(extra, sizeof(extra), "\"address\":\"%s\"", address);
    return bt_command(type, extra, reason, reason_sz);
}

int
playos_trusted_bt_status(int fd, char *json_buf, size_t bufsz)
{
    struct playos_ipc_message msg;
    int ret;

    (void)fd;
    if (json_buf && bufsz)
        json_buf[0] = '\0';
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_BT_STATUS, NULL,
                                     &msg) != 0)
        return -1;
    ret = send_and_recv(&msg, json_buf, bufsz);
    playos_ipc_message_free(&msg);
    return ret == 0 ? 0 : -1;
}

int
playos_trusted_bt_set_powered(int fd, int enabled, char *reason,
                              size_t reason_sz)
{
    (void)fd;
    return bt_command(PLAYOS_IPC_TYPE_BT_SET_POWERED,
                      enabled ? "\"enabled\":true" : "\"enabled\":false",
                      reason, reason_sz);
}

int
playos_trusted_bt_start_discovery(int fd, int seconds, char *reason,
                                  size_t reason_sz)
{
    char extra[48];

    (void)fd;
    if (seconds < 10 || seconds > 30) {
        if (reason && reason_sz)
            snprintf(reason, reason_sz, "%s", "invalid");
        return -1;
    }
    snprintf(extra, sizeof(extra), "\"seconds\":%d", seconds);
    return bt_command(PLAYOS_IPC_TYPE_BT_START_DISCOVERY, extra, reason,
                      reason_sz);
}

int
playos_trusted_bt_stop_discovery(int fd, char *reason, size_t reason_sz)
{
    (void)fd;
    return bt_command(PLAYOS_IPC_TYPE_BT_STOP_DISCOVERY, NULL, reason,
                      reason_sz);
}

int
playos_trusted_bt_pair(int fd, const char *address, char *reason,
                       size_t reason_sz)
{
    (void)fd;
    return bt_address_command(PLAYOS_IPC_TYPE_BT_PAIR, address, reason,
                              reason_sz);
}

int
playos_trusted_bt_connect(int fd, const char *address, char *reason,
                          size_t reason_sz)
{
    (void)fd;
    return bt_address_command(PLAYOS_IPC_TYPE_BT_CONNECT, address, reason,
                              reason_sz);
}

int
playos_trusted_bt_disconnect(int fd, const char *address, char *reason,
                             size_t reason_sz)
{
    (void)fd;
    return bt_address_command(PLAYOS_IPC_TYPE_BT_DISCONNECT, address, reason,
                              reason_sz);
}

int
playos_trusted_bt_forget(int fd, const char *address, char *reason,
                         size_t reason_sz)
{
    (void)fd;
    return bt_address_command(PLAYOS_IPC_TYPE_BT_FORGET, address, reason,
                              reason_sz);
}

int
playos_trusted_suspend(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SUSPEND,
                                     NULL, &msg) != 0)
        return -1;

    /* Suspend is fire-and-forget: playos-init sends no response (it blocks
     * writing to /sys/power/state). Send and close without waiting. */
    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_show_overlay(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_SHOW_OVERLAY,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_hide_overlay(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_HIDE_OVERLAY,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_rollback_slot(int fd)
{
    (void)fd;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_ROLLBACK_SLOT,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_factory_reset(int fd, int erase_games, int erase_saves,
                             int erase_cache, int erase_config, int erase_logs)
{
    (void)fd;

    char extra[256];
    int n = snprintf(extra, sizeof(extra),
                     "\"erase_games\":%d,\"erase_saves\":%d,"
                     "\"erase_cache\":%d,\"erase_config\":%d,"
                     "\"erase_logs\":%d",
                     erase_games ? 1 : 0,
                     erase_saves ? 1 : 0,
                     erase_cache ? 1 : 0,
                     erase_config ? 1 : 0,
                     erase_logs ? 1 : 0);
    if (n < 0 || (size_t)n >= sizeof(extra))
        return -1;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_FACTORY_RESET,
                                     extra, &msg) != 0)
        return -1;

    char buf[512] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);

    if (ret != 0)
        return -1;

    /* send_and_recv already rejects generic Error; FactoryResetError can
     * also arrive as a non-Error type with a "reason" (game_running). */
    if (strstr(buf, "FactoryResetError") != NULL ||
        strstr(buf, "\"reason\":\"game_running\"") != NULL) {
        fprintf(stderr, "[E] trusted_control: FactoryReset denied: %s\n", buf);
        return -1;
    }

    return 0;
}

int
playos_trusted_check_update(int fd, const char *url)
{
    (void)fd;

    char fields[600];
    struct playos_ipc_message msg;

    /* An empty URL asks init for its configured/default manifest. */
    fields[0] = '\0';
    if (url && url[0]) {
        int n = snprintf(fields, sizeof(fields), "\"url\":\"%s\"", url);

        if (n < 0 || (size_t)n >= sizeof(fields))
            return -1;
    }

    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_CHECK_FOR_UPDATE,
                                     fields[0] ? fields : NULL, &msg) != 0)
        return -1;

    /* Results arrive asynchronously on the shell listener. */
    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_start_download(int fd, const char *version)
{
    (void)fd;

    char fields[96];
    struct playos_ipc_message msg;

    if (version && version[0])
        snprintf(fields, sizeof(fields), "\"version\":\"%s\"", version);
    else
        fields[0] = '\0';

    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_START_DOWNLOAD,
                                     fields[0] ? fields : NULL, &msg) != 0)
        return -1;

    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

static int
send_update_control(const char *type)
{
    struct playos_ipc_message msg;

    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION, type,
                                     NULL, &msg) != 0)
        return -1;

    int ret = send_only(&msg);
    playos_ipc_message_free(&msg);
    return ret;
}

int
playos_trusted_pause_download(int fd)
{
    (void)fd;
    return send_update_control(PLAYOS_IPC_TYPE_PAUSE_DOWNLOAD);
}

int
playos_trusted_stop_download(int fd)
{
    (void)fd;
    return send_update_control(PLAYOS_IPC_TYPE_STOP_DOWNLOAD);
}

/* Copy the "reason" field of an error body; empty when absent. */
static void
copy_reason(const char *json, char *out, size_t outlen)
{
    const char *p;
    const char *end;
    size_t len;

    if (out == NULL || outlen == 0)
        return;
    out[0] = '\0';
    if (json == NULL)
        return;
    p = strstr(json, "\"reason\":\"");
    if (p == NULL)
        return;
    p += strlen("\"reason\":\"");
    end = strchr(p, '"');
    if (end == NULL)
        return;
    len = (size_t)(end - p);
    if (len >= outlen)
        len = outlen - 1;
    memcpy(out, p, len);
    out[len] = '\0';
}

int
playos_trusted_apply_update_ex(const char *path, char *reason, size_t reasonlen)
{
    if (reason != NULL && reasonlen > 0)
        reason[0] = '\0';
    if (path == NULL)
        return -1;

    char extra[512];
    int n = snprintf(extra, sizeof(extra), "\"path\":\"%s\"", path);
    if (n < 0 || (size_t)n >= sizeof(extra))
        return -1;

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     "ApplyUpdate",
                                     extra, &msg) != 0)
        return -1;

    /* send_and_recv copies the body into buf before rejecting an error type,
     * so the "reason" survives for the caller. */
    char buf[512] = {0};
    int ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);

    if (ret != 0) {
        copy_reason(buf, reason, reasonlen);
        return -1;
    }

    /* A valid acceptance must be ApplyUpdateAck with accepted:true. */
    if (strstr(buf, "\"type\":\"ApplyUpdateAck\"") == NULL ||
        strstr(buf, "\"accepted\":true") == NULL) {
        fprintf(stderr, "[E] trusted_control: ApplyUpdate not accepted: %s\n", buf);
        copy_reason(buf, reason, reasonlen);
        return -1;
    }

    return 0;
}

int
playos_trusted_apply_update(const char *path)
{
    return playos_trusted_apply_update_ex(path, NULL, 0);
}

/* S14.5-T2: ask init to validate the target and release its mounts before the
 * shell commits to a progress screen. The reply is the same simple ack shape the
 * other control calls use; on failure init answers PrepareInstallError. */
int
playos_trusted_prepare_install(int fd, const char *target_disk,
                               char *err, size_t errlen)
{
    (void)fd;

    char extra[128];
    extra[0] = '\0';
    if (target_disk && target_disk[0])
        snprintf(extra, sizeof(extra), "\"target_disk\":\"%s\"", target_disk);

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_PREPARE_INSTALL,
                                     extra[0] ? extra : NULL, &msg) != 0)
        return -1;

    /* Synchronous on purpose: the shell must know whether the target is
     * installable *before* it commits to a progress screen. */
    char body[256] = {0};
    int rc = send_and_recv(&msg, body, sizeof(body));
    if (rc != 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s", body[0] ? body : "prepare failed");
        return -1;
    }

    /* send_and_recv() treats the generic Error type as failure; our reply is a
     * specific type, so check it here. */
    if (strstr(body, PLAYOS_IPC_TYPE_PREPARE_INSTALL_ERROR) != NULL) {
        if (err && errlen)
            snprintf(err, errlen, "target rejected");
        return -1;
    }
    return 0;
}

/* S14.5-T3: the screen-less install worker reports its progress and outcome to
 * init, which relays them to the registered shell listener. `fields` becomes the
 * message's payload; init re-adds v/type when it forwards. */
static int
install_event(const char *type, const char *fields)
{
    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION, type,
                                     (fields && fields[0]) ? fields : NULL,
                                     &msg) != 0)
        return -1;
    return send_only(&msg);
}

int
playos_trusted_install_progress(int fd, int step, int percent, const char *step_name)
{
    (void)fd;

    char fields[256];
    snprintf(fields, sizeof(fields),
             "\"step\":%d,\"percent\":%d,\"step_name\":\"%s\"",
             step, percent, step_name ? step_name : "");
    return install_event(PLAYOS_IPC_TYPE_INSTALL_PROGRESS, fields);
}

int
playos_trusted_install_complete(int fd)
{
    (void)fd;
    return install_event(PLAYOS_IPC_TYPE_INSTALL_COMPLETE,
                         "\"reboot_required\":true");
}

int
playos_trusted_install_error(int fd, int step, const char *reason)
{
    (void)fd;

    char fields[512];
    snprintf(fields, sizeof(fields), "\"step\":%d,\"reason\":\"%s\"",
             step, reason ? reason : "unknown");
    return install_event(PLAYOS_IPC_TYPE_INSTALL_ERROR, fields);
}

/* S14.5-T4: like playos_trusted_shell_poll() but also hands back the event's
 * payload, so the shell can read an install step's number, name and percent
 * instead of only learning that something happened. */
int
playos_trusted_shell_poll_json(int fd, char *type_buf, size_t type_bufsz,
                               char *json_buf, size_t json_bufsz)
{
    if (fd < 0)
        return 0;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));

    int n = playos_ipc_client_recv(fd, &msg, FRAME_BUF_SIZE);
    if (n == 0)
        return -1;
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -1;
    }

    if (type_buf && type_bufsz > 0 && msg.type)
        snprintf(type_buf, type_bufsz, "%s", msg.type);
    if (json_buf && json_bufsz > 0 && msg.json_raw)
        snprintf(json_buf, json_bufsz, "%s", msg.json_raw);
    return 1;
}

/* ── Local user profiles (Sprint 21) ─────────────────────────────────── */

static int
json_escape_str(const char *in, char *out, size_t outsz)
{
    size_t o = 0;

    if (!in || !out || outsz == 0)
        return -1;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        const char *esc = NULL;
        char tmp[8];
        if (*p == '"')
            esc = "\\\"";
        else if (*p == '\\')
            esc = "\\\\";
        else if (*p == '\n')
            esc = "\\n";
        else if (*p == '\r')
            esc = "\\r";
        else if (*p == '\t')
            esc = "\\t";
        else if (*p < 0x20) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
            esc = tmp;
        }
        if (esc) {
            size_t n = strlen(esc);
            if (o + n >= outsz)
                return -1;
            memcpy(out + o, esc, n);
            o += n;
        } else {
            if (o + 1 >= outsz)
                return -1;
            out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
    return (int)o;
}

static int
profile_request(const char *type, const char *fields, char *json_buf,
                size_t bufsz)
{
    struct playos_ipc_message msg;
    char tmp[4096];
    char *out;
    int ret;

    if (json_buf && bufsz > 0)
        json_buf[0] = '\0';
    out = (json_buf && bufsz > 0) ? json_buf : tmp;
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION, type,
                                     (fields && fields[0]) ? fields : NULL,
                                     &msg) != 0)
        return -1;
    ret = send_and_recv(&msg, out, (json_buf && bufsz > 0) ? bufsz
                                                            : sizeof(tmp));
    playos_ipc_message_free(&msg);
    if (ret != 0)
        return -1;
    if (strstr(out, "\"type\":\"ProfileError\"") != NULL ||
        strstr(out, "\"type\":\"Error\"") != NULL)
        return -1;
    return 0;
}

int
playos_trusted_list_profiles(int fd, char *json_buf, size_t bufsz)
{
    (void)fd;
    return profile_request(PLAYOS_IPC_TYPE_LIST_PROFILES, NULL, json_buf,
                           bufsz);
}

int
playos_trusted_create_profile(int fd, const char *name, const char *color,
                              char *json_buf, size_t bufsz)
{
    char ename[256], ecolor[64], fields[512];
    int n;

    (void)fd;
    if (!name || !color || json_escape_str(name, ename, sizeof(ename)) < 0 ||
        json_escape_str(color, ecolor, sizeof(ecolor)) < 0)
        return -1;
    n = snprintf(fields, sizeof(fields),
                 "\"name\":\"%s\",\"color\":\"%s\"", ename, ecolor);
    if (n < 0 || (size_t)n >= sizeof(fields))
        return -1;
    return profile_request(PLAYOS_IPC_TYPE_CREATE_PROFILE, fields, json_buf,
                           bufsz);
}

int
playos_trusted_update_profile(int fd, const char *id, const char *name,
                              const char *color, char *json_buf, size_t bufsz)
{
    char eid[128], ename[256], ecolor[64], fields[640];
    int n;

    (void)fd;
    if (!id || !name || !color ||
        json_escape_str(id, eid, sizeof(eid)) < 0 ||
        json_escape_str(name, ename, sizeof(ename)) < 0 ||
        json_escape_str(color, ecolor, sizeof(ecolor)) < 0)
        return -1;
    n = snprintf(fields, sizeof(fields),
                 "\"id\":\"%s\",\"name\":\"%s\",\"color\":\"%s\"",
                 eid, ename, ecolor);
    if (n < 0 || (size_t)n >= sizeof(fields))
        return -1;
    return profile_request(PLAYOS_IPC_TYPE_UPDATE_PROFILE, fields, json_buf,
                           bufsz);
}

int
playos_trusted_delete_profile(int fd, const char *id, int delete_data,
                              char *json_buf, size_t bufsz)
{
    char eid[128], fields[256];
    int n;

    (void)fd;
    if (!id || json_escape_str(id, eid, sizeof(eid)) < 0)
        return -1;
    n = snprintf(fields, sizeof(fields),
                 "\"id\":\"%s\",\"delete_data\":%s", eid,
                 delete_data ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof(fields))
        return -1;
    return profile_request(PLAYOS_IPC_TYPE_DELETE_PROFILE, fields, json_buf,
                           bufsz);
}

int
playos_trusted_set_active_profile(int fd, const char *id, char *json_buf,
                                  size_t bufsz)
{
    char eid[128], fields[256];
    int n;

    (void)fd;
    if (!id || json_escape_str(id, eid, sizeof(eid)) < 0)
        return -1;
    n = snprintf(fields, sizeof(fields), "\"id\":\"%s\"", eid);
    if (n < 0 || (size_t)n >= sizeof(fields))
        return -1;
    return profile_request(PLAYOS_IPC_TYPE_SET_ACTIVE_PROFILE, fields,
                           json_buf, bufsz);
}

/* ── Removable storage (Sprint 140) ───────────────────────────────── */

int
playos_trusted_eject_removable(int fd, char *reason, size_t reason_sz)
{
    struct playos_ipc_message msg;
    char buf[256] = {0};
    int ret;

    (void)fd;
    if (reason && reason_sz)
        reason[0] = '\0';
    memset(&msg, 0, sizeof(msg));
    if (playos_ipc_message_from_type(PLAYOS_IPC_PROTOCOL_VERSION,
                                     PLAYOS_IPC_TYPE_EJECT_REMOVABLE, NULL,
                                     &msg) != 0)
        return -1;

    ret = send_and_recv(&msg, buf, sizeof(buf));
    playos_ipc_message_free(&msg);
    if (ret != 0)
        return -1;
    if (strstr(buf, "\"accepted\":true") != NULL)
        return 0;
    extract_reason(buf, reason, reason_sz);
    if (reason && reason_sz && !reason[0])
        snprintf(reason, reason_sz, "failed");
    return -1;
}
