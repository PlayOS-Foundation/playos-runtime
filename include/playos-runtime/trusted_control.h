/**
 * trusted_control.h — PlayOS Trusted Control IPC Client
 *
 * Wraps /run/playos/control.sock IPC for privileged operations.
 * Only linked by trusted system components (shell, overlay), never by games.
 *
 * The server uses SOCK_SEQPACKET and handles one request per connection.
 * Each function connects, sends, receives the response, and closes.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef PLAYOS_TRUSTED_CONTROL_H
#define PLAYOS_TRUSTED_CONTROL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Connection management ──────────────────────────────────────── */

/**
 * Connect to the playos-init control socket.
 *
 * @return  fd on success, -1 on error.
 */
int playos_trusted_connect(void);

/**
 * Close a trusted control connection.
 */
void playos_trusted_disconnect(int fd);

/* ── Persistent shell listener (Sprint 7) ────────────────────────── */

/* Async event types delivered to a registered shell listener. Values
 * match the wire "type" strings defined in the shared IPC header. */
#define PLAYOS_TRUSTED_EVENT_GAME_STARTED              "GameStarted"
#define PLAYOS_TRUSTED_EVENT_GAME_EXITED               "GameExited"
#define PLAYOS_TRUSTED_EVENT_GAME_CRASHED              "GameCrashed"
#define PLAYOS_TRUSTED_EVENT_COMPOSITOR_STATE_CHANGED  "CompositorStateChanged"
#define PLAYOS_TRUSTED_EVENT_THERMAL_STATE_CHANGED     "ThermalStateChanged"
#define PLAYOS_TRUSTED_EVENT_PERF_PROFILE_CHANGED      "PerfProfileChanged"
#define PLAYOS_TRUSTED_EVENT_UPDATE_PROGRESS           "UpdateProgress"
#define PLAYOS_TRUSTED_EVENT_UPDATE_COMPLETE           "UpdateComplete"
#define PLAYOS_TRUSTED_EVENT_UPDATE_CHECK_RESULT       "UpdateCheckResult"
#define PLAYOS_TRUSTED_EVENT_DOWNLOAD_COMPLETE         "DownloadComplete"
/* S14.5-T4: install events relayed by init from the screen-less worker. */
#define PLAYOS_TRUSTED_EVENT_INSTALL_PROGRESS          "InstallProgress"
#define PLAYOS_TRUSTED_EVENT_INSTALL_COMPLETE          "InstallComplete"
#define PLAYOS_TRUSTED_EVENT_INSTALL_ERROR             "InstallError"
#define PLAYOS_TRUSTED_EVENT_UPDATE_ERROR              "UpdateError"
/* S140: removable SD card state changed (same object as QueryStatus.removable) */
#define PLAYOS_TRUSTED_EVENT_REMOVABLE_STORAGE_CHANGED "RemovableStorageChanged"

/**
 * Register this process as the persistent shell event listener.
 *
 * Connects to /run/playos/control.sock, sends ShellReady, and KEEPS the
 * connection open. playos-init promotes this fd to its shell_listener_fd
 * and streams asynchronous GameStarted/GameExited/GameCrashed events to
 * it. There is no response to ShellReady — success is a live connection.
 *
 * @return  fd on success (caller owns it, poll with
 *          playos_trusted_shell_poll(), close with
 *          playos_trusted_disconnect()), or -1 on error.
 */
int playos_trusted_register_shell(void);

/**
 * Non-blocking poll of the shell listener fd for one async event.
 *
 * @param fd          Listener fd from playos_trusted_register_shell().
 * @param type_buf    Buffer to receive the event "type" string (optional).
 * @param type_bufsz  Size of type_buf.
 * @return            1 if an event was received (type copied to type_buf),
 *                    0 if no event is pending,
 *                    -1 on error or if the server closed the connection.
 */
int playos_trusted_shell_poll(int fd, char *type_buf, size_t type_bufsz);

/* S14.5-T4: as above, but also returns the event payload (json_buf), which is
 * what carries an install step's number, name and percent. */
int playos_trusted_shell_poll_json(int fd, char *type_buf, size_t type_bufsz,
                                   char *json_buf, size_t json_bufsz);

/* ── Operations ─────────────────────────────────────────────────── */

/**
 * Request game launch via IPC.
 *
 * Sends: {"v":1,"type":"LaunchGame","game_id":"<id>"}
 * Expects response: LaunchGameAck or LaunchGameError
 *
 * @param fd       Connected socket fd.
 * @param game_id  Game identifier to launch.
 * @return         0 on success (LaunchGameAck received), -1 on error.
 */
int playos_trusted_launch_game(int fd, const char *game_id);

/**
 * Request game termination via IPC.
 *
 * Sends: {"v":1,"type":"TerminateGame"}
 * Expects response: TerminateGameAck
 *
 * @param fd  Connected socket fd.
 * @return    0 on success, -1 on error.
 */
int playos_trusted_terminate_game(int fd);

/**
 * Query system status via IPC.
 *
 * Sends: {"v":1,"type":"QueryStatus"}
 * Expects: StatusReport JSON in status_buf.
 *
 * @param fd          Connected socket fd.
 * @param status_buf  Buffer to receive status JSON.
 * @param bufsz       Size of status_buf.
 * @return            0 on success, -1 on error.
 */
int playos_trusted_query_status(int fd, char *status_buf, size_t bufsz);

/* ── Networking (Sprint 16, T6) ──────────────────────────────────────────
 * Wi-Fi requests ride the same socket: init relays each one to the trusted
 * playos-net bridge and returns the bridge's JSON reply unchanged, so the
 * shell never talks to wpa_supplicant (or the bridge) directly.
 *
 * Each writes the reply body (JSON, as documented in runtime-ipc.md) into
 * json_buf and returns **0 on success, -1 on error** — the same convention as
 * playos_trusted_query_status(). The body is NUL-terminated; the return value
 * is NOT a length. A reply the daemon flagged as an error (e.g. an "Error"
 * type) also comes back as -1.
 */

/** {"v":1,"type":"ScanNetworks"} → ScanResults{networks[]} */
int playos_trusted_scan_networks(int fd, char *json_buf, size_t bufsz);

/** {"v":1,"type":"ConnectNetwork","ssid":…,"psk":…,"security":…}
 *  → ConnectNetworkAck | ConnectNetworkError{reason} */
int playos_trusted_connect_network(int fd, const char *ssid, const char *psk,
                                   const char *security,
                                   char *json_buf, size_t bufsz);

/** {"v":1,"type":"DisconnectNetwork"} → DisconnectNetworkAck */
int playos_trusted_disconnect_network(int fd, char *json_buf, size_t bufsz);

/** {"v":1,"type":"NetworkStatus"} → NetworkStatusReport{state,ssid,ip,…} */
int playos_trusted_network_status(int fd, char *json_buf, size_t bufsz);

/** {"v":1,"type":"ForgetNetwork","ssid":…} → ForgetNetworkAck | …Error
 *  Deletes the stored profile so the next connect asks for the key (S48). */
int playos_trusted_forget_network(int fd, const char *ssid, char *json_buf,
                                  size_t bufsz);

/* ── System time (Sprint 47, ADR-0017) ─────────────────────────────────
 * The device clock is owned by init: components ask it for the status or for
 * a sync and never run NTP themselves. All three reply with TimeStatusResult:
 * {"v":1,"synced":bool,"source":"ntp|firmware|floor|manual|none",
 *  "at":epoch,"offset_ms":int,"last_sync":epoch,"reason":string|null}
 * NTP is unauthenticated, so this never substitutes for signature checks. */

/** {"v":1,"type":"TimeStatus"} → TimeStatusResult */
int playos_trusted_time_status(int fd, char *json_buf, size_t bufsz);

/** {"v":1,"type":"SyncClock","force":0|1} → TimeStatusResult (after arming) */
int playos_trusted_sync_clock(int fd, int force, char *json_buf, size_t bufsz);

/** {"v":1,"type":"SetClock","epoch":<unix>} → TimeStatusResult
 *  Manual time is reported as source:"manual" and is not authoritative. */
int playos_trusted_set_clock(int fd, long long epoch, char *json_buf,
                             size_t bufsz);

/**
 * Request system shutdown via IPC.
 *
 * Sends: {"v":1,"type":"Shutdown"}
 *
 * @param fd  Connected socket fd.
 * @return    0 on success, -1 on error.
 */
int playos_trusted_shutdown(int fd);

/**
 * Request system reboot via IPC.
 *
 * Sends: {"v":1,"type":"Reboot"}
 *
 * @param fd  Connected socket fd.
 * @return    0 on success, -1 on error.
 */
int playos_trusted_reboot(int fd);

/**
 * Request the runtime installer handoff via IPC (Sprint 13.7).
 *
 * Sends: {"v":1,"type":"StartInstaller"}
 *
 * @param fd  Connected socket fd (pass -1 to open a fresh connection).
 * @return    0 on success, -1 on error.
 */
int playos_trusted_start_installer(int fd);

/**
 * Start the runtime installer for a specific target disk (S14-T10).
 *
 * The shell's installer front-end picks the disk; passing it here lets init
 * hand it to the installer child (PLAYOS_INSTALL_TARGET) so the destructive
 * phase begins immediately instead of asking the user again.
 *
 * @param fd           Connected socket fd (pass -1 to open a fresh connection).
 * @param target_disk  Block device path such as "/dev/nvme0n1", or NULL/"" to
 *                     let the installer show its own disk picker.
 * @return             0 on success, -1 on error.
 */
int playos_trusted_start_installer_target(int fd, const char *target_disk,
                                          const char *payload_device);

/* S14.5-T2: validate an install target and release its mounts before the shell
 * commits to a progress screen. Returns 0 when the request was sent. */
int playos_trusted_prepare_install(int fd, const char *target_disk,
                                   char *err, size_t errlen);

/* S14.5-T3: report install progress and outcome from the screen-less worker.
 * init relays these to the shell listener as InstallProgress / InstallComplete /
 * InstallError. */
int playos_trusted_install_progress(int fd, int step, int percent, const char *step_name);
int playos_trusted_install_complete(int fd);
int playos_trusted_install_error(int fd, int step, const char *reason);

/**
 * Request a performance profile change via IPC (Sprint 9).
 *
 * Sends: {"v":1,"type":"SetPerfProfile","profile":"<name>"}
 * Profile is 0=balanced, 1=power_save, 2=performance.
 *
 * @param fd       Connected socket fd.
 * @param profile  Desired profile (PlayOSPerfProfile enum value).
 * @return         0 if accepted, -1 if denied or on error.
 */
int playos_trusted_set_perf_profile(int fd, int profile);

/**
 * Request a hardware-policy change via IPC (Sprint 98).
 *
 * Sends exactly one field: {"v":1,"type":"SetHardwarePolicy","<field>":<value>}
 * with field "battery_limit" (number 60/80/100), "tdp_preset" (string
 * auto|low|balanced|performance) or "panel_overdrive" (number 0/1).
 *
 * @param fd         Connected socket fd (reserved; the client connects itself).
 * @param field      One of the three field names above.
 * @param value      String form of the value ("80", "low", "1", ...).
 * @param reason     Optional buffer for the rejection reason
 *                   (unsupported|invalid|write_failed|thermal_denied).
 * @param reason_sz  Size of reason.
 * @return           0 when init replied accepted:true, -1 otherwise.
 */
int playos_trusted_set_hardware_policy(int fd, const char *field,
                                       const char *value, char *reason,
                                       size_t reason_sz);

/**
 * Safely eject the removable SD card via IPC (Sprint 140).
 *
 * Sends: {"v":1,"type":"EjectRemovable"}
 * Reply: {"type":"EjectRemovable","accepted":true} or
 *        {"type":"EjectRemovable","accepted":false,"reason":"..."}.
 *
 * @param fd         Connected socket fd (reserved; the client connects itself).
 * @param reason     Optional buffer for the rejection reason
 *                   (no_card | busy | failed).
 * @param reason_sz  Size of reason.
 * @return           0 when init unmounted the card, -1 otherwise.
 */
int playos_trusted_eject_removable(int fd, char *reason, size_t reason_sz);

/* ── Developer companion (Sprint 114, dev images only) ───────────────────
 * Synchronous on the control connection. `DevStatus` copies DevStatusReport
 * JSON into json_buf and returns 0; set/restart calls return 0 when init
 * replies accepted:true, else -1 with `reason` (unsupported, invalid,
 * ssh_disabled, devd_disabled, failed). Production init answers unsupported.
 */
int playos_trusted_dev_status(int fd, char *json_buf, size_t bufsz);
int playos_trusted_dev_set_ssh(int fd, int enabled, char *reason,
                               size_t reason_sz);
int playos_trusted_dev_restart_ssh(int fd, char *reason, size_t reason_sz);
int playos_trusted_dev_set_devd(int fd, int enabled, char *reason,
                                size_t reason_sz);
int playos_trusted_dev_restart_devd(int fd, char *reason, size_t reason_sz);

/* S114: full supervised Wi-Fi/network stack restart from the Network screen.
 * Sends NetworkRestart → accepted/rejected; exposed on production too. */
int playos_trusted_restart_network(int fd, char *reason, size_t reason_sz);

/* ── Bluetooth (Sprint 99, ADR-0025) ─────────────────────────────────────
 * Synchronous on the control connection; init relays to the playos-bt bridge.
 * BtStatus copies the BtStatusReport JSON into json_buf (0 on success).
 * Command wrappers return 0 when the bridge replies accepted:true, else -1
 * with `reason` (unsupported, invalid, not_ready, rfkill_blocked, busy,
 * not_found, auth_failed, passkey_unsupported, pair_failed, connect_failed,
 * forget_failed, or no_bridge while the stack is not running). */
int playos_trusted_bt_status(int fd, char *json_buf, size_t bufsz);
int playos_trusted_bt_set_powered(int fd, int enabled, char *reason,
                                  size_t reason_sz);
int playos_trusted_bt_start_discovery(int fd, int seconds, char *reason,
                                      size_t reason_sz);
int playos_trusted_bt_stop_discovery(int fd, char *reason, size_t reason_sz);
int playos_trusted_bt_pair(int fd, const char *address, char *reason,
                           size_t reason_sz);
int playos_trusted_bt_connect(int fd, const char *address, char *reason,
                              size_t reason_sz);
int playos_trusted_bt_disconnect(int fd, const char *address, char *reason,
                                 size_t reason_sz);
int playos_trusted_bt_forget(int fd, const char *address, char *reason,
                             size_t reason_sz);

/**
 * Request system suspend (S3) via IPC (Sprint 9).
 *
 * Sends: {"v":1,"type":"Suspend"}
 * playos-init delivers SUSPEND to the active game, writes "mem" to
 * /sys/power/state, and delivers RESUME after wake.
 *
 * @param fd  Connected socket fd.
 * @return    0 on success, -1 on error.
 */
int playos_trusted_suspend(int fd);

/**
 * Show the system overlay (pause menu) over the running game (Sprint 14).
 *
 * Fire-and-forget: shell -> init -> compositor (ShowOverlay).
 *
 * @param fd  Connected socket fd (ignored; opens its own per operation).
 * @return    0 on success, -1 on error.
 */
int playos_trusted_show_overlay(int fd);

/**
 * Hide the system overlay (resume the game) (Sprint 14).
 *
 * Fire-and-forget: shell -> init -> compositor (HideOverlay).
 *
 * @param fd  Connected socket fd (ignored; opens its own per operation).
 * @return    0 on success, -1 on error.
 */
int playos_trusted_hide_overlay(int fd);

/**
 * Roll back to the other A/B system slot and reboot (Sprint 14 recovery menu).
 *
 * Fire-and-forget: shell -> init (RollbackSlot). init applies the full
 * rollback semantics to /EFI/playos/boot.json (mark the current slot bad,
 * the target slot pending, reset its boot count) and reboots; the shell must
 * never rewrite boot.json itself.
 *
 * @param fd  Connected socket fd (ignored; opens its own per operation).
 * @return    0 on success, -1 on error.
 */
int playos_trusted_rollback_slot(int fd);

/**
 * Request a factory reset via IPC (Sprint 10).
 *
 * Sends:
 *   {"v":1,"type":"FactoryReset",
 *    "erase_games":<0|1>,
 *    "erase_saves":<0|1>,
 *    "erase_cache":<0|1>,
 *    "erase_config":<0|1>,
 *    "erase_logs":<0|1>}
 *
 * playos-init refuses the request if a game is running (FactoryResetError,
 * reason "game_running"); otherwise it erases the requested trees and replies
 * FactoryResetComplete.
 *
 * @param fd           Connected socket fd.
 * @param erase_games  Erase /data/games if nonzero.
 * @param erase_saves  Erase /data/saves if nonzero.
 * @param erase_cache  Erase /data/cache if nonzero.
 * @param erase_config Erase /data/config if nonzero.
 * @param erase_logs   Erase /data/log if nonzero.
 * @return             0 on success, -1 on error (including a running game).
 */
int playos_trusted_factory_reset(int fd, int erase_games, int erase_saves,
                                 int erase_cache, int erase_config,
                                 int erase_logs);

/**
 * Request applying a system update bundle via IPC (Sprint 11).
 *
 * Sends: {"v":1,"type":"ApplyUpdate","path":"<path>"}
 * Expects response: ApplyUpdateAck {"accepted":true} on acceptance, or
 * ApplyUpdateError on rejection/error.
 *
 * @param path  Filesystem path to the .playosb update bundle.
 * @return      0 if playos-init accepted the update, -1 on error or
 *              rejection.
 */
int playos_trusted_apply_update(const char *path);

/**
 * As playos_trusted_apply_update(), but reports why init refused (Sprint 23).
 *
 * On failure the reason (for example "game_running", "invalid_bundle",
 * "insufficient_space", "internal") is copied to `reason` when it fits. The
 * string is always NUL-terminated when `reasonlen` is nonzero; an empty string
 * means no reason was sent.
 *
 * @param path       Filesystem path to the .playosb update bundle.
 * @param reason     Optional buffer for the rejection reason.
 * @param reasonlen  Size of `reason`.
 * @return           0 if accepted, -1 otherwise.
 */
int playos_trusted_apply_update_ex(const char *path, char *reason,
                                   size_t reasonlen);

/*
 * Ask init to check a release manifest (Sprint 23.3).
 *
 * Sends: {"v":1,"type":"CheckForUpdate","url":"<manifest URL>"} or, when
 * `url` is NULL/empty, a body with no URL: init then resolves the first line
 * of /data/config/update-url, else the channel's default release manifest.
 * Fire-and-forget: init answers later with UpdateCheckResult on the registered
 * shell listener (playos_trusted_poll_event), not on this connection.
 *
 * @param url   Signed playos-update.json URL, or NULL/"" for the default.
 * @return      0 if the request was sent, -1 on error.
 */
int playos_trusted_check_update(int fd, const char *url);

/*
 * Ask init to download the bundle described by the last verified manifest.
 *
 * Sends: {"v":1,"type":"StartDownload","version":"<version>"}
 * init stages exactly one bundle and reports UpdateProgress, then
 * DownloadComplete or UpdateError on the shell listener. `version` may be NULL
 * to use the manifest cached by the preceding check.
 *
 * @param version  Version string from UpdateCheckResult, or NULL.
 * @return         0 if the request was sent, -1 on error.
 */
int playos_trusted_start_download(int fd, const char *version);

/*
 * Pause or stop the active update download.
 *
 * PauseDownload keeps the partial file so a later
 * playos_trusted_start_download() with the cached version resumes it.
 * StopDownload discards the partial file and leaves no resumable transfer.
 * Both are fire-and-forget.
 */
int playos_trusted_pause_download(int fd);
int playos_trusted_stop_download(int fd);

/* ── Local user profiles (Sprint 21) ────────────────────────────────────
 * All five calls are synchronous on the same control connection and copy the
 * reply JSON into `json_buf` (NUL-terminated) when provided. They return 0 on
 * success (ProfilesReport/ProfileCreated/ProfileUpdated/ProfileDeleted/
 * ActiveProfileChanged) and -1 on any ProfileError or transport failure; the
 * error body with its "reason" is still copied into json_buf when it fits.
 *
 * {"v":1,"type":"ListProfiles"} → ProfilesReport
 * {"v":1,"type":"CreateProfile","name":…,"color":…} → ProfileCreated
 * {"v":1,"type":"UpdateProfile","id":…,"name":…,"color":…} → ProfileUpdated
 * {"v":1,"type":"DeleteProfile","id":…,"delete_data":bool} → ProfileDeleted
 * {"v":1,"type":"SetActiveProfile","id":…} → ActiveProfileChanged
 */
int playos_trusted_list_profiles(int fd, char *json_buf, size_t bufsz);
int playos_trusted_create_profile(int fd, const char *name, const char *color,
                                  char *json_buf, size_t bufsz);
int playos_trusted_update_profile(int fd, const char *id, const char *name,
                                  const char *color, char *json_buf,
                                  size_t bufsz);
int playos_trusted_delete_profile(int fd, const char *id, int delete_data,
                                  char *json_buf, size_t bufsz);
int playos_trusted_set_active_profile(int fd, const char *id, char *json_buf,
                                      size_t bufsz);

#ifdef __cplusplus
}
#endif

#endif /* PLAYOS_TRUSTED_CONTROL_H */
