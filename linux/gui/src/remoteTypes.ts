// SPDX-License-Identifier: GPL-3.0-or-later

// What the Remote tab and the Tauri backend agree on. The same as in the Windows app.

export type RemoteKind = "server" | "pc";
export type RemoteAccess = "view" | "control";

export type RemoteErrorCode =
  | "ssh_missing"
  | "host_key_unknown"
  | "host_key_changed"
  | "auth_failed"
  | "unreachable"
  | "not_installed"
  | "outdated"
  | "not_running"
  | "no_permission"
  | "not_paired"
  | "other";

export interface RemoteError {
  code: RemoteErrorCode;
  message: string;
}

export interface RemoteHello {
  version: string;
  os: "linux" | "windows";
  name: string;
  can_control: boolean;
}

export type RemoteState =
  | { state: "disconnected" }
  | { state: "connecting" }
  | { state: "connected"; hello: RemoteHello }
  | { state: "error"; error: RemoteError };

/** SSH details of a Linux server. */
export interface ServerInput {
  name: string;
  host: string;
  /** Empty means the default from the user's SSH settings. */
  user: string;
  port: number | null;
  identity_file: string | null;
  /** Ask the server for view-only access. */
  view_only: boolean;
}

export interface RemoteDevice {
  id: string;
  kind: RemoteKind;
  name: string;
  /** Shown under the name: `user@host`, or the PC's own name. */
  address: string;
  added_at: number;
  server: ServerInput | null;
  status: RemoteState;
}

export interface HostKey {
  key_type: string;
  /** `SHA256:...`, the same text `ssh-keygen -lf` prints. */
  fingerprint: string;
}

export interface FoundPc {
  endpoint_id: string;
  name: string;
}

export interface RemoteController {
  id: string;
  name: string;
  access: RemoteAccess;
  paired_at: number;
  last_seen: number | null;
  connected: boolean;
}

/** Whether this PC can be seen or controlled by others. */
export interface HostStatus {
  enabled: boolean;
  name: string;
  /** A problem, or what an active firewall needs. */
  error: string | null;
  /** A paired PC asks to manage this one. */
  lock_request: { id: string; name: string } | null;
  pairing: { code: string; expires_at: number } | null;
  /** Someone typed the right code and is waiting for an answer. */
  request: { id: string; name: string } | null;
  controllers: RemoteController[];
}

/** The lock of a PC. While it is on and not open, only its manager can change blocks, limits and settings. */
export interface LockStatus {
  /** False for the portable app. */
  available: boolean;
  locked: boolean;
  /** Set while the lock is on but open. */
  open_until: number | null;
  /** The PC that manages the locked one. */
  owner: { id: string; name: string } | null;
  has_passcode: boolean;
  /** Set while no passcode is accepted after too many wrong ones. */
  wait_until: number | null;
  /** The user of that PC is an administrator, who can always remove the lock. */
  admin_account: boolean;
}

export interface RemoteLockStatus extends LockStatus {
  /** This PC is the manager. */
  mine: boolean;
}

// Commands (invoke):
//   remote_list() -> RemoteDevice[]
//   remote_add_server({ input: ServerInput }) -> RemoteDevice
//   remote_update_server({ id, input: ServerInput }) -> RemoteDevice
//   remote_rename({ id, name }) -> RemoteDevice
//   remote_remove({ id }) -> void
//   remote_connect({ id }) -> void            progress arrives as "nettle:remote-state"
//   remote_disconnect({ id }) -> void
//   remote_request({ id, request }) -> unknown  rejects with a RemoteError object
//   remote_icon({ id, app }) -> { png: string | null }  saved on this PC after the first time
//   remote_host_keys({ id }) -> HostKey[]      reads the keys a server presents
//   remote_trust_host({ id, fingerprints: string[] }) -> void
//   remote_find_pcs() -> FoundPc[]             PCs on this network that allow remote control
//   remote_pair({ endpointId, name, code }) -> RemoteDevice   waits for the other user
//   remote_host_status() -> HostStatus
//   remote_host_enable({ enabled }) -> HostStatus
//   remote_host_start_pairing() -> HostStatus
//   remote_host_stop_pairing() -> HostStatus
//   remote_host_answer({ requestId, access: RemoteAccess | null }) -> HostStatus   null refuses
//   remote_host_set_access({ id, access }) -> HostStatus
//   remote_host_forget({ id }) -> HostStatus
//   remote_lock_status({ id }) -> RemoteLockStatus
//   remote_lock_request({ id }) -> void        the user there answers with lock_answer
//   remote_lock_passcode({ id, passcode: string | null }) -> void   null leaves only administrators
//   remote_lock_off({ id }) -> void
// The lock of this PC:
//   lock_status() -> LockStatus                available: false with an older service
//   lock_open({ passcode }) -> void
//   lock_close() -> void
//   lock_remove({ passcode }) -> void
//   lock_set_passcode({ new: string | null, old }) -> void
//   lock_as_admin({ action: on | off | open | passcode, passcode: string | null }) -> boolean   false if someone said no
//   lock_answer({ id, accept }) -> HostStatus
// Events (listen):
//   "nettle:remote-state"  { id: string; status: RemoteState }
//   "nettle:remote-host"   HostStatus
//   "nettle:lock-changed"  nothing
//   "nettle:locked"        "main"   a change was refused; the window asks for permission
//   "nettle:ask"           string | null   a notification about a new program was clicked: its path, or null for several

export interface RemoteStatusInfo {
  version: string;
  uptime_secs: number;
  today_bytes_down: number;
  today_bytes_up: number;
  down_bps: number;
  up_bps: number;
  blocked_apps: number;
  limited_apps: number;
}

export interface RemoteLive {
  ts: number;
  total_down_bps: number;
  total_up_bps: number;
  apps: Array<{ exe_path: string; name: string; down_bps: number; up_bps: number }>;
}

export interface RemoteApp {
  app_id: number;
  name: string;
  exe_path: string;
  today_bytes_down: number;
  today_bytes_up: number;
}

export interface RemoteUsage {
  from: number;
  apps: Array<{ name: string; exe_path: string; bytes_down: number; bytes_up: number }>;
  by_day: Array<{ day: number; bytes_down: number; bytes_up: number }>;
}

export interface RemoteConnection {
  app: string;
  proto: string;
  remote_addr: string;
  remote_port: number;
  domain: string | null;
  domain_source: string | null;
  country: string | null;
  organization: string | null;
  service: string | null;
  first_seen: number;
  last_seen: number;
  bytes_down: number;
  bytes_up: number;
}

export interface RemoteRule {
  app_name: string;
  exe_path: string;
  direction: "in" | "out";
  action: "block" | "allow";
  expires_at: number | null;
  enabled: boolean;
}

export interface RemoteLimit {
  app: string;
  exe_path: string;
  download_bps: number | null;
  upload_bps: number | null;
}
