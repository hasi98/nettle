// SPDX-License-Identifier: GPL-3.0-or-later

//! Names the service or container and the user behind traffic.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::time::{Duration, Instant, SystemTime};

use serde::de::DeserializeOwned;
use serde::Deserialize;

const ROOT: &str = "/sys/fs/cgroup";
/// Known control groups. Busy Kubernetes servers have a few thousand.
const MAX_GROUPS: usize = 16_384;
const MAX_CONTAINERS: usize = 4096;
/// At least this long between walks, and longer when they are slow, so that they never take more
/// than a few percent of one CPU.
const WALK_INTERVAL: Duration = Duration::from_millis(500);
const WALK_REST: u32 = 50;
/// How soon a renamed container shows its new name.
const RENAME_INTERVAL: Duration = Duration::from_secs(60);
/// How soon to look again for a container without a name.
const NAME_RETRY: Duration = Duration::from_secs(5);
const PASSWD_INTERVAL: Duration = Duration::from_secs(5);
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Id and path of the control group that `pid` is in. The id is what the kernel program reports.
pub fn cgroup_of(pid: u32) -> Option<(u64, String)> {
    let path = path_of(pid)?;
    let id = std::fs::metadata(format!("{ROOT}{path}")).ok()?.ino();
    Some((id, path))
}

pub(crate) fn path_of(pid: u32) -> Option<String> {
    let text = std::fs::read(format!("/proc/{pid}/cgroup")).ok()?;
    unified_path(&String::from_utf8_lossy(&text)).map(str::to_string)
}

fn unified_path(text: &str) -> Option<&str> {
    let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    // "/.." is outside the part of the tree this service can see.
    (path.starts_with('/') && !path.starts_with("/..")).then_some(path)
}

#[derive(Debug, PartialEq)]
enum Place<'a> {
    /// By id. The name has to be looked up.
    Container(&'a str),
    NamedContainer(&'a str),
    Other(String),
}

/// Containers can hold services and other containers. The outermost one is what this computer runs.
fn place(path: &str) -> Place<'_> {
    let mut parent = "";
    for part in path.split('/') {
        let lxc = part.strip_prefix("lxc.payload.").or_else(|| part.strip_prefix("lxc.monitor."));
        if let Some(name) = lxc.or((parent == "lxc" || parent == "lxc.payload").then_some(part)) {
            if !name.is_empty() {
                return Place::NamedContainer(name);
            }
        }
        // docker-ID.scope, libpod-ID.scope, cri-containerd-ID.scope, crio-ID.scope,
        // SLICE:cri-containerd:ID, or only the id.
        let id = part.strip_suffix(".scope").unwrap_or(part);
        let id = id.rsplit(['-', ':', '_']).next().unwrap_or(id);
        if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Place::Container(id);
        }
        parent = part;
    }
    if path == "/user.slice" || path.starts_with("/user.slice/") {
        return Place::Other("user session".into());
    }
    let is_unit = |part: &&str| {
        *part != "init.scope" && [".service", ".socket", ".mount", ".scope"].iter().any(|kind| part.ends_with(kind))
    };
    Place::Other(path.split('/').find(is_unit).map_or_else(|| "system".into(), unit_label))
}

/// systemd starts one unit for each connection of some services. Those belong together.
fn unit_label(unit: &str) -> String {
    let parts = unit.split_once('@').and_then(|(name, rest)| Some((name, rest.rsplit_once('.')?)));
    match parts {
        Some((name, (instance, kind))) if is_connection(instance) => format!("{name}@.{kind}"),
        _ => unit.to_string(),
    }
}

/// NUMBER-LOCAL:PORT-REMOTE:PORT, or NUMBER-PID-UID for Unix sockets.
fn is_connection(instance: &str) -> bool {
    let Some((number, rest)) = instance.split_once('-') else {
        return false;
    };
    let is_number = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    let is_unix = rest.contains('-') && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'_');
    is_number && (rest.contains(':') || is_unix)
}

fn read_limited(path: &str) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path).ok()?.take(MAX_FILE_BYTES).read_to_end(&mut data).ok()?;
    Some(data)
}

fn read_json<T: DeserializeOwned>(path: &str) -> Option<T> {
    serde_json::from_slice(&read_limited(path)?).ok()
}

/// `id` must be checked to be hexadecimal, because it becomes part of a path.
fn container_name(id: &str) -> Option<String> {
    docker_name(id).or_else(|| podman_name(id)).or_else(|| pod_name(id)).filter(|name| !name.is_empty())
}

fn docker_name(id: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Daemon {
        #[serde(rename = "data-root")]
        data_root: Option<String>,
    }
    // This file also holds environment variables. Only the name is kept.
    #[derive(Deserialize)]
    struct Container {
        #[serde(rename = "Name")]
        name: String,
    }
    let root = read_json::<Daemon>("/etc/docker/daemon.json").and_then(|d| d.data_root);
    let root = root.as_deref().unwrap_or("/var/lib/docker");
    let container: Container = read_json(&format!("{root}/containers/{id}/config.v2.json"))?;
    Some(container.name.trim_start_matches('/').to_string())
}

fn podman_name(id: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Container {
        id: String,
        #[serde(default)]
        names: Vec<String>,
    }
    // Containers that disappear on a restart are kept in the second file.
    ["containers.json", "volatile-containers.json"].iter().find_map(|file| {
        let all: Vec<Container> =
            read_json(&format!("/var/lib/containers/storage/overlay-containers/{file}"))?;
        all.into_iter().find(|c| c.id == id)?.names.into_iter().next()
    })
}

/// Kubernetes links the log of each container as POD_NAMESPACE_CONTAINER-ID.log.
fn pod_name(id: &str) -> Option<String> {
    let suffix = format!("-{id}.log");
    std::fs::read_dir("/var/log/containers").ok()?.flatten().find_map(|entry| {
        let name = entry.file_name();
        pod_label(name.to_str()?.strip_suffix(&suffix)?)
    })
}

fn pod_label(name: &str) -> Option<String> {
    let mut parts = name.split('_');
    let (pod, namespace) = (parts.next()?, parts.next()?);
    Some(format!("{namespace}/{pod}"))
}

/// Ids and paths of all control groups below `root`.
fn walk(root: &str, limit: usize) -> HashMap<u64, String> {
    let mut found = HashMap::new();
    let mut todo = vec![String::new()];
    while let Some(parent) = todo.pop() {
        // Groups can disappear at any moment.
        let Ok(entries) = std::fs::read_dir(format!("{root}{parent}")) else {
            continue;
        };
        for entry in entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            if found.len() >= limit {
                return found;
            }
            let path = format!("{parent}/{}", entry.file_name().to_string_lossy());
            found.insert(entry.ino(), path.clone());
            todo.push(path);
        }
    }
    found
}

fn parse_passwd(text: &str) -> HashMap<u32, String> {
    let mut users = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(uid)) = (fields.next(), fields.nth(1).and_then(|uid| uid.parse().ok())) else {
            continue;
        };
        // Like the system does, the first name wins when several share a number.
        if !name.is_empty() {
            users.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    users
}

struct Name {
    /// `None` when nothing names this container yet.
    name: Option<String>,
    checked: Instant,
}

#[derive(Default)]
pub struct Who {
    /// Control groups by id. Ids are not reused, so entries stay right after a group is gone.
    paths: HashMap<u64, String>,
    /// Ids that a walk did not find. The group is gone, so it never will be found.
    missing: HashSet<u64>,
    /// Unknown ids since the last walk.
    waiting: HashSet<u64>,
    next_walk: Option<Instant>,
    containers: HashMap<String, Name>,
    users: HashMap<u32, String>,
    users_checked: Option<Instant>,
    /// Inode, size and time of the user list when it was read.
    users_version: Option<(u64, u64, Option<SystemTime>)>,
}

impl Who {
    pub fn service(&mut self, cgroup: u64) -> String {
        self.find(cgroup);
        match self.paths.get(&cgroup).cloned() {
            Some(path) => self.service_at(&path),
            None => "system".into(),
        }
    }

    /// Like `service`, but asks the process first. That is cheaper than searching all groups, and
    /// works for a group that is gone before the next search.
    pub(crate) fn service_of(&mut self, cgroup: u64, pid: u32) -> String {
        if cgroup != 0 && !self.paths.contains_key(&cgroup) && !self.missing.contains(&cgroup) {
            if let Some((id, path)) = cgroup_of(pid) {
                self.make_room(1);
                self.paths.insert(id, path);
            }
        }
        self.service(cgroup)
    }

    pub fn service_at(&mut self, path: &str) -> String {
        match place(path) {
            Place::Container(id) => format!("container {}", self.container(id)),
            Place::NamedContainer(name) => format!("container {name}"),
            Place::Other(label) => label,
        }
    }

    /// The name, or the number when it has none.
    pub fn user(&mut self, uid: u32) -> String {
        if self.users_checked.is_none_or(|at| at.elapsed() >= PASSWD_INTERVAL) {
            self.users_checked = Some(Instant::now());
            self.read_users();
        }
        self.users.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
    }

    fn read_users(&mut self) {
        const PASSWD: &str = "/etc/passwd";
        let Ok(meta) = std::fs::metadata(PASSWD) else {
            return;
        };
        let version = Some((meta.ino(), meta.len(), meta.modified().ok()));
        if version == self.users_version {
            return;
        }
        if let Some(text) = read_limited(PASSWD) {
            self.users = parse_passwd(&String::from_utf8_lossy(&text));
            self.users_version = version;
        }
    }

    fn make_room(&mut self, more: usize) {
        if self.paths.len() + more > MAX_GROUPS {
            self.paths.clear();
        }
    }

    /// Makes sure `paths` has the group if it still exists.
    fn find(&mut self, cgroup: u64) {
        if cgroup == 0 || self.paths.contains_key(&cgroup) || self.missing.contains(&cgroup) {
            return;
        }
        if self.waiting.len() < MAX_GROUPS {
            self.waiting.insert(cgroup);
        }
        let started = Instant::now();
        if self.next_walk.is_some_and(|at| started < at) {
            return;
        }
        let found = walk(ROOT, MAX_GROUPS);
        self.next_walk = Some(Instant::now() + WALK_INTERVAL.max(started.elapsed() * WALK_REST));
        self.make_room(found.len());
        self.paths.extend(found);
        if self.missing.len() + self.waiting.len() > 2 * MAX_GROUPS {
            self.missing.clear();
        }
        self.missing.extend(self.waiting.drain().filter(|id| !self.paths.contains_key(id)));
    }

    fn container(&mut self, id: &str) -> String {
        let short = || id.chars().take(12).collect::<String>();
        if let Some(known) = self.containers.get(id) {
            let wait = if known.name.is_some() { RENAME_INTERVAL } else { NAME_RETRY };
            if known.checked.elapsed() < wait {
                return known.name.clone().unwrap_or_else(short);
            }
        } else if self.containers.len() >= MAX_CONTAINERS {
            self.containers.clear();
        }
        let found = container_name(id);
        let entry =
            self.containers.entry(id.to_string()).or_insert(Name { name: None, checked: Instant::now() });
        entry.checked = Instant::now();
        // A removed container keeps its name.
        if found.is_some() {
            entry.name = found;
        }
        entry.name.clone().unwrap_or_else(short)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f2a9c0b7d1e4f5a6b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c";

    #[test]
    fn finds_containers_wherever_they_run() {
        for path in [
            "/system.slice/docker-ID.scope",
            "/docker/ID",
            "/system.slice/docker-ID.scope/init.scope",
            "/machine.slice/libpod-ID.scope/container",
            "/system.slice/web.service/libpod-payload-ID",
            "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-ID.scope/container",
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podab_12.slice/cri-containerd-ID.scope",
            "/kubepods.slice/kubepods-podab_12.slice/crio-ID.scope",
            "/kubepods/burstable/pod1234-56/ID",
            "/system.slice/containerd.service/kubepods-burstable-podab_12.slice:cri-containerd:ID",
        ] {
            assert_eq!(place(&path.replace("ID", ID)), Place::Container(ID), "{path}");
        }
        assert_eq!(place("/lxc.payload.mail/system.slice/postfix.service"), Place::NamedContainer("mail"));
        assert_eq!(place("/lxc/101/ns/init.scope"), Place::NamedContainer("101"));
    }

    #[test]
    fn names_units_and_joins_connections_of_one_service() {
        let label = |path: &str| match place(path) {
            Place::Other(label) => label,
            other => panic!("{path}: {other:?}"),
        };
        assert_eq!(label("/system.slice/nginx.service"), "nginx.service");
        assert_eq!(label("/system.slice/docker.service/worker"), "docker.service");
        for instance in [
            "3-10.0.0.1:22-10.0.0.9:5123",
            "12-2001:db8::1:22-2001:db8::2:5123",
            "0-4242-1000",
            "0-4242_98765-1000",
        ] {
            assert_eq!(label(&format!("/system.slice/system-ssh.slice/ssh@{instance}.service")), "ssh@.service");
        }
        for unit in ["openvpn@office.service", "postgresql@14-main.service", "wg-quick@wg0.service", "app@8080.service"] {
            assert_eq!(label(&format!("/system.slice/x.slice/{unit}")), unit);
        }
        assert_eq!(label("/user.slice/user-1000.slice/session-3.scope"), "user session");
        assert_eq!(label("/user.slice/user-1000.slice/user@1000.service/app.slice/web.service"), "user session");
        for path in ["/", "/init.scope", "/system.slice", "", "/@", "/.scope/@."] {
            assert!(!label(path).is_empty());
        }
        assert_eq!(label("/init.scope"), "system");
    }

    #[test]
    fn reads_only_the_unified_line() {
        assert_eq!(unified_path("12:cpu:/old\n0::/system.slice/a.service\n"), Some("/system.slice/a.service"));
        assert_eq!(unified_path("0::/system.slice/a.service (deleted)\n"), Some("/system.slice/a.service"));
        assert_eq!(unified_path("0::/\n"), Some("/"));
        assert_eq!(unified_path("0::/../other\n"), None);
        assert_eq!(unified_path("12:cpu:/old\n"), None);
    }

    #[test]
    fn reads_users_and_skips_broken_lines() {
        let users = parse_passwd("root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:\n\nbroken\n+::::::\nanna:x:1000:1000::/home/anna:\n");
        assert_eq!(users.len(), 2);
        assert_eq!((users[&0].as_str(), users[&1000].as_str()), ("root", "anna"));
    }

    #[test]
    fn names_pods() {
        assert_eq!(pod_label("coredns-5d78-abc_kube-system_coredns").as_deref(), Some("kube-system/coredns-5d78-abc"));
        assert_eq!(pod_label("something else"), None);
    }

    #[test]
    fn unknown_groups_are_searched_for_only_once() {
        let mut who = Who::default();
        assert_eq!(who.service(u64::MAX), "system");
        assert!(who.missing.contains(&u64::MAX));
        who.next_walk = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(who.service(u64::MAX), "system");
        // Another one has to wait, and is not written off meanwhile.
        assert_eq!(who.service(u64::MAX - 1), "system");
        assert!(!who.missing.contains(&(u64::MAX - 1)));
    }

    #[test]
    fn walks_all_levels_within_the_limit() {
        let root = std::env::temp_dir().join(format!("nettle-groups-{}", std::process::id()));
        std::fs::create_dir_all(root.join("system.slice/a.service")).unwrap();
        std::fs::write(root.join("cgroup.procs"), "").unwrap();
        let text = root.to_str().unwrap();
        let id = std::fs::metadata(root.join("system.slice/a.service")).unwrap().ino();
        let found = walk(text, 10);
        assert_eq!(found.len(), 2);
        assert_eq!(found[&id], "/system.slice/a.service");
        assert_eq!(walk(text, 1).len(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
