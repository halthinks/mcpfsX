mod fs;
mod transport;

use std::ffi::OsString;
use std::fs::{remove_file, symlink_metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use anyhow::{Context, Result, ensure};
use mcpfs_vfs::{OpenLimits, Vfs, parse_mount_with_config};
use signal_hook_registry::SigId;
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use vhost::vhost_user::Listener;

const USAGE: &str = "Usage:
  mcpfs-virtiofs --guest-helper PATH [--uid UID] [--gid GID] [--call-timeout-ms MS] [--read-timeout-ms MS] [--max-watched N] [--offline] URL SOCKET [options]
  mcpfs-virtiofs --guest-helper PATH [--uid UID] [--gid GID] [--call-timeout-ms MS] [--read-timeout-ms MS] [--max-watched N] [--offline] SOCKET --server NAME URL [options] ...

Use the existing mcpfs mount options with a Unix socket path in place of the
mountpoint. PATH is the absolute path to the mcpfs helper inside the guest.
UID and GID default to the daemon's effective user and group IDs.";

const OPEN_LIMITS: OpenLimits = OpenLimits {
    handles: 1024,
    snapshot_bytes: 64 * 1024 * 1024,
};

struct Socket {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Socket {
    fn bind(path: &Path) -> Result<(Self, Listener)> {
        if let Ok(existing) = symlink_metadata(path)
            && existing.file_type().is_symlink()
        {
            anyhow::bail!(
                "vhost-user socket path must not be a symlink: {}",
                path.display()
            );
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let parent_meta = symlink_metadata(parent).with_context(|| {
                format!("inspecting vhost-user socket parent {}", parent.display())
            })?;
            ensure!(
                !parent_meta.file_type().is_symlink() && parent_meta.is_dir(),
                "vhost-user socket parent must be a real directory: {}",
                parent.display()
            );
        }
        // SAFETY: only the main thread exists during bind. The private mode is
        // applied atomically at creation and the original mask is immediately restored.
        let listener = unsafe {
            let previous = libc::umask(0o177);
            let listener = UnixListener::bind(path);
            libc::umask(previous);
            listener
        }
        .with_context(|| format!("binding vhost-user socket {}", path.display()))?;
        let metadata = symlink_metadata(path)?;
        ensure!(
            metadata.file_type().is_socket(),
            "vhost-user socket path changed"
        );
        Ok((
            Self {
                path: path.into(),
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            Listener::from(listener),
        ))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Ok(metadata) = symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = remove_file(&self.path);
        }
    }
}

struct ShutdownSignals(Vec<SigId>);

impl ShutdownSignals {
    fn register() -> io::Result<(Self, UnixStream)> {
        let (receiver, sender) = UnixStream::pair()?;
        receiver.set_nonblocking(true)?;
        let mut handlers = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let sender = sender.try_clone()?;
            let code = [128 + signal as u8];
            // SAFETY: the callback owns the socket and only calls async-signal-safe send.
            // Nonblocking sends cannot wait. A full socket already has a wakeup queued.
            handlers.0.push(unsafe {
                signal_hook_registry::register(signal, move || {
                    libc::send(
                        sender.as_raw_fd(),
                        code.as_ptr().cast(),
                        code.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    );
                })
            })?);
        }
        Ok((handlers, receiver))
    }
}

impl Drop for ShutdownSignals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook_registry::unregister(id);
        }
    }
}

fn split_daemon_ids(args: &[OsString], mut uid: u32, mut gid: u32) -> Result<(u32, u32, Vec<OsString>)> {
    let mut forwarded = Vec::with_capacity(args.len());
    let mut cursor = args;
    while !cursor.is_empty() {
        if matches!(cursor[0].to_str(), Some("--server" | "--" | "--command")) {
            forwarded.extend_from_slice(cursor);
            break;
        }
        if let Some(inline) = cursor[0].to_str()
            && let Some((flag, raw_val)) = inline.split_once('=')
            && matches!(flag, "--uid" | "--gid")
        {
            let parsed: u32 = raw_val
                .parse()
                .with_context(|| format!("{flag} requires a numeric ID"))?;
            if flag == "--uid" {
                uid = parsed;
            } else {
                gid = parsed;
            }
            cursor = &cursor[1..];
            continue;
        }
        match cursor {
            [flag, value, rest @ ..] if flag == "--uid" || flag == "--gid" => {
                let parsed: u32 = value
                    .to_str()
                    .and_then(|v| v.parse().ok())
                    .with_context(|| format!("{} requires a numeric ID", flag.to_string_lossy()))?;
                if flag == "--uid" {
                    uid = parsed;
                } else {
                    gid = parsed;
                }
                cursor = rest;
            }
            [flag] if flag == "--uid" || flag == "--gid" => {
                anyhow::bail!("{} requires a numeric ID", flag.to_string_lossy());
            }
            [flag, value, rest @ ..]
                if matches!(
                    flag.to_str(),
                    Some("--call-timeout-ms" | "--read-timeout-ms" | "--max-watched" | "--resource")
                ) =>
            {
                forwarded.push(flag.clone());
                forwarded.push(value.clone());
                cursor = rest;
            }
            [other, rest @ ..] => {
                forwarded.push(other.clone());
                cursor = rest;
            }
            [] => unreachable!(),
        }
    }
    Ok((uid, gid, forwarded))
}

fn run(args: &[OsString]) -> Result<ExitCode> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let [flag, helper, rest @ ..] = args else {
        anyhow::bail!("{USAGE}");
    };
    ensure!(flag == "--guest-helper", "{USAGE}");
    let helper = Path::new(helper);
    ensure!(
        helper.is_absolute(),
        "--guest-helper requires an absolute guest path"
    );

    // SAFETY: these getters take no arguments and always succeed.
    let (default_uid, default_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let (uid, gid, mount_args) = split_daemon_ids(rest, default_uid, default_gid)?;
    let (socket, servers, config) = parse_mount_with_config(&mount_args)?;
    let (_signals, shutdown) = ShutdownSignals::register()?;
    let (socket, mut listener) = Socket::bind(socket)?;

    let runtime = Runtime::new()?;
    runtime.block_on(async {
        let mut shutdown = tokio::net::UnixStream::from_std(shutdown)?;
        let shutdown = async {
            Ok(ExitCode::from(
                shutdown
                    .read_u8()
                    .await
                    .context("reading shutdown signal")?,
            ))
        };
        tokio::pin!(shutdown);
        let (vfs, sessions) = tokio::select! {
            biased;
            signal = &mut shutdown => return signal,
            result = Vfs::connect_with_config(servers, helper, Some(OPEN_LIMITS), config) => result?,
        };
        let fs = fs::GuestFs::new(vfs, runtime.handle().clone(), uid, gid);
        let serve = async move {
            let (send, receive) = oneshot::channel();
            // The vhost API blocks in accept/wait. On a signal, the process exit
            // closes the listener and connection after the main task cleans up.
            thread::Builder::new()
                .name("mcpfs-vhost".into())
                .spawn(move || {
                    let result = transport::serve(fs, &mut listener);
                    drop(listener);
                    let _ = send.send(result);
                })?;
            receive.await.context("vhost-user thread exited")?
        };
        let result = tokio::select! {
            biased;
            signal = &mut shutdown => signal,
            result = serve => result.map(|()| ExitCode::SUCCESS),
        };
        // Release the name even while closing the MCP sessions or a guest is still connected.
        drop(socket);
        let stopped = sessions.shutdown().await;
        result.and_then(|status| stopped.map(|()| status))
    })
}

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("mcpfs-virtiofs: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_id_flags_interleave_with_mount_config_flags() {
        let args = [
            "--call-timeout-ms",
            "1800000",
            "--uid",
            "1000",
            "--read-timeout-ms=30000",
            "--gid",
            "1001",
            "--max-watched",
            "64",
            "/tmp/mcpfs.sock",
            "--server",
            "textpcb",
            "stdio://",
            "--command",
            "python3",
            "server.py",
        ]
        .map(OsString::from);
        let (uid, gid, forwarded) = split_daemon_ids(&args, 0, 0).unwrap();
        assert_eq!(uid, 1000);
        assert_eq!(gid, 1001);
        let (sock, _, cfg) = parse_mount_with_config(&forwarded).unwrap();
        assert_eq!(sock, Path::new("/tmp/mcpfs.sock"));
        assert_eq!(cfg.call_timeout.as_millis(), 1_800_000);
        assert_eq!(cfg.read_timeout.as_millis(), 30_000);
        assert_eq!(cfg.max_watched, 64);

        let offline_args = [
            "--offline",
            "--uid",
            "1000",
            "/tmp/mcpfs.sock",
            "--server",
            "textpcb",
            "stdio://",
            "--command",
            "python3",
            "server.py",
        ]
        .map(OsString::from);
        let (_, _, offline_forwarded) = split_daemon_ids(&offline_args, 0, 0).unwrap();
        let (_, _, offline_cfg) = parse_mount_with_config(&offline_forwarded).unwrap();
        assert!(offline_cfg.offline);

        let post_sock_args = [
            "/tmp/mcpfs.sock",
            "--uid=1002",
            "--gid=1003",
            "--offline",
            "--server",
            "textpcb",
            "stdio://",
            "--command",
            "python3",
            "--uid",
            "999",
        ]
        .map(OsString::from);
        let (p_uid, p_gid, p_forwarded) = split_daemon_ids(&post_sock_args, 0, 0).unwrap();
        assert_eq!(p_uid, 1002);
        assert_eq!(p_gid, 1003);
        let (p_sock, _, p_cfg) = parse_mount_with_config(&p_forwarded).unwrap();
        assert_eq!(p_sock, Path::new("/tmp/mcpfs.sock"));
        assert!(p_cfg.offline);
    }
}
