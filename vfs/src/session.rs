use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::{mcp, tree};

const LEGACY_TOKEN_ENV: &str = "MCPFS_BEARER_TOKEN";
const CALL_TIMEOUT_ENV: &str = "MCPFS_CALL_TIMEOUT_MS";
const READ_TIMEOUT_ENV: &str = "MCPFS_READ_TIMEOUT_MS";
const MAX_WATCHED_ENV: &str = "MCPFS_MAX_WATCHED";
const OFFLINE_ENV: &str = "MCPFS_OFFLINE";

pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_millis(1_800_000);
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_millis(30_000);
pub const DEFAULT_MAX_WATCHED: usize = crate::cache::DEFAULT_MAX_WATCHED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountConfig {
    pub call_timeout: Duration,
    pub read_timeout: Duration,
    pub max_watched: usize,
    pub offline: bool,
}

impl Default for MountConfig {
    fn default() -> Self {
        Self {
            call_timeout: DEFAULT_CALL_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            max_watched: DEFAULT_MAX_WATCHED,
            offline: false,
        }
    }
}

fn parse_positive_u64(raw: &str, label: &str) -> Result<u64> {
    let value: u64 = raw
        .parse()
        .with_context(|| format!("{label} requires a positive integer"))?;
    ensure!(value >= 1, "{label} must be at least 1");
    Ok(value)
}

fn parse_positive_usize(raw: &str, label: &str) -> Result<usize> {
    let value: usize = raw
        .parse()
        .with_context(|| format!("{label} requires a positive integer"))?;
    ensure!(value >= 1, "{label} must be at least 1");
    Ok(value)
}

impl MountConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut config = Self::default();
        if let Some(raw) = lookup(CALL_TIMEOUT_ENV).filter(|s| !s.is_empty()) {
            config.call_timeout =
                Duration::from_millis(parse_positive_u64(&raw, CALL_TIMEOUT_ENV)?);
        }
        if let Some(raw) = lookup(READ_TIMEOUT_ENV).filter(|s| !s.is_empty()) {
            config.read_timeout =
                Duration::from_millis(parse_positive_u64(&raw, READ_TIMEOUT_ENV)?);
        }
        if let Some(raw) = lookup(MAX_WATCHED_ENV).filter(|s| !s.is_empty()) {
            config.max_watched = parse_positive_usize(&raw, MAX_WATCHED_ENV)?;
        }
        if let Some(raw) = lookup(OFFLINE_ENV).filter(|s| !s.is_empty()) {
            config.offline = parse_bool_flag(&raw, OFFLINE_ENV)?;
        }
        Ok(config)
    }
}

fn parse_bool_flag(raw: &str, label: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("{label} expects true/false or 1/0"),
    }
}

/// Return true only for local `stdio://` transports or loopback HTTP/HTTPS endpoints.
pub fn is_loopback_or_local_uri(uri: &str) -> bool {
    if uri == "stdio://" {
        return true;
    }
    let rest = match uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    {
        Some(rest) => rest,
        None => return false,
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = bracketed.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if !port.parse::<u16>().is_ok_and(|p| p >= 1) {
                return false;
            }
        }
        if let Ok(addr) = ipv6.parse::<std::net::Ipv6Addr>() {
            return addr.is_loopback()
                || addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
        }
        return false;
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || !port.parse::<u16>().is_ok_and(|p| p >= 1) {
            return false;
        }
        host
    } else {
        authority
    };
    let normalized_host = host.strip_suffix('.').unwrap_or(host);
    if normalized_host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|addr| addr.is_loopback())
}

fn validate_offline_servers(servers: &[Server], offline: bool) -> Result<()> {
    if !offline {
        return Ok(());
    }
    for server in servers {
        ensure!(
            is_loopback_or_local_uri(&server.uri),
            "offline mode rejects non-loopback MCP server URI {}",
            server.uri
        );
    }
    Ok(())
}

fn consume_mount_flag<'a>(
    args: &'a [OsString],
    config: &mut MountConfig,
) -> Result<Option<&'a [OsString]>> {
    let Some(first) = args.first().and_then(|arg| arg.to_str()) else {
        return Ok(None);
    };
    if let Some((flag, inline)) = first.split_once('=') {
        match flag {
            "--call-timeout-ms" => {
                config.call_timeout =
                    Duration::from_millis(parse_positive_u64(inline, "--call-timeout-ms")?);
                return Ok(Some(&args[1..]));
            }
            "--read-timeout-ms" => {
                config.read_timeout =
                    Duration::from_millis(parse_positive_u64(inline, "--read-timeout-ms")?);
                return Ok(Some(&args[1..]));
            }
            "--max-watched" => {
                config.max_watched = parse_positive_usize(inline, "--max-watched")?;
                return Ok(Some(&args[1..]));
            }
            "--offline" => {
                config.offline = parse_bool_flag(inline, "--offline")?;
                return Ok(Some(&args[1..]));
            }
            _ => return Ok(None),
        }
    }
    if first == "--offline" {
        config.offline = true;
        return Ok(Some(&args[1..]));
    }
    match first {
        "--call-timeout-ms" | "--read-timeout-ms" | "--max-watched" => {
            let [_, value, tail @ ..] = args else {
                bail!("{first} requires a value");
            };
            let raw = value
                .to_str()
                .with_context(|| format!("{first} value must be UTF-8"))?;
            match first {
                "--call-timeout-ms" => {
                    config.call_timeout =
                        Duration::from_millis(parse_positive_u64(raw, first)?);
                }
                "--read-timeout-ms" => {
                    config.read_timeout =
                        Duration::from_millis(parse_positive_u64(raw, first)?);
                }
                "--max-watched" => {
                    config.max_watched = parse_positive_usize(raw, first)?;
                }
                _ => unreachable!(),
            }
            Ok(Some(tail))
        }
        _ => Ok(None),
    }
}

pub struct Server {
    name: Option<String>,
    uri: String,
    resources: Vec<String>,
    token_env: Option<String>,
    command: Vec<OsString>,
}

impl Server {
    fn parse(name: Option<String>, uri: &OsStr, mut options: &[OsString]) -> Result<Self> {
        let uri = uri.to_str().context("server URI must be UTF-8")?.into();
        let command_flag = if name.is_some() { "--command" } else { "--" };
        let mut server = Self {
            name,
            uri,
            resources: Vec::new(),
            token_env: None,
            command: Vec::new(),
        };
        while !options.is_empty() {
            match options {
                [flag, value, tail @ ..] if flag == "--resource" => {
                    let resource = value.to_str().context("resource URI must be UTF-8")?;
                    server.resources.push(resource.into());
                    options = tail;
                }
                [flag, value, tail @ ..]
                    if flag == "--bearer-token-env" && server.name.is_some() =>
                {
                    ensure!(
                        server.uri != "stdio://",
                        "--bearer-token-env is only valid for HTTP servers"
                    );
                    ensure!(server.token_env.is_none(), "duplicate --bearer-token-env");
                    let env = value
                        .to_str()
                        .context("environment variable name must be UTF-8")?;
                    ensure!(
                        !env.is_empty() && !env.contains(['=', '\0']),
                        "invalid bearer token environment variable name"
                    );
                    server.token_env = Some(env.into());
                    options = tail;
                }
                [flag, command @ ..] if flag == command_flag => {
                    ensure!(
                        !command.is_empty() || server.name.is_none(),
                        "--command requires a program"
                    );
                    server.command = command.to_vec();
                    break;
                }
                _ => bail!("expected MCP server options"),
            }
        }
        if server.name.is_some() {
            if server.uri == "stdio://" {
                ensure!(
                    !server.command.is_empty(),
                    "stdio:// requires --command PROGRAM [ARGS...]"
                );
            } else {
                ensure!(
                    server.command.is_empty(),
                    "--command is only valid for stdio://"
                );
            }
        }
        Ok(server)
    }

    fn bearer_token(&self) -> Result<Option<String>> {
        if let Some(env) = &self.token_env {
            let token =
                std::env::var(env).with_context(|| format!("reading bearer token from {env}"))?;
            ensure!(
                !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()),
                "invalid bearer token in {env}"
            );
            Ok(Some(token))
        } else if self.name.is_none() && self.uri != "stdio://" {
            Ok(std::env::var(LEGACY_TOKEN_ENV).ok())
        } else {
            Ok(None)
        }
    }
}

pub fn parse_mount(args: &[OsString]) -> Result<(&Path, Vec<Server>)> {
    let (mount, servers, _) = parse_mount_with_lookup(args, |_| None)?;
    Ok((mount, servers))
}

pub fn parse_mount_with_config(args: &[OsString]) -> Result<(&Path, Vec<Server>, MountConfig)> {
    parse_mount_with_lookup(args, |key| std::env::var(key).ok())
}

fn parse_mount_with_lookup<'a>(
    mut args: &'a [OsString],
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(&'a Path, Vec<Server>, MountConfig)> {
    let mut config = MountConfig::from_lookup(lookup)?;
    while let Some(rest) = consume_mount_flag(args, &mut config)? {
        args = rest;
    }
    let [first, tail @ ..] = args else {
        bail!("expected MCP server options");
    };
    let mut after_first = tail;
    while let Some(rest) = consume_mount_flag(after_first, &mut config)? {
        after_first = rest;
    }
    if let [flag, specs @ ..] = after_first
        && flag == "--server"
    {
        let mut names = HashSet::new();
        let mut servers = Vec::new();
        for spec in specs.split(|arg| arg == "--server") {
            let [name, uri, options @ ..] = spec else {
                bail!("--server requires NAME and URI");
            };
            let name = name.to_str().context("server name must be UTF-8")?;
            ensure!(!name.is_empty(), "server name must not be empty");
            ensure!(names.insert(name), "duplicate server name {name}");
            servers.push(Server::parse(Some(name.into()), uri, options)?);
        }
        validate_offline_servers(&servers, config.offline)?;
        return Ok((Path::new(first), servers, config));
    }
    let [uri, mount, options @ ..] = args else {
        bail!("expected MCP server options");
    };
    let mut filtered = Vec::with_capacity(options.len());
    let mut cursor = options;
    while !cursor.is_empty() {
        if cursor[0] == "--" {
            filtered.extend_from_slice(cursor);
            break;
        }
        if let Some(rest) = consume_mount_flag(cursor, &mut config)? {
            cursor = rest;
        } else {
            filtered.push(cursor[0].clone());
            cursor = &cursor[1..];
        }
    }
    let servers = vec![Server::parse(None, uri, &filtered)?];
    validate_offline_servers(&servers, config.offline)?;
    Ok((Path::new(mount), servers, config))
}

struct StartupFailure {
    error: anyhow::Error,
    service: Option<Box<mcp::Session>>,
}

async fn start_server(
    server: Server,
    token: Option<String>,
    token_envs: &[String],
    mut cancelled: watch::Receiver<()>,
    helper: &Path,
    paths: tree::Paths,
    config: MountConfig,
) -> Result<(Option<String>, tree::Tree, mcp::Session), StartupFailure> {
    let label = server.name.as_deref().unwrap_or("MCP server");
    let catalog_deadline = config.read_timeout.max(mcp::TIMEOUT);
    let connect = mcp::connect_with_config(
        &server.uri,
        &server.command,
        token.as_deref(),
        token_envs,
        config.max_watched,
        config.offline,
        catalog_deadline,
    );
    let service = tokio::select! {
        biased;
        _ = cancelled.changed() => Err(anyhow!("startup cancelled")),
        result = connect => result.with_context(|| format!("connecting to {label}")),
    }
    .map_err(|error| StartupFailure {
        error,
        service: None,
    })?;
    let discover = async {
        tokio::time::timeout(
            catalog_deadline,
            mcp::catalog(service.peer(), &server.resources, helper, paths),
        )
        .await?
    };
    let tree = tokio::select! {
        biased;
        _ = cancelled.changed() => Err(anyhow!("startup cancelled")),
        result = discover => result.with_context(|| format!("discovering {label}")),
    };
    match tree {
        Ok(tree) => Ok((server.name, tree, service)),
        Err(error) => Err(StartupFailure {
            error,
            service: Some(Box::new(service)),
        }),
    }
}

/// Keeps the MCP clients and their resource watchers alive for a mounted VFS.
pub struct Sessions(pub(crate) Vec<mcp::Session>);

impl Sessions {
    pub async fn shutdown(self) -> Result<()> {
        stop_servers(self.0).await
    }
}

async fn stop_servers(services: Vec<mcp::Session>) -> Result<()> {
    let mut pending = JoinSet::new();
    for service in services {
        pending.spawn(service.cancel());
    }
    let mut stopped = Ok(());
    while let Some(result) = pending.join_next().await {
        stopped = stopped.and(result.and_then(|result| result).map(|_| ()));
    }
    stopped.context("closing MCP sessions")
}

#[cfg(test)]
pub(crate) async fn start_servers(
    servers: Vec<Server>,
    helper: &Path,
) -> Result<(tree::Tree, Sessions)> {
    start_servers_with_config(servers, helper, MountConfig::default()).await
}

pub(crate) async fn start_servers_with_config(
    servers: Vec<Server>,
    helper: &Path,
    config: MountConfig,
) -> Result<(tree::Tree, Sessions)> {
    ensure!(!servers.is_empty(), "at least one MCP server is required");
    ensure!(
        servers.len() == 1 || servers.iter().all(|server| server.name.is_some()),
        "multiple MCP servers require names"
    );
    validate_offline_servers(&servers, config.offline)?;
    let paths = tree::Paths::for_mount(servers.len(), servers[0].name.is_some())?;
    let helper: Arc<Path> = Arc::from(helper);
    let tokens: Vec<_> = servers
        .iter()
        .map(Server::bearer_token)
        .collect::<Result<_>>()?;
    // The transport also removes the legacy global key from stdio children.
    let token_envs: Arc<[String]> = servers
        .iter()
        .filter_map(|server| server.token_env.clone())
        .collect();
    let (cancel, cancelled) = watch::channel(());
    let mut pending = JoinSet::new();
    for (index, ((server, token), paths)) in servers.into_iter().zip(tokens).zip(paths).enumerate()
    {
        let token_envs = token_envs.clone();
        let cancelled = cancelled.clone();
        let helper = helper.clone();
        let server_config = config.clone();
        pending.spawn(async move {
            (
                index,
                start_server(
                    server,
                    token,
                    &token_envs,
                    cancelled,
                    &helper,
                    paths,
                    server_config,
                )
                .await,
            )
        });
    }
    let mut started = Vec::new();
    let mut failure = None;
    let mut incomplete = Vec::new();
    while let Some(result) = pending.join_next().await {
        let error = match result {
            Ok((index, Ok(server))) => {
                started.push((index, server));
                continue;
            }
            Ok((_, Err(StartupFailure { error, service }))) => {
                incomplete.extend(service.map(|service| *service));
                error
            }
            Err(error) => error.into(),
        };
        if failure.is_none() {
            failure = Some(error);
            cancel.send_replace(());
        }
    }
    if let Some(error) = failure {
        incomplete.extend(started.into_iter().map(|(_, (_, _, service))| service));
        let _ = stop_servers(incomplete).await;
        return Err(error);
    }
    // The merged tree records each backend by its position in the services slice.
    started.sort_unstable_by_key(|(index, _)| *index);
    let (mut catalogs, services): (Vec<_>, Vec<_>) = started
        .into_iter()
        .map(|(_, (name, tree, service))| ((name, tree), service))
        .unzip();
    let tree = if catalogs.len() == 1 && catalogs[0].0.is_none() {
        Ok(catalogs.pop().unwrap().1)
    } else {
        tree::Tree::merge(
            catalogs
                .into_iter()
                .map(|(name, tree)| (name.expect("server names in a named mount"), tree))
                .collect(),
        )
    };
    let tree = tree.and_then(|mut tree| {
        tree.add_search(&helper)?;
        Ok(tree)
    });
    match tree {
        Ok(tree) => {
            for service in &services {
                mcp::watch_resources(service);
            }
            Ok((tree, Sessions(services)))
        }
        Err(error) => {
            let _ = stop_servers(services).await;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_server_cancels_pending_startup() {
        let args = [
            "/mount",
            "--server",
            "unresponsive",
            "stdio://",
            "--command",
            "/bin/sh",
            "-c",
            "while IFS= read -r line; do :; done",
            "--server",
            "invalid",
            "bad://unsupported",
        ]
        .map(OsString::from);
        let (_, servers) = parse_mount(&args).unwrap();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            start_servers(servers, Path::new("mcpfs")),
        )
        .await
        .expect("failure should cancel the unresponsive peer")
        .err()
        .expect("invalid endpoint must fail");
        assert_eq!(error.to_string(), "connecting to invalid");
    }

    #[test]
    fn mount_options_are_scoped_to_their_server() {
        let args = [
            "/mount",
            "--server",
            "local",
            "stdio://",
            "--resource",
            "file://a",
            "--command",
            "fixture",
            "--flag",
            "literal",
            "--server",
            "tools",
            "https://example.com/mcp",
            "--bearer-token-env",
            "MCP_REMOTE_TOKEN",
            "--resource",
            "file://b",
        ]
        .map(OsString::from);
        let (mountpoint, servers) = parse_mount(&args).unwrap();
        assert_eq!(mountpoint, Path::new("/mount"));
        let [local, remote] = servers.as_slice() else {
            panic!("expected two servers");
        };
        assert_eq!(local.name.as_deref(), Some("local"));
        assert_eq!(local.uri, "stdio://");
        assert_eq!(local.resources, ["file://a"]);
        assert_eq!(local.command, ["fixture", "--flag", "literal"]);
        assert_eq!(remote.name.as_deref(), Some("tools"));
        assert_eq!(remote.uri, "https://example.com/mcp");
        assert_eq!(remote.resources, ["file://b"]);
        assert_eq!(remote.token_env.as_deref(), Some("MCP_REMOTE_TOKEN"));
        assert!(remote.command.is_empty());
    }

    #[test]
    fn legacy_mount_options_keep_the_single_server_layout() {
        let args = [
            "stdio://",
            "/mount",
            "--resource",
            "file://a",
            "--",
            "fixture",
        ]
        .map(OsString::from);
        let (mountpoint, servers) = parse_mount(&args).unwrap();
        assert_eq!(mountpoint, Path::new("/mount"));
        assert_eq!(servers[0].name, None);
        assert_eq!(servers[0].resources, ["file://a"]);
        assert_eq!(servers[0].command, ["fixture"]);
    }

    #[test]
    fn named_mount_rejects_duplicate_names() {
        let args = [
            "/mount",
            "--server",
            "same",
            "https://example.com/mcp",
            "--server",
            "same",
            "https://example.com/mcp",
        ]
        .map(OsString::from);
        assert!(
            parse_mount(&args)
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate server name")
        );
    }

    #[test]
    fn mount_config_parses_env_and_cli_overrides_without_touching_child_argv() {
        let env_cfg = MountConfig::from_lookup(|key| match key {
            "MCPFS_CALL_TIMEOUT_MS" => Some("600000".into()),
            "MCPFS_READ_TIMEOUT_MS" => Some("15000".into()),
            "MCPFS_MAX_WATCHED" => Some("32".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_cfg.call_timeout, Duration::from_millis(600_000));
        assert_eq!(env_cfg.read_timeout, Duration::from_millis(15_000));
        assert_eq!(env_cfg.max_watched, 32);

        let named_args = [
            "--call-timeout-ms",
            "1800000",
            "/mount",
            "--read-timeout-ms=45000",
            "--max-watched",
            "64",
            "--server",
            "textpcb",
            "stdio://",
            "--command",
            "python3",
            "server.py",
            "--call-timeout-ms",
            "999",
        ]
        .map(OsString::from);
        let (mount, servers, cfg) = parse_mount_with_lookup(&named_args, |_| None).unwrap();
        assert_eq!(mount, Path::new("/mount"));
        assert_eq!(cfg.call_timeout, Duration::from_millis(1_800_000));
        assert_eq!(cfg.read_timeout, Duration::from_millis(45_000));
        assert_eq!(cfg.max_watched, 64);
        assert_eq!(
            servers[0].command,
            ["python3", "server.py", "--call-timeout-ms", "999"]
        );

        let single_args = [
            "stdio://",
            "/mount",
            "--call-timeout-ms",
            "90000",
            "--resource",
            "skill://textpcb/SKILL.md",
            "--",
            "python3",
            "--max-watched",
            "3",
        ]
        .map(OsString::from);
        let (_, single_servers, single_cfg) =
            parse_mount_with_lookup(&single_args, |_| None).unwrap();
        assert_eq!(single_cfg.call_timeout, Duration::from_millis(90_000));
        assert_eq!(single_cfg.read_timeout, DEFAULT_READ_TIMEOUT);
        assert_eq!(single_cfg.max_watched, DEFAULT_MAX_WATCHED);
        assert_eq!(single_servers[0].resources, ["skill://textpcb/SKILL.md"]);
        assert_eq!(
            single_servers[0].command,
            ["python3", "--max-watched", "3"]
        );

        for invalid in [
            ["--call-timeout-ms", "0", "stdio://", "/mount"],
            ["--read-timeout-ms", "abc", "stdio://", "/mount"],
            ["--max-watched", "0", "stdio://", "/mount"],
        ] {
            let mapped = invalid.map(OsString::from);
            assert!(parse_mount_with_lookup(&mapped, |_| None).is_err());
        }
    }

    #[test]
    fn offline_mode_allows_stdio_and_loopback_and_rejects_external_hosts() {
        assert!(is_loopback_or_local_uri("stdio://"));
        assert!(is_loopback_or_local_uri("http://127.0.0.1:8080/mcp"));
        assert!(is_loopback_or_local_uri("http://127.0.0.42/mcp"));
        assert!(is_loopback_or_local_uri("https://localhost:8443/mcp"));
        assert!(is_loopback_or_local_uri("http://[::1]:9000/mcp"));
        assert!(is_loopback_or_local_uri("http://[::ffff:127.0.0.1]:9000/mcp"));
        assert!(is_loopback_or_local_uri("http://localhost.:8080/mcp"));

        assert!(!is_loopback_or_local_uri("https://example.com/mcp"));
        assert!(!is_loopback_or_local_uri("http://[::ffff:192.168.1.10]:9000/mcp"));
        assert!(!is_loopback_or_local_uri("http://localhost..:8080/mcp"));
        assert!(!is_loopback_or_local_uri("http://127.0.0.1.:8080/mcp"));
        assert!(!is_loopback_or_local_uri("http://0.0.0.0:8080/mcp"));
        assert!(!is_loopback_or_local_uri("http://192.168.1.10:8080/mcp"));
        assert!(!is_loopback_or_local_uri("http://localhost@evil.example/mcp"));
        assert!(!is_loopback_or_local_uri("http://127.0.0.1:0/mcp"));
        assert!(!is_loopback_or_local_uri("http://127.0.0.1:70000/mcp"));
        assert!(!is_loopback_or_local_uri("http://[::1]:0/mcp"));

        let loopback_args = [
            "--offline",
            "/mount",
            "--server",
            "local_http",
            "http://127.0.0.1:18080/mcp",
            "--server",
            "local_stdio",
            "stdio://",
            "--command",
            "python3",
            "server.py",
        ]
        .map(OsString::from);
        let (_, _, cfg) = parse_mount_with_lookup(&loopback_args, |_| None).unwrap();
        assert!(cfg.offline);

        let remote_args = ["--offline", "https://example.com/mcp", "/mount"].map(OsString::from);
        assert!(parse_mount_with_lookup(&remote_args, |_| None).is_err());

        let env_remote = ["https://example.com/mcp", "/mount"].map(OsString::from);
        assert!(
            parse_mount_with_lookup(&env_remote, |k| {
                (k == "MCPFS_OFFLINE").then(|| "1".into())
            })
            .is_err()
        );
    }
}
