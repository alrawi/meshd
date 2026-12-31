use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use meshd::ca::{self, ApproveOpts, WebChange, DEFAULT_DAYS, DEFAULT_DIR};
use meshd::cert::{format_cidr, format_date, now_unix, parse_cidr, verification_code, Cert};
use meshd::config::{self, Config, DeviceMode, RepairMode, DEFAULT_NODE_DIR};
use meshd::enroll::{self, JoinEvent, JoinOpts};
use meshd::error::EXIT_NO_DEVICE;
use meshd::lighthouse::LighthouseOpts;
use meshd::pad::PadData;
use meshd::platform;
use meshd::platform::cmd::SystemRunner;
use meshd::platform::nat::Os;
use meshd::transport::TransportMode;
use meshd::{errln, out, outln, Error, Result};

/// A status file older than this is probably from a daemon that is gone.
const STATUS_STALE_SECS: u64 = 30;

#[derive(Parser)]
#[command(
    name = "meshd",
    version,
    about = "Lightweight mesh overlay for your own computers"
)]
struct Cli {
    /// Trust this certificate for the HTTPS fallback (end-to-end tests; debug
    /// builds only)
    #[arg(long, global = true, hide = true, value_name = "PEM")]
    https_test_root: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct LhDir {
    /// Lighthouse state directory
    #[arg(long, default_value = DEFAULT_DIR)]
    dir: PathBuf,
}

#[derive(Args)]
struct RotationArgs {
    /// How long the old secret is still accepted after a rotation: `0` (cut
    /// over at once), or a number and a unit (`12h`, `7d`, `1d12h`); default
    /// 7d. Nodes
    /// that are online get the new secret within seconds; ones that are
    /// offline for longer than this need `meshd rekey`
    #[arg(long, value_name = "DURATION", value_parser = parse_grace_arg)]
    grace: Option<u64>,
    /// Rotate even though the previous secret is still in its grace period,
    /// dropping it (nodes that never got the secret in between are cut off)
    #[arg(long)]
    force: bool,
}

impl RotationArgs {
    fn grace(&self) -> u64 {
        self.grace.unwrap_or(meshd::secrets::DEFAULT_GRACE_SECS)
    }
}

#[derive(Args)]
struct NodeDir {
    /// Node configuration directory
    #[arg(long, default_value = DEFAULT_NODE_DIR)]
    dir: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Lighthouse (VPS) commands
    Lighthouse {
        #[command(subcommand)]
        command: LighthouseCommand,
    },
    /// List pending enrollment requests (VPS)
    Pending(LhDir),
    /// Approve a pending request and issue a certificate (VPS)
    Approve {
        name: String,
        /// Mesh IP to assign (default: lowest free address)
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        /// Subnets this node may route, comma separated CIDRs
        #[arg(long, value_delimiter = ',', value_parser = parse_cidr_arg)]
        routes: Vec<(Ipv4Addr, u8)>,
        /// Allow this node to act as an exit node
        #[arg(long)]
        exit: bool,
        /// Certificate lifetime in days
        #[arg(long, default_value_t = DEFAULT_DAYS)]
        days: u64,
        /// Verification code shown on the machine (XXXX-XXXX-XXXX-XXXX);
        /// refuse to sign if the pending key's code differs
        #[arg(long)]
        code: Option<String>,
        /// Issue a certificate although this key has been revoked before
        #[arg(long)]
        again: bool,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Discard a pending request (VPS)
    Deny {
        name: String,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Revoke an issued certificate (VPS)
    Revoke {
        name: String,
        /// Also rotate the mesh secret, so the revoked machine can no longer
        /// produce validly tagged datagrams once the grace period is over
        /// (see `meshd lighthouse rotate-secret`)
        #[arg(long)]
        rotate_secret: bool,
        /// Sign the new revocation list even though `crl` is missing or older
        /// than the highest version ever published (a restored or damaged
        /// state directory). It is then built from `revoked/` alone and can
        /// leave out earlier revocations: restore `crl` from a backup first
        #[arg(long)]
        accept_missing_crl: bool,
        #[command(flatten)]
        rotation: RotationArgs,
        #[command(flatten)]
        dir: LhDir,
    },
    /// List issued certificates (VPS)
    List(LhDir),
    /// Request to join a mesh
    Join {
        /// meshd://host:port/<CA key>/<mesh secret> (from `meshd lighthouse
        /// init`), or `-` to read it from standard input. A secret: on the
        /// command line it lands in shell history and `ps`; prefer `-` or
        /// --join-string-file.
        join_string: Option<String>,
        /// Read the join string from this file (not readable by group/others)
        #[arg(long, value_name = "PATH", conflicts_with = "join_string")]
        join_string_file: Option<PathBuf>,
        #[arg(long)]
        name: String,
        /// Milliseconds between requests (testing)
        #[arg(long, hide = true, default_value_t = 3_000)]
        poll_ms: u64,
        /// Give up after this many seconds
        #[arg(long, hide = true, default_value_t = 3_600)]
        timeout_secs: u64,
        /// How to reach the lighthouse: `auto` (UDP, and TCP too when UDP
        /// gets no answer; the default), `udp` or `tcp`
        #[arg(long, value_name = "auto|udp|tcp")]
        transport: Option<TransportMode>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Get the current mesh secret from the lighthouse on a machine that is
    /// already enrolled (after a rotation it missed), keeping its key and
    /// certificate. Contacts the lighthouse under the secret of the join
    /// string, which must still be accepted
    Rekey {
        /// meshd://host:port/<CA key>/<mesh secret>/<epoch> from `meshd
        /// lighthouse join-string`, or `-` to read it from standard input. A
        /// secret: on the command line it lands in shell history and `ps`;
        /// prefer `-` or --join-string-file.
        join_string: Option<String>,
        /// Read the join string from this file (not readable by group/others)
        #[arg(long, value_name = "PATH", conflicts_with = "join_string")]
        join_string_file: Option<PathBuf>,
        /// Do not contact the lighthouse: install the secret and epoch of the
        /// string as they are (for when the lighthouse cannot be reached).
        /// Nothing verifies the string then, and a jump of more than 16
        /// epochs is refused
        #[arg(long)]
        offline: bool,
        /// Give up waiting for the lighthouse after this many seconds
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 30,
            conflicts_with = "offline"
        )]
        timeout: u64,
        /// How to reach the lighthouse: `auto` (the default: the node's
        /// config.toml says), `udp` or `tcp`
        #[arg(long, value_name = "auto|udp|tcp", conflicts_with = "offline")]
        transport: Option<TransportMode>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Bring the mesh interface up
    Up {
        /// Route all traffic through this exit node
        #[arg(long)]
        exit_node: Option<String>,
        /// Never use direct paths; send everything through the lighthouse
        #[arg(long)]
        relay_only: bool,
        /// Rest behind one TCP connection while idle (as `stealth = true`)
        #[arg(long)]
        stealth: bool,
        /// Seconds without a lighthouse session before TCP is brought up
        /// (testing)
        #[arg(long, hide = true, value_name = "SECONDS")]
        tcp_fallback_secs: Option<u64>,
        /// Seconds between UDP probes while on TCP (testing)
        #[arg(long, hide = true, value_name = "SECONDS")]
        tcp_reprobe_secs: Option<u64>,
        /// Longest interval between UDP probes after failed returns to UDP
        /// (testing)
        #[arg(long, hide = true, value_name = "SECONDS")]
        tcp_reprobe_cap_secs: Option<u64>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Show or set whether this machine rests behind one TCP connection while
    /// idle ("stealth", off unless set); restart meshd to apply
    Stealth {
        #[arg(value_name = "on|off", value_parser = ["on", "off"])]
        set: Option<String>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Show or set whether packets lost on the way are repaired ("repair":
    /// "on" when this machine's line may lose some, "auto" unless set: only
    /// with a peer that has it on); restart meshd to apply
    Repair {
        #[arg(value_name = "on|off|auto", value_parser = ["on", "off", "auto"])]
        set: Option<String>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Show or set the TCP port this machine uses for the lighthouse when UDP
    /// gets no answer (443 unless set). Only needed when the lighthouse was
    /// given another port after this machine joined; restart meshd to apply
    LighthouseTcp {
        #[arg(value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Change where this machine looks for its lighthouse (it has moved):
    /// the new address is kept only if the lighthouse answers there; restart
    /// meshd to apply
    LighthouseAddress {
        #[arg(value_name = "HOST:PORT")]
        address: String,
        /// Seconds to wait for the answer
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
        /// How to try it: UDP unless this machine is set to TCP only
        #[arg(long, value_name = "auto|udp|tcp")]
        transport: Option<TransportMode>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Show peers and paths
    Status(NodeDir),
    /// Check that this machine can create the mesh interface: creates one,
    /// removes it, and prints its kind (`tun` or `veth`). Exit status 78:
    /// it cannot
    ProbeDevice(NodeDir),
    /// Remove the veth pair a killed `meshd up` left behind (for uninstall)
    #[command(hide = true)]
    RemoveDevice(NodeDir),
}

#[derive(Subcommand)]
enum LighthouseCommand {
    /// Create the CA and lighthouse identity
    Init {
        /// Mesh network, e.g. 10.77.0.0/24
        #[arg(long)]
        network: String,
        /// Public host:port of this lighthouse
        #[arg(long)]
        endpoint: String,
        /// Padding of DATA datagrams for the whole mesh: 0 (off), a number
        /// N from 2 to 1472 (round every datagram up to a multiple of N
        /// bytes) or `mtu` (one constant size). Written to mesh.toml;
        /// the lighthouse applies it and tells every node that does not set
        /// its own `pad_data`
        #[arg(long, value_name = "N|mtu", value_parser = parse_pad_arg)]
        pad_data: Option<PadData>,
        /// Enable the TCP fallback: listen on this TCP port (0.0.0.0) and put
        /// `?tcp=PORT` in the join string. Written to mesh.toml as
        /// `listen_tcp`. Port 443 is the usual choice
        #[arg(long, value_name = "PORT")]
        tcp_port: Option<u16>,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Print the join string again (it is a secret: see INSTALL.md)
    JoinString {
        /// Leave out the `?tcp=` suffix, for a 0.3 node (which rejects a
        /// join string that has one and so cannot use the TCP fallback)
        #[arg(long)]
        no_tcp: bool,
        /// Leave the HTTPS fallback's address out, for a computer whose meshd
        /// is older than 0.7.0 (it refuses a string with it)
        #[arg(long)]
        no_web: bool,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Replace the mesh secret by a new one. Online nodes switch by
    /// themselves; the old secret stays accepted for the grace period
    RotateSecret {
        #[command(flatten)]
        rotation: RotationArgs,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Sign again the certificates that are due: for the computers that asked
    /// (`pending/*.renew`, made when a due one connects) and the lighthouse's
    /// own. Run once a day by meshd-renew.timer
    Renew {
        /// Only say what would be done
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Move the mesh secret from an old place (`mesh.secret`, or a top-level
    /// `mesh.secrets`) to `secrets/mesh.secrets`. The lighthouse service runs
    /// this before it starts; the daemon itself reads only the new place
    Migrate {
        #[command(flatten)]
        dir: LhDir,
    },
    /// Show or change the TCP fallback of this lighthouse (mesh.toml):
    /// a port turns it on, `off` turns it off; keys, secrets and nodes stay.
    /// Restart the lighthouse to apply
    Tcp {
        #[arg(value_name = "PORT|off", value_parser = parse_tcp_arg)]
        set: Option<TcpArg>,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Show or change the HTTPS fallback of this lighthouse (mesh.toml): a
    /// web server such as Caddy hands one secret path to it. A domain turns
    /// it on, `off` turns it off. This changes meshd only; `meshd-setup
    /// --web` also configures Caddy
    Web {
        #[arg(value_name = "DOMAIN|off", conflicts_with = "new_path")]
        set: Option<String>,
        /// The loopback address the web server connects to
        #[arg(long, value_name = "127.0.0.1:PORT", requires = "set")]
        listen: Option<String>,
        /// Use this secret path: one that the web server already has
        #[arg(long, value_name = "/PATH", requires = "set")]
        path: Option<String>,
        /// Replace the secret path
        #[arg(long)]
        new_path: bool,
        /// Turn it on, or keep it on, without telling nodes the address yet
        #[arg(long, conflicts_with = "announce")]
        hold: bool,
        /// Tell nodes the address (after `--hold`)
        #[arg(long, conflicts_with = "new_path")]
        announce: bool,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Write the whole state directory (CA key included) to one new file,
    /// encrypted with a password
    Backup {
        file: PathBuf,
        /// Read the password from the first line of this file instead of
        /// asking for it
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Put a backup into an empty state directory. The lighthouse it was
    /// made on must stay off
    Restore {
        file: PathBuf,
        /// Read the password from the first line of this file instead of
        /// asking for it
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Change the public address that new join strings give (computers that
    /// have joined keep theirs: see `meshd lighthouse-address`)
    Endpoint {
        #[arg(value_name = "HOST:PORT")]
        address: String,
        #[command(flatten)]
        dir: LhDir,
    },
    /// Run the lighthouse daemon
    Run {
        /// UDP address to listen on. A port below 1024, the default
        /// included, needs root or CAP_NET_BIND_SERVICE
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddrV4,
        /// Padding of the DATA datagrams this lighthouse sends, relayed
        /// ones included, and the mesh-wide default it tells nodes: 0, a
        /// number from 2 to 1472, or `mtu`. Overrides `pad_data` in
        /// mesh.toml
        #[arg(long, value_name = "N|mtu", value_parser = parse_pad_arg)]
        pad_data: Option<PadData>,
        /// TCP address to listen on for the TCP fallback (repeatable).
        /// Default: what mesh.toml offers (`listen_tcp`, else `tcp_port` on
        /// 0.0.0.0, which `init --tcp-port` writes); nothing if it offers
        /// none. Port 443 needs root or CAP_NET_BIND_SERVICE; if the bind
        /// fails the lighthouse keeps serving UDP and retries
        #[arg(long, value_name = "ADDR:PORT")]
        listen_tcp: Vec<SocketAddrV4>,
        /// Do not listen for TCP, whatever mesh.toml offers (join strings
        /// still advertise it: see `join-string --no-tcp`)
        #[arg(long, conflicts_with = "listen_tcp")]
        no_tcp: bool,
        #[command(flatten)]
        dir: LhDir,
    },
}

/// The argument of `lighthouse tcp`.
#[derive(Clone, Copy, Debug)]
struct TcpArg(Option<u16>);

fn parse_tcp_arg(s: &str) -> std::result::Result<TcpArg, String> {
    if s == "off" {
        return Ok(TcpArg(None));
    }
    match s.parse::<u16>() {
        Ok(n) if n != 0 => Ok(TcpArg(Some(n))),
        _ => Err("a port from 1 to 65535, or `off`".into()),
    }
}

/// `lighthouse tcp`: what mesh.toml says now. The installer reads these lines.
fn print_tcp(dir: &std::path::Path) -> Result<()> {
    let mesh = ca::load_mesh(dir)?;
    let listen = mesh.listen_tcp_default()?;
    if listen.is_empty() {
        outln!("tcp: off");
        return Ok(());
    }
    outln!("tcp: on");
    for a in listen {
        outln!("listen: {a}");
    }
    if let Some(n) = mesh.advertised_tcp() {
        outln!("advertise: {n}");
    }
    Ok(())
}

fn print_web(dir: &std::path::Path) -> Result<()> {
    let Some(w) = ca::load_mesh(dir)?.web.filter(|w| !w.off) else {
        outln!("web: off");
        return Ok(());
    };
    w.check()?;
    outln!("web: on");
    outln!("domain: {}", w.domain);
    if let Some(p) = w.port {
        outln!("port: {p}");
    }
    outln!("path: {}", w.path);
    if let Some(p) = &w.previous_path {
        outln!("previous: {p}");
    }
    outln!("listen: {}", w.listen);
    outln!("announce: {}", if w.announce { "yes" } else { "no" });
    Ok(())
}

fn parse_grace_arg(s: &str) -> std::result::Result<u64, String> {
    meshd::secrets::parse_grace(s)
}

fn parse_pad_arg(s: &str) -> std::result::Result<PadData, String> {
    s.parse()
}

fn parse_cidr_arg(s: &str) -> std::result::Result<(Ipv4Addr, u8), String> {
    parse_cidr(s).map_err(|e| e.to_string())
}

/// The join string from the command line: `-` for standard input, a file, or
/// the argument itself.
fn read_join_arg(arg: Option<String>, file: Option<PathBuf>) -> Result<String> {
    match (arg.as_deref(), file) {
        (Some("-"), None) => enroll::read_join_string_stdin(),
        (Some(s), None) => Ok(s.to_owned()),
        (None, Some(path)) => enroll::read_join_string_file(&path),
        _ => Err(Error::state(
            "give the join string as `-` (standard input), --join-string-file PATH, or as an \
             argument",
        )),
    }
}

fn print_rotation(r: &ca::Rotation, grace_secs: u64, running: ca::Running) {
    let set = &r.secrets;
    outln!("Rotated the mesh secret: now epoch {}.", set.epoch());
    match set.previous_not_after() {
        Some(until) => outln!(
            "The previous secret (epoch {}) is accepted until {} ({} from now). Nodes that are \
             online get the new one from the lighthouse within seconds, without re-enrolling; \
             a node that stays offline longer than that must run `meshd rekey` with the join \
             string below. {}",
            set.epoch() - 1,
            meshd::cert::format_time(until),
            meshd::secrets::describe_secs(grace_secs),
            match running {
                ca::Running::No =>
                    "No lighthouse daemon seems to be running on this directory: \
                                    nodes hear of the new secret when it is started.",
                _ => "",
            }
        ),
        None => {
            outln!(
                "WARNING: --grace 0: the previous secret is not accepted any more, at this \
                 moment."
            );
            match running {
                ca::Running::Yes => outln!(
                    "The lighthouse daemon is running: it sends the new secret to every node \
                     that is online right now (three copies over a few seconds). Every node \
                     that is offline, or misses it, is cut off until `meshd rekey` is run on \
                     it with the join string below. That includes a resting (stealth) node \
                     whose idle connection its router has dropped."
                ),
                ca::Running::No => outln!(
                    "NO lighthouse daemon seems to be running on this directory, so NO node \
                     will be told: EVERY node is cut off until `meshd rekey` is run on it with \
                     the join string below."
                ),
                ca::Running::Unknown => outln!(
                    "This could not tell whether a lighthouse daemon is running on this \
                     directory (one started by an older meshd cannot be told). If none is, NO \
                     node will be told and EVERY node needs `meshd rekey` with the join string \
                     below; if one is, every node that is offline or misses the new secret \
                     does."
                ),
            }
        }
    }
    outln!(
        "The running lighthouse picks the change up within a second or two; a lighthouse that is \
         not running starts with it.\n\nNew join string (a SECRET; give it to new machines, \
         and to nodes that need `meshd rekey`):\n\n  {}\n",
        r.join_string
    );
}

fn describe(c: &Cert) -> String {
    let mut extras = Vec::new();
    if c.exit {
        extras.push("exit".to_owned());
    }
    for (ip, p) in &c.routes {
        extras.push(format_cidr(*ip, *p));
    }
    format!(
        "{:<20} {:<15} serial {:<4} {}{}",
        c.name,
        c.ip,
        c.serial,
        c.validity(now_unix()),
        if extras.is_empty() {
            String::new()
        } else {
            format!("  [{}]", extras.join(" "))
        }
    )
}

/// The password of a backup: from `file`, else asked on the terminal, twice
/// when it is new. Never from the command line.
fn backup_password(
    file: Option<&std::path::Path>,
    twice: bool,
) -> Result<zeroize::Zeroizing<String>> {
    if let Some(path) = file {
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| Error::state(format!("{}: {e}", path.display())))?,
        );
        return Ok(zeroize::Zeroizing::new(
            text.lines().next().unwrap_or_default().to_owned(),
        ));
    }
    let ask = |prompt| {
        platform::sys::read_password(prompt).map_err(|e| {
            Error::state(match e.kind() {
                std::io::ErrorKind::Interrupted | std::io::ErrorKind::UnexpectedEof => {
                    "given up; nothing was done".to_owned()
                }
                _ => {
                    format!("cannot ask for the password ({e}); give it with --password-file FILE")
                }
            })
        })
    };
    if !twice {
        return ask("Password of the backup: ");
    }
    let mut tries = 1;
    loop {
        let password = ask("Password of the backup: ")?;
        let min = meshd::backup::MIN_PASSWORD_CHARS;
        let wrong = if password.chars().count() < min {
            format!("the password must have at least {min} characters")
        } else if *ask("The same again: ")? != *password {
            "the two passwords differ".to_owned()
        } else {
            return Ok(password);
        };
        if tries == PASSWORD_TRIES {
            return Err(Error::state(wrong));
        }
        errln!("meshd: {wrong}");
        tries += 1;
    }
}

/// How often a password typed at the terminal is asked for before giving up.
const PASSWORD_TRIES: u32 = 3;

fn warn_renewal_overdue(dir: &std::path::Path) {
    if let Some(warning) = ca::renewal_overdue(dir, now_unix()) {
        errln!("meshd: {warning}");
    }
}

fn probe(mode: DeviceMode) -> Result<&'static str> {
    // a Ctrl-C between making and removing the test pair would leave it
    platform::signals::defer(|| {
        platform::devsel::probe(mode, Os::current(), Arc::new(SystemRunner))
    })?
}

/// Before asking the lighthouse for a certificate: say so if `meshd up` will
/// not work on this machine. (Only root can tell.)
fn warn_if_no_device() {
    if !platform::sys::is_root() {
        return;
    }
    if let Err(e @ Error::NoDevice(_)) = probe(DeviceMode::Auto) {
        errln!(
            "meshd: warning: {e}\nmeshd: you can still join, but `meshd up` will not work \
             until this is fixed."
        );
    }
}

fn run(cli: Cli) -> Result<()> {
    // before anything is opened: what another process holds open, it keeps
    let may_read_ca_key = match &cli.command {
        Command::Lighthouse { command } => !matches!(command, LighthouseCommand::Run { .. }),
        // (`list` records what connected since a restore, and may sign for it)
        Command::Approve { .. } | Command::Revoke { .. } | Command::List(_) => true,
        _ => false,
    };
    if may_read_ca_key {
        platform::sys::keep_from_other_processes();
    }
    if let Some(path) = &cli.https_test_root {
        let pem = std::fs::read(path)
            .map_err(|e| Error::state(format!("cannot read {}: {e}", path.display())))?;
        meshd::webtls::set_test_root(&pem).map_err(|e| Error::state(e.to_string()))?;
    }
    match cli.command {
        Command::Lighthouse { command } => match command {
            LighthouseCommand::Init {
                network,
                endpoint,
                pad_data,
                tcp_port,
                dir,
            } => {
                let join = ca::init_full(&dir.dir, &network, &endpoint, pad_data, tcp_port)?;
                outln!("Lighthouse initialised in {}", dir.dir.display());
                outln!("Join string (give this to new machines):\n\n  {join}\n");
                outln!(
                    "The join string is a SECRET: it holds the mesh secret that makes meshd's \
                     traffic look like random bytes, and anyone who has it can reach the \
                     enrollment endpoint (approval is still yours). Hand it over privately; \
                     print it again with `meshd lighthouse join-string`."
                );
                Ok(())
            }
            LighthouseCommand::JoinString {
                no_tcp,
                no_web,
                dir,
            } => {
                outln!("{}", ca::join_string_with(&dir.dir, !no_tcp, !no_web)?);
                Ok(())
            }
            LighthouseCommand::RotateSecret { rotation, dir } => {
                let grace = rotation.grace();
                let running = ca::lighthouse_running(&dir.dir);
                let r = ca::rotate_secret(&dir.dir, grace, rotation.force)?;
                print_rotation(&r, grace, running);
                Ok(())
            }
            LighthouseCommand::Backup {
                file,
                password_file,
                dir,
            } => {
                // (do not ask for a password where there is nothing to back up)
                ca::load_mesh(&dir.dir)?;
                let password = backup_password(password_file.as_deref(), true)?;
                let skipped = meshd::backup::backup(&dir.dir, &file, &password)?;
                if !skipped.is_empty() {
                    errln!("meshd: not in the backup: {}", skipped.join(", "));
                }
                outln!(
                    "Wrote {} and read it back. It holds the CA key: keep it, and the \
                     password, somewhere safe and off this server. Take a new one after \
                     you approve or revoke a computer.",
                    file.display()
                );
                Ok(())
            }
            LighthouseCommand::Restore {
                file,
                password_file,
                dir,
            } => {
                let mut tries = 1;
                let made = loop {
                    let password = backup_password(password_file.as_deref(), false)?;
                    match meshd::backup::restore(&dir.dir, &file, &password) {
                        // typed wrong: ask again
                        Err(e)
                            if password_file.is_none()
                                && tries < PASSWORD_TRIES
                                && e.to_string().contains(meshd::backup::WRONG_PASSWORD) =>
                        {
                            errln!("meshd: {}", meshd::backup::WRONG_PASSWORD);
                            tries += 1;
                        }
                        done => break done?,
                    }
                };
                let unknown = made.unknown;
                let made = format_date(made.created);
                outln!(
                    "Restored the backup of {made} into {}.\n\
                     - The lighthouse it was made on must stay off: what one of two revokes, \
                     the other does not know of.\n\
                     - What was done there after {made} is not known here. A computer you \
                     revoked since is let in at once: revoke it again. One you approved or \
                     that renewed since is recorded here when it connects (`meshd list`).",
                    dir.dir.display()
                );
                if !unknown.is_empty() {
                    outln!(
                        "Put back as well, though this meshd does not know them: {}",
                        unknown.join(", ")
                    );
                }
                Ok(())
            }
            LighthouseCommand::Endpoint { address, dir } => {
                if ca::set_endpoint(&dir.dir, &address)? {
                    outln!(
                        "New join strings give {address}. If the port changed, the \
                         lighthouse must listen on it too: sudo meshd-setup --lighthouse \
                         {address}"
                    );
                }
                Ok(())
            }
            LighthouseCommand::Renew { dry_run, dir } => {
                for r in ca::renew(&dir.dir, dry_run)? {
                    let name = r.name;
                    match r.outcome {
                        ca::RenewOutcome::Renewed { serial, not_after } => outln!(
                            "{name}: renewed, serial {serial}, valid until {}",
                            format_date(not_after)
                        ),
                        ca::RenewOutcome::Due { not_after } => outln!(
                            "{name}: would be renewed (valid until {})",
                            format_date(not_after)
                        ),
                        ca::RenewOutcome::Refused(why) => outln!("{name}: not renewed: {why}"),
                    }
                }
                Ok(())
            }
            LighthouseCommand::Migrate { dir } => {
                if ca::migrate_secrets(&dir.dir)? {
                    outln!(
                        "Moved the mesh secret to {}.",
                        meshd::secrets::path(&dir.dir).display()
                    );
                }
                Ok(())
            }
            LighthouseCommand::Tcp { set, dir } => {
                let Some(TcpArg(port)) = set else {
                    return print_tcp(&dir.dir);
                };
                let change = ca::set_tcp(&dir.dir, port)?;
                if !change.dropped.is_empty() {
                    errln!(
                        "meshd: note: removed these other listen_tcp addresses: {}",
                        change.dropped.join(", ")
                    );
                }
                print_tcp(&dir.dir)?;
                if change.changed {
                    errln!("meshd: restart the lighthouse to apply this");
                }
                Ok(())
            }
            LighthouseCommand::Web {
                set,
                listen,
                path,
                new_path,
                hold,
                announce,
                dir,
            } => {
                let change = match set {
                    Some(s) if s == "off" => Some(WebChange::Off),
                    Some(domain) => Some(WebChange::On {
                        domain,
                        listen,
                        path,
                        hold,
                    }),
                    None => new_path.then_some(WebChange::NewPath),
                };
                let restart = matches!(change, Some(WebChange::On { .. } | WebChange::Off));
                let mut changed = match change {
                    Some(c) => ca::set_web(&dir.dir, c)?,
                    None => false,
                };
                let restart = restart && changed;
                if announce || (hold && !restart) {
                    changed |= ca::set_web(&dir.dir, WebChange::Announce(announce))?;
                }
                print_web(&dir.dir)?;
                if changed && new_path {
                    errln!(
                        "meshd: the old path stays in use until the web server has the new \
                         one: sudo meshd-setup --web DOMAIN (or edit it yourself, then: meshd \
                         lighthouse web --announce)"
                    );
                } else if restart {
                    errln!("meshd: restart the lighthouse to apply this");
                }
                Ok(())
            }
            LighthouseCommand::Run {
                listen,
                pad_data,
                listen_tcp,
                no_tcp,
                dir,
            } => {
                let mut opts = LighthouseOpts::new(dir.dir.clone(), listen);
                opts.pad_data = pad_data;
                if no_tcp && ca::load_mesh(&dir.dir)?.advertised_tcp().is_some() {
                    errln!(
                        "meshd: note: --no-tcp: this mesh's join strings still advertise TCP \
                         (`meshd lighthouse join-string --no-tcp` prints one without)"
                    );
                }
                opts.web = ca::load_mesh(&dir.dir)?.web.filter(|w| !w.off);
                opts.listen_tcp = if no_tcp {
                    Vec::new()
                } else if listen_tcp.is_empty() {
                    ca::load_mesh(&dir.dir)?.listen_tcp_default()?
                } else {
                    listen_tcp
                };
                meshd::platform::run_lighthouse(opts)
            }
        },
        Command::Pending(d) => {
            let (reqs, bad) = ca::list_pending_and_bad(&d.dir)?;
            for why in &bad {
                errln!("meshd: left out: {why}");
            }
            if reqs.is_empty() {
                outln!("No pending requests.");
            }
            let now = now_unix();
            for r in reqs {
                outln!(
                    "{:<20} code {}  from {}  {}s ago",
                    r.name,
                    r.code(),
                    r.source,
                    now.saturating_sub(r.requested_at)
                );
            }
            Ok(())
        }
        Command::Approve {
            name,
            ip,
            routes,
            exit,
            days,
            code,
            again,
            dir,
        } => {
            let cert = ca::approve(
                &dir.dir,
                &name,
                ApproveOpts {
                    ip,
                    routes,
                    exit,
                    days,
                    expect_code: code,
                    again,
                },
            )?;
            outln!("Issued: {}", describe(&cert));
            outln!(
                "Signed the key with verification code {}",
                verification_code(&cert.name, &cert.pubkey)
            );
            // it is due for too short a time for the daily run to catch it
            if days < 7 {
                errln!(
                    "meshd: note: a certificate for less than 7 days is not renewed in time; \
                     approve the computer again when it runs out"
                );
            }
            warn_renewal_overdue(&dir.dir);
            Ok(())
        }
        Command::Deny { name, dir } => {
            ca::deny(&dir.dir, &name)?;
            outln!("Denied {name}.");
            Ok(())
        }
        Command::Revoke {
            name,
            rotate_secret,
            accept_missing_crl,
            rotation,
            dir,
        } => {
            if !rotate_secret && (rotation.force || rotation.grace.is_some()) {
                return Err(Error::state(
                    "--grace and --force only apply together with --rotate-secret",
                ));
            }
            if rotate_secret {
                let grace = rotation.grace();
                let running = ca::lighthouse_running(&dir.dir);
                let (crl, r) = ca::revoke_and_rotate_with(
                    &dir.dir,
                    &name,
                    grace,
                    rotation.force,
                    accept_missing_crl,
                )?;
                outln!(
                    "Revoked {name}; revocation list is now version {}.",
                    crl.version
                );
                print_rotation(&r, grace, running);
                return Ok(());
            }
            let crl = ca::revoke_with(&dir.dir, &name, accept_missing_crl)?;
            outln!(
                "Revoked {name}; revocation list is now version {}.",
                crl.version
            );
            Ok(())
        }
        Command::List(d) => {
            if let Err(e) = ca::take_in(&d.dir) {
                errln!(
                    "meshd: computers that connected since the restore are not recorded yet \
                     (`sudo meshd list` does it): {e}"
                );
            }
            let issued = ca::list_issued(&d.dir)?;
            if issued.is_empty() {
                outln!("No certificates issued.");
            }
            let replaced = ca::list_superseded(&d.dir).unwrap_or_default();
            for c in issued {
                // a computer on 0.8 or older never takes the new certificate
                let earlier = replaced
                    .iter()
                    .filter(|o| o.name == c.name && o.kind == c.kind && o.not_after >= now_unix())
                    .map(|o| o.not_after)
                    .max()
                    .map(|t| format!("  (the earlier one ends {})", format_date(t)))
                    .unwrap_or_default();
                outln!("{}{earlier}", describe(&c));
            }
            if let Some(day) = ca::restored_on(&d.dir) {
                errln!(
                    "meshd: this lighthouse was restored from a backup on {}: computers \
                     approved since the backup appear here when they connect",
                    format_date(day)
                );
            }
            // (on stderr: scripts read the list)
            if let Ok(lh) = ca::load_lighthouse_cert(&d.dir) {
                if lh.expiry_warning(now_unix()) {
                    errln!(
                        "meshd: the lighthouse's certificate: {}",
                        lh.validity(now_unix())
                    );
                }
            }
            warn_renewal_overdue(&d.dir);
            Ok(())
        }
        Command::Join {
            join_string,
            join_string_file,
            name,
            poll_ms,
            timeout_secs,
            transport,
            dir,
        } => {
            let join_string = read_join_arg(join_string, join_string_file)?;
            let mut opts = JoinOpts::new(&join_string, &name, dir.dir.clone());
            opts.poll_interval = Duration::from_millis(poll_ms.max(1));
            opts.timeout = Duration::from_secs(timeout_secs);
            opts.transport = transport;
            warn_if_no_device();
            let cert = enroll::join(&opts, |ev| match ev {
                JoinEvent::Code(code) => {
                    outln!("Verification code: {code}");
                    outln!(
                        "Waiting for approval. On the lighthouse, check that `meshd pending` \
                         shows this code, then run: meshd approve {name} --code {code}"
                    );
                }
                JoinEvent::Pending => outln!("The lighthouse has your request."),
                JoinEvent::NoReply => errln!("meshd: {}", enroll::NO_REPLY_HINT),
            })?;
            outln!(
                "Approved: {} is {} on the mesh (certificate expires {}).",
                cert.name,
                cert.ip,
                format_date(cert.not_after)
            );
            outln!("Wrote key, certificate and config to {}", dir.dir.display());
            Ok(())
        }
        Command::Rekey {
            join_string,
            join_string_file,
            offline,
            timeout,
            transport,
            dir,
        } => {
            let join_string = read_join_arg(join_string, join_string_file)?;
            let (outcome, note) = if offline {
                enroll::rekey_offline(&dir.dir, &join_string)?
            } else {
                outln!("Asking the lighthouse for the current mesh secret...");
                enroll::rekey_online(
                    &dir.dir,
                    &join_string,
                    Duration::from_secs(timeout.max(1)),
                    transport,
                )?
            };
            match outcome {
                enroll::RekeyOutcome::Installed {
                    from_epoch,
                    to_epoch,
                } => {
                    outln!(
                        "Installed mesh secret epoch {to_epoch} (was {}); the key, \
                         certificate and settings are unchanged.",
                        if from_epoch == 0 {
                            "none".to_owned()
                        } else {
                            format!("epoch {from_epoch}")
                        }
                    );
                    outln!(
                        "A running `meshd up` picks it up within a few seconds; otherwise it \
                         is used the next time meshd starts."
                    );
                }
                enroll::RekeyOutcome::AlreadyCurrent { epoch } => {
                    outln!("This machine already has mesh secret epoch {epoch}; nothing to do.");
                }
            }
            if let Some(n) = note {
                errln!("meshd: note: {n}");
            }
            Ok(())
        }
        Command::Up {
            exit_node,
            relay_only,
            stealth,
            tcp_fallback_secs,
            tcp_reprobe_secs,
            tcp_reprobe_cap_secs,
            dir,
        } => {
            meshd::platform::set_tcp_timing(
                tcp_fallback_secs.map(|s| Duration::from_secs(s.max(1))),
                tcp_reprobe_secs.map(|s| Duration::from_secs(s.max(1))),
                tcp_reprobe_cap_secs.map(|s| Duration::from_secs(s.max(1))),
            );
            meshd::platform::run_up(&dir.dir, exit_node, relay_only, stealth)
        }
        Command::RemoveDevice(d) => {
            if !platform::sys::is_root() {
                return Err(Error::state("`meshd remove-device` must run as root"));
            }
            meshd::platform::remove_leftovers(&d.dir)
        }
        Command::ProbeDevice(d) => {
            if !platform::sys::is_root() {
                return Err(Error::state("`meshd probe-device` must run as root"));
            }
            // a joined node's own `device` setting counts
            let path = config::config_path(&d.dir);
            let mode = if path.exists() {
                Config::load(&path)?.device
            } else {
                DeviceMode::Auto
            };
            let kind = probe(mode)?;
            outln!("{kind}");
            Ok(())
        }
        Command::LighthouseAddress {
            address,
            timeout,
            transport,
            dir,
        } => {
            let wait = Duration::from_secs(timeout);
            if enroll::move_lighthouse(&dir.dir, &address, wait, transport)? {
                outln!("The lighthouse answers at {address}; that is its address now.");
                errln!("meshd: restart meshd to apply this");
            } else {
                outln!("{address} is its address already; nothing to do.");
            }
            Ok(())
        }
        Command::LighthouseTcp { port, dir } => {
            if let Some(n) = port {
                if config::set_lighthouse_tcp(&dir.dir, n)? {
                    errln!("meshd: restart meshd to apply this");
                }
            }
            let cfg = Config::load(&config::config_path(&dir.dir))?;
            outln!("lighthouse tcp: {}", cfg.tcp_endpoint());
            Ok(())
        }
        Command::Stealth { set, dir } => {
            if let Some(v) = set {
                if config::set_stealth(&dir.dir, v == "on")? {
                    errln!("meshd: restart meshd to apply this");
                }
            }
            let cfg = Config::load(&config::config_path(&dir.dir))?;
            outln!("stealth: {}", if cfg.stealth { "on" } else { "off" });
            Ok(())
        }
        Command::Repair { set, dir } => {
            if let Some(v) = set {
                let mode = match v.as_str() {
                    "on" => RepairMode::On,
                    "off" => RepairMode::Off,
                    _ => RepairMode::Auto,
                };
                if config::set_repair(&dir.dir, mode)? {
                    errln!("meshd: restart meshd to apply this");
                }
            }
            let cfg = Config::load(&config::config_path(&dir.dir))?;
            outln!("repair: {}", cfg.repair.as_str());
            Ok(())
        }
        Command::Status(d) => {
            let cfg = Config::load(&config::config_path(&d.dir))?;
            let path = cfg.runtime_dir.join("status");
            let text = std::fs::read_to_string(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::state(format!(
                        "no status file at {}; is meshd running?",
                        path.display()
                    ))
                } else {
                    Error::Io(e)
                }
            })?;
            out!("{text}");
            let updated = text
                .lines()
                .find_map(|l| l.strip_prefix("updated: "))
                .and_then(|v| v.trim().parse::<u64>().ok());
            if let Some(u) = updated {
                let age = now_unix().saturating_sub(u);
                if age > STATUS_STALE_SECS {
                    errln!("meshd: warning: this status is {age}s old; is meshd still running?");
                }
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let result = run(Cli::parse());
    // A closed pipe on standard output is not an error (the work is done and
    // the output is simply not wanted); any other failure to write it is.
    let write_error = meshd::out::take_stdout_error();
    match result {
        Ok(()) => match write_error {
            None => ExitCode::SUCCESS,
            Some(e) => {
                errln!("meshd: error: cannot write to standard output: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            errln!("meshd: error: {e}");
            match e {
                Error::NoDevice(_) | Error::DirFormat(_) => ExitCode::from(EXIT_NO_DEVICE),
                _ => ExitCode::FAILURE,
            }
        }
    }
}
