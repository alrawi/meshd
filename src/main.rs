use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use meshd::ca::{self, ApproveOpts, DEFAULT_DAYS, DEFAULT_DIR};
use meshd::cert::{format_cidr, format_date, now_unix, parse_cidr, verification_code, Cert};
use meshd::{Error, Result};

const DEFAULT_NODE_DIR: &str = "/etc/meshd";

#[derive(Parser)]
#[command(
    name = "meshd",
    version,
    about = "Lightweight mesh overlay for your own computers"
)]
struct Cli {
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
        #[command(flatten)]
        dir: LhDir,
    },
    /// List issued certificates (VPS)
    List(LhDir),
    /// Request to join a mesh
    Join {
        /// meshd://host:port/<CA key>
        join_string: String,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Bring the mesh interface up
    Up {
        /// Route all traffic through this exit node
        #[arg(long)]
        exit_node: Option<String>,
        #[command(flatten)]
        dir: NodeDir,
    },
    /// Show peers and paths
    Status(NodeDir),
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
        #[command(flatten)]
        dir: LhDir,
    },
    /// Run the lighthouse daemon
    Run(LhDir),
}

fn parse_cidr_arg(s: &str) -> std::result::Result<(Ipv4Addr, u8), String> {
    parse_cidr(s).map_err(|e| e.to_string())
}

fn not_implemented(what: &str) -> Result<()> {
    Err(Error::state(format!("`{what}` is not implemented yet")))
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
        "{:<20} {:<15} serial {:<4} expires {}{}",
        c.name,
        c.ip,
        c.serial,
        format_date(c.not_after),
        if extras.is_empty() {
            String::new()
        } else {
            format!("  [{}]", extras.join(" "))
        }
    )
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Lighthouse { command } => match command {
            LighthouseCommand::Init {
                network,
                endpoint,
                dir,
            } => {
                let join = ca::init(&dir.dir, &network, &endpoint)?;
                println!("Lighthouse initialised in {}", dir.dir.display());
                println!("Join string (give this to new machines):\n\n  {join}\n");
                Ok(())
            }
            LighthouseCommand::Run(_) => not_implemented("lighthouse run"),
        },
        Command::Pending(d) => {
            let reqs = ca::list_pending(&d.dir)?;
            if reqs.is_empty() {
                println!("No pending requests.");
            }
            let now = now_unix();
            for r in reqs {
                println!(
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
                },
            )?;
            println!("Issued: {}", describe(&cert));
            println!(
                "Signed the key with verification code {}",
                verification_code(&cert.name, &cert.pubkey)
            );
            Ok(())
        }
        Command::Deny { name, dir } => {
            ca::deny(&dir.dir, &name)?;
            println!("Denied {name}.");
            Ok(())
        }
        Command::Revoke { name, dir } => {
            let crl = ca::revoke(&dir.dir, &name)?;
            println!(
                "Revoked {name}; revocation list is now version {}.",
                crl.version
            );
            Ok(())
        }
        Command::List(d) => {
            let issued = ca::list_issued(&d.dir)?;
            if issued.is_empty() {
                println!("No certificates issued.");
            }
            for c in issued {
                println!("{}", describe(&c));
            }
            Ok(())
        }
        Command::Join { .. } => not_implemented("join"),
        Command::Up { .. } => not_implemented("up"),
        Command::Status(_) => not_implemented("status"),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meshd: error: {e}");
            ExitCode::FAILURE
        }
    }
}
