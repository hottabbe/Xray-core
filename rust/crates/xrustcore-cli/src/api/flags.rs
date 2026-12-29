use std::{ffi::OsString, time::Duration};

use crate::{CliError, CliResult, Flag, write_line};

const USAGE: &str = "Usage: xrustcore api <command> [arguments]
Call the Xray gRPC management API.

    stats, statsquery, statssys
    statsonline, statsonlineiplist, statsgetallonlineusers
    adi, rmi, lsi, ado, rmo, lso
    adu, rmu, inbounduser, inboundusercount
    adrules, rmrules, lsrules, sib, bi, bo
    restartlogger, observatory

Shared flags: -s, -server 127.0.0.1:8080; -t, -timeout 3 (seconds); -json
Run 'xrustcore help api <command>' for details.";

fn usage(command: &str) -> Result<String, CliError> {
    let args = match command {
        "stats" => "[-name counter] [-reset]",
        "statsquery" => "[-pattern substring] [-reset]",
        "statsonline" => "[-email email]",
        "statsonlineiplist" => "-email email | -all [-include-traffic] [-reset]",
        "statssys"
        | "statsgetallonlineusers"
        | "restartlogger"
        | "observatory"
        | "lso"
        | "lsrules" => "",
        "lsi" => "[-isOnlyTags=true]",
        "inbounduser" => "-tag tag [-email email]",
        "inboundusercount" => "-tag tag",
        "bi" => "[-json] [balancer]...",
        "bo" => "-b balancer <outboundTag | -r>",
        "adi" | "ado" | "adu" => "<config.json | stdin:>...",
        "rmi" | "rmo" => "<config.json | stdin: | tag>...",
        "rmu" => "-tag tag <email>...",
        "adrules" => "[-append] <config.json | stdin:>...",
        "rmrules" => "[ruleTag]...",
        "sib" => "-outbound tag [-inbound tag] [-ruletag sourceIpBlock] [-reset] <ip>...",
        _ => return Err(CliError::Usage(USAGE.into())),
    };
    Ok(format!(
        "Usage: xrustcore api {command} [-s 127.0.0.1:8080] [-t 3] {args}\n\
        -s, -server: gRPC endpoint; -t, -timeout: timeout in seconds."
    ))
}

pub(crate) fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] => write_line(usage(&cmd.to_string_lossy())?),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

#[derive(Default)]
pub(super) struct Options<'a> {
    pub command: &'a str,
    pub server: &'a str,
    pub timeout: Duration,
    pub json: bool,
    pub name: &'a str,
    pub pattern: &'a str,
    pub reset: bool,
    pub email: &'a str,
    pub all: bool,
    pub traffic: bool,
    pub tag: &'a str,
    pub only_tags: bool,
    pub balancer: &'a str,
    pub remove: bool,
    pub append: bool,
    pub inbound: &'a str,
    pub outbound: &'a str,
    pub rule_tag: &'a str,
    pub args: Vec<String>,
}

impl<'a> Options<'a> {
    pub(super) fn parse(args: &'a [OsString]) -> Result<Self, CliError> {
        let Some((cmd, mut args)) = args.split_first() else {
            return Err(CliError::Usage(USAGE.into()));
        };
        let command = cmd.to_str().unwrap_or_default();
        let help = usage(command)?;
        let mut opts = Self {
            command,
            server: "127.0.0.1:8080",
            timeout: Duration::from_secs(3),
            rule_tag: "sourceIpBlock",
            ..Default::default()
        };
        while let Some(flag) = Flag::next(&mut args, USAGE)? {
            match (command, flag.name) {
                (_, "h" | "help") => return Err(CliError::Usage(help)),
                (_, "s" | "server") => opts.server = flag.string(&mut args)?,
                (_, "t" | "timeout") => {
                    let value = flag.string(&mut args)?;
                    let seconds = value.parse::<i64>().map_err(|_| {
                        CliError::Usage(format!(
                            "invalid value {value:?} for flag -{}: parse error\n{help}",
                            flag.name
                        ))
                    })?;
                    opts.timeout = Duration::from_secs(seconds.max(0) as u64);
                }
                (_, "json") => opts.json = flag.boolean()?,
                ("stats", "name") => opts.name = flag.string(&mut args)?,
                ("statsquery", "pattern") => opts.pattern = flag.string(&mut args)?,
                ("stats" | "statsquery" | "statsonlineiplist" | "sib", "reset") => {
                    opts.reset = flag.boolean()?
                }
                ("statsonline" | "statsonlineiplist" | "inbounduser", "email") => {
                    opts.email = flag.string(&mut args)?
                }
                ("statsonlineiplist", "all") => opts.all = flag.boolean()?,
                ("statsonlineiplist", "include-traffic") => opts.traffic = flag.boolean()?,
                ("inbounduser" | "inboundusercount" | "rmu", "tag") => {
                    opts.tag = flag.string(&mut args)?
                }
                // This flag is a string in Go, not a FlagSet bool.
                ("lsi", "isOnlyTags") => opts.only_tags = flag.string(&mut args)? == "true",
                ("bo", "b" | "balancer") => opts.balancer = flag.string(&mut args)?,
                ("bo", "r" | "remove") => opts.remove = flag.boolean()?,
                ("adrules", "append") => opts.append = flag.boolean()?,
                ("sib", "inbound") => opts.inbound = flag.string(&mut args)?,
                ("sib", "outbound") => opts.outbound = flag.string(&mut args)?,
                ("sib", "ruletag") => opts.rule_tag = flag.string(&mut args)?,
                _ => return Err(flag.unknown()),
            }
        }
        let error = match command {
            "statsonlineiplist" if opts.all && !opts.email.is_empty() => {
                "-all and -email are mutually exclusive"
            }
            "statsonlineiplist" if !opts.all && opts.email.is_empty() => {
                "either -all or -email must be specified"
            }
            "bo" if opts.balancer.is_empty() => "balancer tag not specified",
            "bo" if !opts.remove && args.is_empty() => "outbound tag not specified",
            "rmu" if opts.tag.is_empty() => "inbound tag not specified",
            _ => "",
        };
        if !error.is_empty() {
            return Err(CliError::Failure(error.into()));
        }
        opts.args = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        if args.is_empty() {
            match command {
                "bi" => {
                    write_line("set balancer tag")?;
                    opts.args.push(String::new());
                }
                "adi" | "ado" | "rmi" | "rmo" | "adrules" | "rmrules" | "sib" => {
                    write_line(if command == "ado" {
                        "Reading from STDIN"
                    } else {
                        "reading from stdin:"
                    })?;
                    opts.args.push("stdin:".into());
                }
                _ => {}
            }
        }
        Ok(opts)
    }
}
