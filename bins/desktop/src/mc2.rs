use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;

use concord_engine::{EventCapacities, HostProfile};

pub static RESTART: AtomicBool = AtomicBool::new(false);

pub fn limits(mut host: HostProfile) -> HostProfile {
    let small = NonZeroUsize::new(128).unwrap();
    host.resources.events = Some(EventCapacities {
        log: small,
        dns: small,
        events: small,
        connections: NonZeroUsize::new(1024).unwrap(),
    });
    host.resources.dns_cache_entries = NonZeroUsize::new(1024);
    host.resources.pool_chunks = Some(8);
    host
}

pub fn arguments(mut args: Vec<String>) -> Result<Vec<String>, &'static str> {
    let Some(first) = args.first() else {
        return Ok(args);
    };
    if !first.starts_with('-') || first == "--version" || first == "-v" {
        return Ok(args);
    }
    if args.len() == 7
        && args[0] == "-d"
        && args[2] == "-f"
        && args[4..] == ["1>/tmp/clash_run.log", "2>&1", "&"]
    {
        args.truncate(4);
    }
    let mut check = false;
    let mut file = false;
    let mut home = None;
    let mut tail = vec![String::new()];
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "-t" if !check => check = true,
            "-d" | "--directory" | "-c" | "-f" | "--config" => {
                let value = iter
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or("missing path")?;
                if flag == "-d" || flag == "--directory" {
                    home = Some(value.clone());
                    tail.push("-d".into());
                } else {
                    file = true;
                    tail.push("-c".into());
                }
                tail.push(value);
            }
            "--android" | "--document" => tail.push(flag),
            _ => return Err("unexpected MC2 argument"),
        }
    }
    if !file && let Some(home) = home {
        tail.extend(["-c".into(), format!("{home}/config.yaml")]);
    }
    tail[0] = if check { "-t" } else { "run" }.into();
    Ok(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_literal_guard_suffix_is_removed() {
        let parse = |s: &str| arguments(s.split_whitespace().map(str::to_owned).collect());
        assert_eq!(
            parse("-d home -f file 1>/tmp/clash_run.log 2>&1 &").unwrap(),
            ["run", "-d", "home", "-c", "file"]
        );
        assert!(parse("-d home -f file 1>/other 2>&1 &").is_err());
        assert!(parse("-d home -f file &").is_err());
        assert_eq!(
            parse("-d home -t -f file").unwrap(),
            ["-t", "-d", "home", "-c", "file"]
        );
    }
}
