use std::{env, fs, io::{self, Read, Write}, net::IpAddr, path::Path, process::{Command, Stdio}};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const ROLES: [&str; 4] = ["iran-master", "abroad-master", "iran-helper", "abroad-helper"];

fn ask(label: &str) -> Result<String> {
    print!("{label}: "); io::stdout().flush()?;
    let mut s = String::new();
    if io::stdin().read_line(&mut s)? == 0 { return Err("Input closed".into()); }
    Ok(s.trim().to_owned())
}
fn ip(label: &str) -> Result<IpAddr> { Ok(ask(label)?.parse()?) }
fn lines(s: &str) -> Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    for (n, line) in s.lines().enumerate() {
        let v = line.split('#').next().unwrap().trim();
        if v.is_empty() { continue; }
        let addr = v.parse().map_err(|_| format!("Invalid IP on line {}", n+1))?;
        if !ips.contains(&addr) { ips.push(addr); }
    }
    Ok(ips)
}
fn atomic(path: &str, data: &str) -> Result<()> {
    let tmp = format!("{path}.{}.tmp", std::process::id());
    fs::write(&tmp, data)?; fs::rename(tmp, path)?; Ok(())
}
fn entries(path: &str) -> Result<Vec<IpAddr>> {
    if !Path::new(path).exists() { return Ok(Vec::new()); }
    lines(&fs::read_to_string(path)?)
}
fn add(path: &str, addr: IpAddr) -> Result<()> {
    // One file per entry keeps concurrent registrations independent.
    fs::create_dir_all(path)?;
    atomic(&format!("{path}/{addr}"), "")
}
fn helpers() -> Result<Vec<IpAddr>> {
    let mut v = Vec::new();
    if Path::new("helpers").is_dir() {
        for item in fs::read_dir("helpers")? {
            if let Ok(ip) = item?.file_name().to_string_lossy().parse::<IpAddr>() { v.push(ip); }
        }
    }
    v.sort(); Ok(v)
}
fn ssh(host: IpAddr, args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new("ssh").args(["-T","-oBatchMode=yes","-oStrictHostKeyChecking=yes",
        "-oConnectTimeout=6","-oServerAliveInterval=10","-oServerAliveCountMax=2"])
        .arg(host.to_string()).arg("/usr/local/bin/tunnel-watch").args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let write = child.stdin.take().ok_or("Missing SSH input")?.write_all(input.as_bytes());
    let out = child.wait_with_output()?;
    if !out.status.success() { return Err(String::from_utf8_lossy(&out.stderr).trim().to_string().into()); }
    write?; Ok(String::from_utf8(out.stdout)?)
}
fn verify(host: IpAddr, role: &str) -> Result<()> {
    if ssh(host, &["role"], "")?.trim() != role { return Err(format!("Expected {role} at {host}").into()); }
    Ok(())
}
fn probe(peer: IpAddr, file: &str) -> Result<()> {
    let list = lines(file)?;
    let allowed = entries("allowed-dns.txt")?;
    match verify(peer, "abroad-helper") {
        Ok(()) => println!("SSH peer {peer}: verified"),
        Err(e) => println!("SSH peer {peer}: unconfirmed ({e})"),
    }
    for addr in list {
        if !allowed.contains(&addr) { println!("{addr}: skipped (not enrolled locally)"); continue; }
        let result = Command::new("dig").args([&format!("@{addr}"), "example.com.", "A",
            "+time=2", "+tries=1", "+noall", "+comments", "+answer", "+stats"]).output()?;
        let body = String::from_utf8_lossy(&result.stdout);
        let status = body.split("status: ").nth(1).and_then(|s| s.split(',').next()).unwrap_or("UNKNOWN");
        let answer = body.lines().any(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            f.len()==5 && f[0].eq_ignore_ascii_case("example.com.") && f[2]=="IN" && f[3]=="A" && f[4].parse::<std::net::Ipv4Addr>().is_ok()
        });
        let timing = body.lines().find_map(|s| s.strip_prefix(";; Query time: ")).unwrap_or("-");
        let state = if result.status.success() && status=="NOERROR" && answer { "A answer received" } else { "A answer unconfirmed" };
        println!("{addr}: {state}; DNS={status}; time={timing}");
    }
    Ok(())
}
fn abroad_master() -> Result<IpAddr> { Ok(fs::read_to_string("abroad-master")?.trim().parse()?) }
fn register_pair() -> Result<()> {
    let iran = ip("Iran helper IP")?;
    let abroad = ip("Abroad helper IP")?;
    if !helpers()?.contains(&iran) { return Err("Register the Iran helper first".into()); }
    let remote = lines(&ssh(abroad_master()?, &["list-abroad"], "")?)?;
    if !remote.contains(&abroad) { return Err("Register the abroad helper on its master first".into()); }
    fs::create_dir_all("pairs")?; atomic(&format!("pairs/{iran}"), &abroad.to_string())
}
fn escape(s: &str) -> String { s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;") }
fn status() -> Result<()> {
    let count = entries("dns.txt")?.len();
    println!("Workspace: {}", env::current_dir()?.display());
    println!("Abroad master: {}", abroad_master().map(|m| m.to_string()).unwrap_or_else(|_| "not configured".into()));
    println!("DNS list: {count} unique entries");
    let nodes = helpers()?;
    println!("Iran helpers: {}", nodes.len());
    for node in nodes {
        let path = format!("pairs/{node}");
        let peer = if Path::new(&path).exists() { fs::read_to_string(path)? } else { "unpaired".into() };
        println!("  {node} -> {peer}");
    }
    Ok(())
}
fn run_checks() -> Result<()> {
    let file = fs::read_to_string("dns.txt")?;
    if lines(&file)?.is_empty() { return Err("dns.txt is empty".into()); }
    let mut report = String::from("<!doctype html><html lang='fa' dir='rtl'><meta charset='utf-8'><title>گزارش پایش</title><h1>گزارش پایش کمکی‌های ایران</h1><p>پرس‌وجوی DNS مستقیم از کمکی ایران انجام شده است. وضعیت SSH اتصال به کمکی خارج را نشان می‌دهد.</p>");
    let nodes = helpers()?;
    if nodes.is_empty() { return Err("Register an Iran helper first".into()); }
    for node in nodes {
        let pair = format!("pairs/{node}");
        let result = (|| -> Result<String> {
            if !Path::new(&pair).exists() { return Err("No abroad helper assigned".into()); }
            let peer: IpAddr = fs::read_to_string(pair)?.trim().parse()?;
            ssh(node, &["probe", &peer.to_string()], &file)
        })().unwrap_or_else(|e| format!("Check incomplete: {e}"));
        report.push_str(&format!("<h2>{node}</h2><pre dir='ltr'>{}</pre>", escape(&result)));
    }
    atomic("tunnel_report.html", &(report + "</html>"))?;
    println!("Saved tunnel_report.html"); Ok(())
}
fn menu(role: &str) -> Result<()> {
    loop {
        println!("Role: {role}");
        if role.ends_with("master") { println!("1 Register helper   2 List helpers"); }
        if role=="iran-master" { println!("3 Set abroad master   4 Pair helpers   5 Run DNS checks   6 Show setup"); }
        if role=="iran-helper" { println!("1 Enroll a DNS resolver for local checks"); }
        let action = ask("Choice (0 exits)")?;
        let result = (|| -> Result<()> {
            match (role, action.as_str()) {
                (r,"1") if r.ends_with("master") => {
                    let host=ip("Helper IP")?;
                    verify(host, if r=="iran-master" {"iran-helper"} else {"abroad-helper"})?;
                    add("helpers",host)
                }
                (r,"2") if r.ends_with("master") => { for h in helpers()? { println!("{h}"); } Ok(()) }
                ("iran-master","3") => { let m=ip("Abroad master IP")?; verify(m,"abroad-master")?; atomic("abroad-master",&m.to_string()) }
                ("iran-master","4") => register_pair(),
                ("iran-master","5") => run_checks(),
                ("iran-master","6") => status(),
                ("iran-helper","1") => {
                    let addr=ip("Managed resolver IP")?;
                    let mut ips=entries("allowed-dns.txt")?;
                    if !ips.contains(&addr) { ips.push(addr); }
                    atomic("allowed-dns.txt",&ips.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))
                }
                (_,"0") => Ok(()),
                _ => Err("Invalid option".into()),
            }
        })();
        if action=="0" { return Ok(()); }
        if let Err(e)=result { eprintln!("{e}"); }
    }
}
fn serve_socks(exit_host: IpAddr, port: u16) -> Result<()> {
    if port == 0 {
        return Err("SOCKS port must be between 1 and 65535".into());
    }
    let bind = format!("127.0.0.1:{port}");
    eprintln!("Starting SSH SOCKS5 on {bind} via {exit_host} (Ctrl+C to stop)");
    let status = Command::new("ssh")
        .args([
            "-N", "-T", "-a", "-x", "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes", "-oExitOnForwardFailure=yes",
            "-oConnectTimeout=10", "-oServerAliveInterval=15",
            "-oServerAliveCountMax=3", "-oControlMaster=no", "-oControlPath=none",
            "-D", &bind,
        ])
        .arg(exit_host.to_string())
        .status()?;
    if !status.success() {
        return Err(format!("SSH SOCKS connection ended with {status}").into());
    }
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("socks") {
        return match args.as_slice() {
            [_, host] => serve_socks(host.parse()?, 10808),
            [_, host, port] => serve_socks(host.parse()?, port.parse()?),
            _ => Err("Usage: tunnel-watch socks EXIT_IP [LOCAL_PORT]".into()),
        };
    }
    let dir = env::var_os("TUNNEL_WATCH_DIR").map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env::var_os("HOME").unwrap_or_default()).join("tunnel-watch"));
    fs::create_dir_all(&dir)?; env::set_current_dir(&dir)?;
    if !Path::new("role").exists() && args.is_empty() {
        for (i,r) in ROLES.iter().enumerate() { println!("{} {r}",i+1); }
        let n: usize=ask("Select role")?.parse()?;
        let r=ROLES.get(n.checked_sub(1).ok_or("Invalid role")?).ok_or("Invalid role")?;
        atomic("role",r)?;
    }
    if args.is_empty() && !Path::new("dns.txt").exists() && fs::read_to_string("role")?.trim()=="iran-master" {
        fs::OpenOptions::new().write(true).create_new(true).open("dns.txt")?;
    }
    let role=fs::read_to_string("role")?; let role=role.trim();
    match args.as_slice() {
        [] => menu(role),
        [cmd] if cmd=="role" => { println!("{role}"); Ok(()) }
        [cmd] if cmd=="list-abroad" && role=="abroad-master" => { for h in helpers()? { println!("{h}"); } Ok(()) }
        [cmd,peer] if cmd=="probe" && role=="iran-helper" => {
            let mut s=String::new(); io::stdin().read_to_string(&mut s)?; probe(peer.parse()?,&s)
        }
        _ => Err("Command unavailable for this role".into())
    }
}
fn main() { if let Err(e)=run() { eprintln!("{e}"); std::process::exit(1); } }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn list_format() { assert_eq!(lines("192.0.2.1 # local\n\n192.0.2.1").unwrap().len(),1); assert!(lines("invalid").is_err()); }
    #[test] fn report_escape() { assert_eq!(escape("<x&>"),"&lt;x&amp;&gt;"); }
}
