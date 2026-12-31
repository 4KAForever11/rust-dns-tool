//! Run elevated. This test targets its own executable, loopback addresses only.
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    time::Duration,
};
fn main() {
    let exe = std::env::current_exe().unwrap();
    if std::env::args().nth(1).as_deref() == Some("hold") {
        let _guard = rustdns_wfp::Session::open(
            exe.to_str().unwrap(),
            &[
                ("127.0.0.1".parse().unwrap(), 32),
                ("::1".parse().unwrap(), 128),
            ],
        )
        .unwrap();
        println!("ready");
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(15));
        return;
    }
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("[::1]:0").unwrap();
    let probe = |l: &TcpListener| {
        TcpStream::connect_timeout(&l.local_addr().unwrap(), Duration::from_secs(1))
    };
    for l in [&a, &b] {
        drop(probe(l).unwrap());
    }
    let mut child = Command::new(exe)
        .arg("hold")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    if line.trim() != "ready" {
        let _ = child.wait();
        std::process::exit(11)
    }
    let blocked = [&a, &b]
        .iter()
        .all(|l| probe(l).err().and_then(|e| e.raw_os_error()) == Some(10013));
    child.kill().unwrap();
    child.wait().unwrap();
    if !blocked {
        std::process::exit(12)
    }
    for _ in 0..30 {
        if probe(&a).is_ok() && probe(&b).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::process::exit(13)
}
