//! Local DNS overrides. Parsing, regex compilation and persistence stay off the DNS path.
use arc_swap::ArcSwapOption;
use regex::bytes::{RegexSet, RegexSetBuilder};
use rustdns_core::{presets::AppStore, proxy_packet::IncomingQuery};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
};

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Config {
    pub enabled: bool,
    pub text: String,
}

#[derive(Clone)]
enum Action {
    Ip(IpAddr),
    Alias(String),
    Nx,
    Forward,
}
struct Rule {
    source: String,
    line: usize,
    pattern: String,
    action: Action,
}
impl Rule {
    fn label(&self) -> String {
        let action = match &self.action {
            Action::Ip(v) => v.to_string(),
            Action::Nx => "NX".into(),
            Action::Forward => "FW".into(),
            Action::Alias(v) => format!("CNAME → {v}"),
        };
        format!(
            "本地 {}#{} · {} · {}",
            self.source, self.line, self.pattern, action
        )
    }
}
#[derive(Default)]
struct Patterns {
    set: Option<RegexSet>,
    advanced: Vec<(usize, fancy_regex::Regex)>,
    rules: Vec<Rule>,
}
fn set(expr: &[String]) -> Result<RegexSet, regex::Error> {
    RegexSetBuilder::new(expr)
        .unicode(false)
        .case_insensitive(true)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(512 * 1024)
        .build()
}
impl Patterns {
    fn compile(&mut self, mut expr: Vec<String>) -> Result<(), String> {
        if expr.is_empty() {
            return Ok(());
        }
        if let Ok(s) = set(&expr) {
            self.set = Some(s);
            return Ok(());
        }
        for (index, e) in expr.iter_mut().enumerate() {
            if set(std::slice::from_ref(e)).is_ok() {
                continue;
            }
            let rule = &self.rules[index];
            if self.advanced.len() >= 64 {
                return Err("最多允许 64 条高级正则".into());
            }
            let re = fancy_regex::RegexBuilder::new(e)
                .case_insensitive(true)
                .backtrack_limit(10000)
                .delegate_size_limit(256 * 1024)
                .delegate_dfa_size_limit(128 * 1024)
                .build()
                .map_err(|err| format!("{}第 {} 行 · {err}", rule.source, rule.line))?;
            self.advanced.push((index, re));
            *e = r"\b\B".into();
        }
        self.set = Some(set(&expr).map_err(|_| "表达式集合过大，请精简规则")?);
        Ok(())
    }
    fn find(&self, name: &str, qtype: u16) -> Option<&Rule> {
        let hits = self.set.as_ref()?.matches(name.as_bytes());
        if self.advanced.is_empty() {
            return choose(hits.iter().map(|i| &self.rules[i]), qtype);
        }
        if name.len() > 253 {
            return None;
        }
        let mut ids = hits.iter().collect::<Vec<_>>();
        ids.extend(
            self.advanced
                .iter()
                .filter_map(|(i, r)| r.is_match(name).unwrap_or(false).then_some(*i)),
        );
        ids.sort_unstable();
        choose(ids.into_iter().map(|i| &self.rules[i]), qtype)
    }
}
fn choose<'a>(rules: impl Iterator<Item = &'a Rule>, qtype: u16) -> Option<&'a Rule> {
    let mut other = None;
    for r in rules {
        if let Action::Ip(ip) = r.action {
            if !matches!((qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))) {
                other.get_or_insert(r);
                continue;
            }
        }
        return Some(r);
    }
    other
}
#[derive(Default)]
pub struct Rules {
    exact: HashMap<String, Vec<Rule>>,
    glob: Patterns,
    regex: Patterns,
}
fn name(raw: &str, wild: bool) -> Result<String, String> {
    let s = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if s.len() > 253
        || s.split('.').any(|p| {
            p.is_empty()
                || p.len() > 63
                || !p.bytes().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, b'-' | b'_')
                        || (wild && matches!(c, b'*' | b'?'))
                })
        })
    {
        return Err(format!(
            "域名格式错误 · {}",
            raw.chars().take(100).collect::<String>()
        ));
    }
    Ok(s)
}
impl Rules {
    #[cfg(test)]
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_at(text, std::path::Path::new("."))
    }
    pub fn parse_at(text: &str, base: &std::path::Path) -> Result<Self, String> {
        let mut expanded = crate::rule_files::Expanded::default();
        expanded.expand(text, base, &mut vec![])?;
        let text = &expanded.text;
        if text.len() > MAX_BYTES {
            return Err("规则超过 4 MiB".into());
        }
        let mut out = Self::default();
        let (mut glob, mut regex) = (vec![], vec![]);
        let mut count = 0;
        for (idx, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let pos = expanded.sources.partition_point(|v| v.0 <= idx + 1);
            let (start, original, source) = &expanded.sources[pos - 1];
            let line = idx + 1 - start + original;
            let mut words = raw.split('#').next().unwrap_or_default().split_whitespace();
            let Some(first) = words.next() else { continue };
            let err = |s: &str| format!("{source}第 {line} 行 · {s}");
            let action = match first.to_ascii_uppercase().as_str() {
                "NX" | "NXDOMAIN" => Action::Nx,
                "FW" | "FORWARD" => Action::Forward,
                "CNAME" => {
                    let source = words
                        .next()
                        .ok_or_else(|| err("请填写 CNAME 别名 目标域名"))?;
                    let target = name(words.next().ok_or_else(|| err("缺少目标域名"))?, false)
                        .map_err(|s| err(&s))?;
                    if words.next().is_some()
                        || source.trim_end_matches('.').eq_ignore_ascii_case(&target)
                        || target.parse::<IpAddr>().is_ok()
                    {
                        return Err(err("请指定唯一且不同的目标域名"));
                    }
                    words = source.split_whitespace();
                    Action::Alias(target)
                }
                "@" => return Err(err("请填写 @ 文件路径")),
                _ => Action::Ip(
                    first
                        .parse()
                        .map_err(|_| err("行首应为 IPv4、IPv6、CNAME、NX 或 FW"))?,
                ),
            };
            if words.clone().next().is_none() {
                return Err(err("缺少匹配域名"));
            }
            for word in words {
                count += 1;
                if count > 100_000 || word.len() > 1024 {
                    return Err(err("最多 10 万条规则，单个表达式最多 1024 字节"));
                }
                let rule = Rule {
                    line,
                    source: source.clone(),
                    pattern: word.to_owned(),
                    action: action.clone(),
                };
                if let Some(s) = word.strip_prefix('/') {
                    let s = s.strip_suffix('/').unwrap_or(s);
                    if s.is_empty() {
                        return Err(err("正则表达式不能为空"));
                    }
                    regex.push(s.to_owned());
                    out.regex.rules.push(rule);
                } else if let Some(s) = word.strip_prefix('>') {
                    let d = name(s, false).map_err(|s| err(&s))?;
                    glob.push(format!(r"^(?:.+\.)?{}$", regex::escape(&d)));
                    out.glob.rules.push(rule);
                } else if word.contains(['*', '?']) {
                    let d = name(word, true).map_err(|s| err(&s))?;
                    glob.push(format!(
                        "^{}$",
                        regex::escape(&d).replace(r"\*", ".*").replace(r"\?", ".")
                    ));
                    out.glob.rules.push(rule);
                } else {
                    let d = name(word, false).map_err(|s| err(&s))?;
                    out.exact.entry(d).or_default().push(rule)
                }
            }
        }
        out.glob.compile(glob)?;
        out.regex.compile(regex)?;
        Ok(out)
    }
    fn find(&self, host: &str, qtype: u16) -> Option<&Rule> {
        self.exact
            .get(host)
            .and_then(|v| choose(v.iter(), qtype))
            .or_else(|| self.glob.find(host, qtype))
            .or_else(|| self.regex.find(host, qtype))
    }
    pub fn preview(&self, host: &str, qtype: u16) -> Result<String, String> {
        let host = name(host.trim(), false)?;
        Ok(self
            .find(&host, qtype)
            .map(Rule::label)
            .unwrap_or_else(|| "未命中本地规则，继续检查系统 Hosts 和上游".into()))
    }

    pub(crate) fn answer(
        &self,
        q: &IncomingQuery,
        hosts: impl Fn(&str) -> Option<IpAddr>,
    ) -> Option<Answer> {
        if q.qclass != 1 {
            return None;
        }
        let first = self.find(&q.qname, q.qtype)?;
        if matches!(first.action, Action::Forward) {
            return None;
        }
        let mut current = first;
        let mut aliases = vec![];
        let mut addr = None;
        let mut code = 0;
        loop {
            match &current.action {
                Action::Nx => {
                    code = 3;
                    break;
                }
                Action::Forward => break,
                Action::Ip(ip) => {
                    addr = Some(*ip);
                    break;
                }
                Action::Alias(target) => {
                    if aliases.len() >= 8
                        || target == &q.qname
                        || aliases.contains(&target.as_str())
                    {
                        code = 2;
                        aliases.clear();
                        break;
                    }
                    aliases.push(target.as_str());
                    if q.qtype == 5 {
                        break;
                    }
                    let Some(next) = self.find(target, q.qtype) else {
                        addr = hosts(target);
                        break;
                    };
                    current = next;
                }
            }
        }
        let ip =
            addr.filter(|ip| matches!((q.qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))));
        let mut answers = aliases.iter().map(|d| d.to_string()).collect::<Vec<_>>();
        if let Some(ip) = ip {
            answers.push(ip.to_string())
        }
        let wire = packet(q, &aliases, ip, code);
        Some(Answer {
            wire,
            answers,
            label: first.label(),
            rcode: match code {
                3 => "NXDOMAIN",
                2 => "SERVFAIL",
                _ => "NOERROR",
            },
        })
    }
}

pub(crate) struct Answer {
    pub wire: Vec<u8>,
    pub answers: Vec<String>,
    pub label: String,
    pub rcode: &'static str,
}
fn packet(q: &IncomingQuery, aliases: &[&str], ip: Option<IpAddr>, rcode: u8) -> Vec<u8> {
    let mut out = rustdns_core::proxy_packet::build_nodata_response(q);
    out[3] = (out[3] & 0xf0) | rcode;
    let mut offset = 12u16;
    let mut count = 0u16;
    let mut append = |kind: u16, data: &[u8]| {
        out.extend_from_slice(&(0xc000 | offset).to_be_bytes());
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        // Zero TTL avoids stale local answers after hot reload.
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        offset = out.len() as u16;
        out.extend_from_slice(data);
        count += 1;
    };
    for alias in aliases {
        let mut encoded = Vec::new();
        for label in alias.split('.') {
            encoded.push(label.len() as u8);
            encoded.extend_from_slice(label.as_bytes())
        }
        encoded.push(0);
        append(5, &encoded)
    }
    match ip {
        Some(IpAddr::V4(v)) => append(1, &v.octets()),
        Some(IpAddr::V6(v)) => append(28, &v.octets()),
        None => (),
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
}

pub(crate) type Hot = Arc<ArcSwapOption<Rules>>;
#[derive(Default)]
pub(crate) struct Controller(Mutex<Weak<ArcSwapOption<Rules>>>);
impl Controller {
    pub fn attach(&self, store: &AppStore) -> Result<Hot, String> {
        let mut slot = self.0.lock().map_err(|e| e.to_string())?;
        if let Some(active) = slot.upgrade() {
            return Ok(active);
        }
        let cfg = load(store)?;
        let active = Arc::new(ArcSwapOption::new(if cfg.enabled {
            Some(Arc::new(Rules::parse_at(&cfg.text, &store.base_dir)?))
        } else {
            None
        }));
        *slot = Arc::downgrade(&active);
        Ok(active)
    }
    pub fn save(&self, store: &AppStore, cfg: Config) -> Result<(), String> {
        let compiled = if cfg.enabled {
            Some(Arc::new(Rules::parse_at(&cfg.text, &store.base_dir)?))
        } else {
            None
        };
        let data = serde_json::to_vec(&cfg).map_err(|e| e.to_string())?;
        let slot = self.0.lock().map_err(|e| e.to_string())?;
        let path = store.base_dir.join("local_rules.json");
        let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
        fs::create_dir_all(&store.base_dir)
            .and_then(|_| fs::write(&tmp, data))
            .and_then(|_| fs::rename(&tmp, path))
            .map_err(|e| {
                let _ = fs::remove_file(tmp);
                format!("写入本地规则失败 · {e}")
            })?;
        if let Some(active) = slot.upgrade() {
            active.store(compiled)
        }
        Ok(())
    }
}
pub fn load(store: &AppStore) -> Result<Config, String> {
    match fs::read(store.base_dir.join("local_rules.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{spawn_proxy_listeners, AlertDispatcher, DnsProcessCorrelator, LiveRuntime};
    use rustdns_core::{
        dns_protocol::{build_dns_query, parse_dns_response, query_tcp, query_udp},
        models::{LocalProxyConfig, RecordType},
        proxy_packet::parse_incoming_query,
    };
    use std::time::Duration;
    use tokio::{
        net::{TcpListener, UdpSocket},
        sync::watch,
    };
    #[test]
    fn acrylic_priority_and_boundaries() {
        let rules=Rules::parse("\u{feff}# sample\r\nNX /^a.*$\r\n127.0.0.1 *.test *.local # shared\n::1 *.test\n192.0.2.1 app.test\nNX >dev.site\nFW ok.dev.site\nNX foo?.site").unwrap();
        for (host, typ, n) in [
            ("App.Test.", 1, 5),
            ("a.b.test", 1, 3),
            ("api.test", 28, 4),
            ("abc.com", 1, 2),
            ("foo1.site", 1, 8),
            ("dev.site", 1, 6),
            ("x.dev.site", 1, 6),
            ("ok.dev.site", 1, 7),
        ] {
            assert!(
                rules
                    .preview(host, typ)
                    .unwrap()
                    .contains(&format!("#{n} ")),
                "{host}"
            );
        }
        for host in ["test", "ztest", "foo12.site", "notdev.site"] {
            assert!(rules.find(host, 1).is_none())
        }
    }
    #[test]
    fn invalid_lines_are_not_silently_dropped() {
        for line in [
            "NX /[",
            "NX",
            "@ other.txt",
            "CNAME a a",
            "CNAME a 127.0.0.1",
            "NX a..b",
            "NX /",
            "127.bad a",
            "NX /(?=a",
        ] {
            assert!(Rules::parse(&format!("# comment\n{line}"))
                .err()
                .unwrap()
                .contains("第 2 行"))
        }
    }
    #[test]
    fn advanced_and_nested_files() {
        let d = std::env::temp_dir().join(format!("dns-files-{}", rand::random::<u64>()));
        fs::create_dir_all(d.join("子 目录")).unwrap();
        let main = d.join("main.txt");
        let nested = d.join("子 目录").join("rules.txt");
        fs::write(&main, "@ 子 目录/rules.txt").unwrap();
        fs::write(
            &nested,
            r"NX /^(?!ok\.)([a-z]+)\.\1\.test$
127.0.0.2 /(?<=abc)\.test$
NX /^abc",
        )
        .unwrap();
        let text = crate::rule_files::import(&main).unwrap();
        let rules = Rules::parse_at(&text, &d).unwrap();
        assert!(rules
            .preview("foo.foo.test", 1)
            .unwrap()
            .contains("rules.txt#1"));
        assert!(rules.find("ok.ok.test", 1).is_none());
        assert!(rules.preview("abc.test", 1).unwrap().contains("127.0.0.2"));
        fs::write(&nested, "@ ../main.txt").unwrap();
        assert!(Rules::parse_at(&text, &d)
            .err()
            .unwrap()
            .contains("循环引用"));
        fs::remove_file(nested).unwrap();
        fs::remove_file(main).unwrap();
        fs::remove_dir(d.join("子 目录")).unwrap();
        fs::remove_dir(d).unwrap();
    }
    #[test]
    fn alias_cycle_and_hosts_fallback() {
        let q =
            parse_incoming_query(&build_dns_query(123, "a.test", RecordType::A).unwrap()).unwrap();
        let r = Rules::parse("CNAME a.test b.test\nCNAME b.test a.test").unwrap();
        assert_eq!(r.answer(&q, |_| None).unwrap().rcode, "SERVFAIL");
        let r = Rules::parse("CNAME a.test b.test").unwrap();
        let a = r
            .answer(&q, |_| Some("127.0.0.1".parse().unwrap()))
            .unwrap();
        let p = parse_dns_response(&a.wire, Some(123)).unwrap();
        assert_eq!(p.records.len(), 2);
        assert_eq!(p.records[1].name, "b.test");
    }
    #[tokio::test]
    async fn live_udp_tcp_swap_and_rollback() {
        let store = AppStore::new(
            std::env::temp_dir().join(format!("rustdns-local-{}", rand::random::<u64>())),
        );
        let c = Controller::default();
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = udp.local_addr().unwrap().port();
        let tcp = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let mut rt = LiveRuntime::new(
            store.clone(),
            LocalProxyConfig::default(),
            None,
            Arc::new(DnsProcessCorrelator::new()),
            Arc::new(AlertDispatcher::new()),
            None,
            false,
            &[],
        );
        rt.local = c.attach(&store).unwrap();
        assert!(rt.local.load().is_none());
        let rt = Arc::new(rt);
        let (tx, rx) = watch::channel(false);
        spawn_proxy_listeners(rt.clone(), udp, tcp, None, None, rx, None);
        let save = |s: &str, enabled| {
            c.save(
                &store,
                Config {
                    text: s.into(),
                    enabled,
                },
            )
        };
        save(
            "127.0.0.1 *.test\n::1 *.test\nCNAME api.test srv.test",
            true,
        )
        .unwrap();
        let ip = "127.0.0.1".parse().unwrap();
        let wait = Duration::from_secs(3);
        let a = query_udp(ip, port, "api.test", RecordType::A, wait)
            .await
            .unwrap()
            .0;
        assert_eq!(a.records[0].record_type, "CNAME");
        assert_eq!(a.records[1].value, "127.0.0.1");
        let a = query_tcp(ip, port, "srv.test", RecordType::Aaaa, wait)
            .await
            .unwrap()
            .0;
        assert_eq!(a.records[0].value, "::1");
        save("NX api.test", true).unwrap();
        assert!(save("NX /[", true).is_err());
        assert_eq!(load(&store).unwrap().text, "NX api.test");
        assert_eq!(
            query_udp(ip, port, "api.test", RecordType::A, wait)
                .await
                .unwrap()
                .0
                .rcode,
            3
        );
        assert!(rt
            .logs
            .lock()
            .unwrap()
            .back()
            .unwrap()
            .upstream
            .contains("#1 · api.test"));
        save("NX api.test", false).unwrap();
        assert!(rt.local.load().is_none());
        let _ = tx.send(true);
        let _ = fs::remove_file(store.base_dir.join("local_rules.json"));
        let _ = fs::remove_dir(store.base_dir);
    }
}
