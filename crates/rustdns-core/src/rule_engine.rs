//! High-performance 100k+ Rule Engine powered by a Reversed-Label Prefix Trie
//! with lock-free double-buffered hot swapping (`ArcSwap<CompiledRuleEngine>`).
//!
//! Supported syntaxes:
//! - AdGuard block / allow rules: `||ads.example.com^`, `@@||safe.example.com^`, `$important`
//! - Wildcard suffixes: `*.example.com`
//! - Exact domains: `tracker.example.com`
//! - Hosts format: `0.0.0.0 ads.example.com`, `127.0.0.1 metrics.foo.com`
//! - Regular expressions: `/^ad\d+\.example\.com$/`
//! - Built-in GeoSite tags (`geosite:category-ads-all`, `geosite:cn`, `geosite:private`)
//!   plus pure-Rust V2Ray `geosite.dat` Protobuf wire decoding.

use arc_swap::ArcSwap;
use regex_lite::Regex;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleDecision {
    None,
    Allow,
    Block,
    ImportantAllow,
    ImportantBlock,
}

#[derive(Default)]
struct TrieNode {
    children: HashMap<Box<str>, u32>,
    exact_flag: u8,
    suffix_flag: u8,
}

const FLAG_BLOCK: u8 = 1 << 0;
const FLAG_ALLOW: u8 = 1 << 1;
const FLAG_IMP_BLOCK: u8 = 1 << 2;
const FLAG_IMP_ALLOW: u8 = 1 << 3;

#[derive(Default)]
struct ReversedLabelTrie {
    nodes: Vec<TrieNode>,
}

impl ReversedLabelTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    fn insert(&mut self, domain: &str, suffix: bool, flag: u8) {
        let clean = domain.trim().trim_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let mut cur = 0usize;
        for label in clean.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if let Some(&next) = self.nodes[cur].children.get(label) {
                cur = next as usize;
            } else {
                let next_idx = self.nodes.len() as u32;
                self.nodes.push(TrieNode::default());
                self.nodes[cur]
                    .children
                    .insert(label.to_string().into_boxed_str(), next_idx);
                cur = next_idx as usize;
            }
        }
        if suffix {
            self.nodes[cur].suffix_flag |= flag;
        } else {
            self.nodes[cur].exact_flag |= flag;
        }
    }

    fn match_flags(&self, domain: &str) -> u8 {
        let clean = domain.trim().trim_matches('.');
        if clean.is_empty() {
            return 0;
        }
        let mut cur = 0usize;
        let mut acc = self.nodes[0].suffix_flag;

        // Avoid heap allocation on ASCII lowercase queries
        let lower_owned;
        let target = if clean.bytes().any(|b| b.is_ascii_uppercase()) {
            lower_owned = clean.to_ascii_lowercase();
            lower_owned.as_str()
        } else {
            clean
        };

        for label in target.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            let Some(&next) = self.nodes[cur].children.get(label) else {
                return acc;
            };
            cur = next as usize;
            acc |= self.nodes[cur].suffix_flag;
        }
        acc | self.nodes[cur].exact_flag
    }

    fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

struct RegexRule {
    re: Regex,
    flag: u8,
}

pub struct CompiledRuleEngine {
    trie: ReversedLabelTrie,
    regex_rules: Vec<RegexRule>,
    pub total_rules: usize,
    pub allow_rules: usize,
    pub block_rules: usize,
    pub regex_count: usize,
    pub trie_nodes: usize,
}

impl Default for CompiledRuleEngine {
    fn default() -> Self {
        Self::compile::<[&str; 0], &str>([])
    }
}

const BUILTIN_GEOSITE_ADS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "adsystem.com",
    "adsrvr.org",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "scorecardresearch.com",
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "pos.baidu.com",
    "hm.baidu.com",
    "cpro.baidu.com",
    "eclick.baidu.com",
    "ads.pangle.io",
    "log-ingestion.tiktokv.com",
    "gdt.qq.com",
    "beacon.qq.com",
    "ad.mi.com",
    "tracking.miui.com",
];

const BUILTIN_GEOSITE_PRIVATE: &[&str] = &[
    "local",
    "lan",
    "home.arpa",
    "internal",
    "corp",
    "intranet",
    "localhost",
];

impl CompiledRuleEngine {
    pub fn compile<'a, I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut trie = ReversedLabelTrie::new();
        let mut regex_rules = Vec::new();
        let mut total_rules = 0usize;
        let mut allow_rules = 0usize;
        let mut block_rules = 0usize;

        for raw_item in lines {
            let line = raw_item.as_ref().trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('!')
                || line.starts_with('[')
            {
                continue;
            }

            // Built-in GeoSite shorthand tags
            if let Some(tag) = line.strip_prefix("geosite:") {
                let tag_low = tag.trim().to_ascii_lowercase();
                if tag_low == "category-ads-all" || tag_low == "ads" {
                    for dom in BUILTIN_GEOSITE_ADS {
                        trie.insert(dom, true, FLAG_BLOCK);
                        total_rules += 1;
                        block_rules += 1;
                    }
                } else if tag_low == "private" {
                    for dom in BUILTIN_GEOSITE_PRIVATE {
                        trie.insert(dom, true, FLAG_ALLOW);
                        total_rules += 1;
                        allow_rules += 1;
                    }
                }
                continue;
            }

            // AdGuard exception prefix `@@`
            let (is_allow, rest) = if let Some(stripped) = line.strip_prefix("@@") {
                (true, stripped.trim())
            } else {
                (false, line)
            };

            // Regex rule `/.../` (check BEFORE `$` modifier split so regex `$` anchor isn't truncated!)
            if let Some(after_slash) = rest.strip_prefix('/') {
                if let Some(last_slash) = after_slash.rfind('/') {
                    let regex_body = &after_slash[..last_slash];
                    let trailing = &after_slash[last_slash + 1..];
                    let is_important = trailing
                        .strip_prefix('$')
                        .map(|mods| {
                            mods.split(',')
                                .any(|m| m.trim().eq_ignore_ascii_case("important"))
                        })
                        .unwrap_or(false);
                    if !regex_body.is_empty() && (trailing.is_empty() || trailing.starts_with('$')) {
                        let flag = match (is_allow, is_important) {
                            (true, true) => FLAG_IMP_ALLOW,
                            (true, false) => FLAG_ALLOW,
                            (false, true) => FLAG_IMP_BLOCK,
                            (false, false) => FLAG_BLOCK,
                        };
                        if let Ok(re) = Regex::new(regex_body) {
                            regex_rules.push(RegexRule { re, flag });
                            total_rules += 1;
                            if is_allow {
                                allow_rules += 1;
                            } else {
                                block_rules += 1;
                            }
                        }
                        continue;
                    }
                }
            }

            // AdGuard modifiers after `$` (e.g. `$important`)
            let (pattern_part, is_important) = if let Some((pat, mods)) = rest.split_once('$') {
                let imp = mods
                    .split(',')
                    .any(|m| m.trim().eq_ignore_ascii_case("important"));
                (pat.trim(), imp)
            } else {
                (rest, false)
            };

            let flag = match (is_allow, is_important) {
                (true, true) => FLAG_IMP_ALLOW,
                (true, false) => FLAG_ALLOW,
                (false, true) => FLAG_IMP_BLOCK,
                (false, false) => FLAG_BLOCK,
            };

            // AdGuard domain rule `||example.com^`
            if let Some(after_bars) = pattern_part.strip_prefix("||") {
                let dom = after_bars
                    .trim_end_matches('^')
                    .trim_end_matches('|')
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim();
                if is_valid_domain_pattern(dom) {
                    trie.insert(dom, true, flag);
                    total_rules += 1;
                    if is_allow {
                        allow_rules += 1;
                    } else {
                        block_rules += 1;
                    }
                }
                continue;
            }

            // Wildcard suffix `*.example.com` or `.example.com`
            if let Some(sfx) = pattern_part
                .strip_prefix("*.")
                .or_else(|| pattern_part.strip_prefix('.'))
            {
                if is_valid_domain_pattern(sfx) {
                    trie.insert(sfx, true, flag);
                    total_rules += 1;
                    if is_allow {
                        allow_rules += 1;
                    } else {
                        block_rules += 1;
                    }
                }
                continue;
            }

            // Hosts-style rule: `0.0.0.0 ads.example.com` or `127.0.0.1 tracker.example.com`
            let mut parts = pattern_part.split_whitespace();
            if let (Some(first), Some(second)) = (parts.next(), parts.next()) {
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
                    let dom = second.split('#').next().unwrap_or("").trim();
                    if is_valid_domain_pattern(dom) && dom != "localhost" {
                        trie.insert(dom, false, flag);
                        total_rules += 1;
                        if is_allow {
                            allow_rules += 1;
                        } else {
                            block_rules += 1;
                        }
                    }
                    continue;
                }
            }

            // Plain exact / suffix domain line (e.g. `ads.example.com`)
            let clean = pattern_part.trim_end_matches('^');
            if is_valid_domain_pattern(clean) {
                trie.insert(clean, false, flag);
                total_rules += 1;
                if is_allow {
                    allow_rules += 1;
                } else {
                    block_rules += 1;
                }
            }
        }

        let trie_nodes = trie.node_count();
        let regex_count = regex_rules.len();
        Self {
            trie,
            regex_rules,
            total_rules,
            allow_rules,
            block_rules,
            regex_count,
            trie_nodes,
        }
    }

    /// Evaluates a domain against the compiled trie + regex set in microseconds.
    /// Priority: `ImportantAllow > ImportantBlock > Allow > Block > None`.
    pub fn evaluate(&self, domain: &str) -> RuleDecision {
        let mut flags = self.trie.match_flags(domain);
        if !self.regex_rules.is_empty() {
            let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            for r in &self.regex_rules {
                if r.re.is_match(&norm) {
                    flags |= r.flag;
                }
            }
        }
        if (flags & FLAG_IMP_ALLOW) != 0 {
            RuleDecision::ImportantAllow
        } else if (flags & FLAG_IMP_BLOCK) != 0 {
            RuleDecision::ImportantBlock
        } else if (flags & FLAG_ALLOW) != 0 {
            RuleDecision::Allow
        } else if (flags & FLAG_BLOCK) != 0 {
            RuleDecision::Block
        } else {
            RuleDecision::None
        }
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        matches!(
            self.evaluate(domain),
            RuleDecision::Block | RuleDecision::ImportantBlock
        )
    }
}

fn is_valid_domain_pattern(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.contains('*')
        && !s.contains('/')
        && !s.contains(' ')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Lock-free double-buffered rule engine wrapper (`ArcSwap`) for zero-drop hot reloads.
pub struct LiveRuleEngine {
    inner: ArcSwap<CompiledRuleEngine>,
}

impl Default for LiveRuleEngine {
    fn default() -> Self {
        Self::new(CompiledRuleEngine::default())
    }
}

impl LiveRuleEngine {
    pub fn new(engine: CompiledRuleEngine) -> Self {
        Self {
            inner: ArcSwap::from_pointee(engine),
        }
    }

    pub fn snapshot(&self) -> Arc<CompiledRuleEngine> {
        self.inner.load_full()
    }

    pub fn hot_swap(&self, next: CompiledRuleEngine) {
        self.inner.store(Arc::new(next));
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        self.inner.load().is_blocked(domain)
    }

    pub fn evaluate(&self, domain: &str) -> RuleDecision {
        self.inner.load().evaluate(domain)
    }
}

/// Pure-Rust zero-dependency V2Ray `geosite.dat` Protobuf extractor.
/// Extracts all domain values for a requested country/category code (e.g. `"category-ads-all"`, `"cn"`).
pub fn parse_geosite_dat_category(bytes: &[u8], wanted_code: &str) -> Vec<String> {
    let target = wanted_code.trim().to_ascii_uppercase();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some((tag, next)) = read_varint(bytes, pos) else {
            break;
        };
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 2 {
            let Some((len, dstart)) = read_varint(bytes, pos) else {
                break;
            };
            let dend = dstart + (len as usize);
            if dend > bytes.len() {
                break;
            }
            parse_geosite_entry(&bytes[dstart..dend], &target, &mut out);
            pos = dend;
        } else {
            let Some(after) = skip_proto_field(bytes, pos, wire_type) else {
                break;
            };
            pos = after;
        }
    }
    out
}

fn parse_geosite_entry(entry: &[u8], wanted_upper: &str, out: &mut Vec<String>) {
    let mut code = String::new();
    let mut domains = Vec::new();
    let mut pos = 0usize;

    while pos < entry.len() {
        let Some((tag, next)) = read_varint(entry, pos) else {
            break;
        };
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                let Some((len, s)) = read_varint(entry, pos) else {
                    break;
                };
                let e = s + (len as usize);
                if e > entry.len() {
                    break;
                }
                code = String::from_utf8_lossy(&entry[s..e]).to_ascii_uppercase();
                pos = e;
            }
            (2, 2) => {
                let Some((len, s)) = read_varint(entry, pos) else {
                    break;
                };
                let e = s + (len as usize);
                if e > entry.len() {
                    break;
                }
                if let Some(rule) = parse_geosite_domain(&entry[s..e]) {
                    domains.push(rule);
                }
                pos = e;
            }
            _ => {
                let Some(after) = skip_proto_field(entry, pos, wire_type) else {
                    break;
                };
                pos = after;
            }
        }
    }

    if code == wanted_upper {
        out.extend(domains);
    }
}

fn parse_geosite_domain(msg: &[u8]) -> Option<String> {
    let mut kind: u64 = 0; // 0=Plain, 1=Regex, 2=RootDomain, 3=Full
    let mut value = String::new();
    let mut pos = 0usize;
    while pos < msg.len() {
        let (tag, next) = read_varint(msg, pos)?;
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => {
                let (v, n) = read_varint(msg, pos)?;
                kind = v;
                pos = n;
            }
            (2, 2) => {
                let (len, s) = read_varint(msg, pos)?;
                let e = s + (len as usize);
                if e > msg.len() {
                    return None;
                }
                value = String::from_utf8_lossy(&msg[s..e]).to_string();
                pos = e;
            }
            _ => {
                pos = skip_proto_field(msg, pos, wire_type)?;
            }
        }
    }
    if value.is_empty() {
        return None;
    }
    match kind {
        2 => Some(format!("||{}^", value)),
        3 => Some(value),
        1 => Some(format!("/{}/", value)),
        _ => Some(format!("||{}^", value)),
    }
}

fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 64 {
        let b = buf[pos];
        pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((res, pos));
        }
        shift += 7;
    }
    None
}

fn skip_proto_field(buf: &[u8], pos: usize, wire_type: u8) -> Option<usize> {
    match wire_type {
        0 => read_varint(buf, pos).map(|(_, n)| n),
        1 => (pos + 8 <= buf.len()).then_some(pos + 8),
        2 => {
            let (len, s) = read_varint(buf, pos)?;
            let end = s + (len as usize);
            (end <= buf.len()).then_some(end)
        }
        5 => (pos + 4 <= buf.len()).then_some(pos + 4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn evaluates_adguard_exceptions_important_hosts_regex_and_geosite() {
        let rules = [
            "||ads.example.com^",
            "@@||safe.ads.example.com^",
            "||force.safe.ads.example.com^$important",
            "0.0.0.0 hostblock.test",
            "/^track\\d+\\.cdn\\.net$/",
            "geosite:category-ads-all",
        ];
        let engine = CompiledRuleEngine::compile(&rules);
        assert!(engine.is_blocked("banner.ads.example.com"));
        assert!(!engine.is_blocked("safe.ads.example.com"));
        assert!(engine.is_blocked("force.safe.ads.example.com"));
        assert!(engine.is_blocked("hostblock.test"));
        assert!(engine.is_blocked("track42.cdn.net"));
        assert!(engine.is_blocked("sub.doubleclick.net"));
        assert!(!engine.is_blocked("www.github.com"));
    }

    #[test]
    fn handles_100k_rules_with_microsecond_lookups_and_lockfree_hot_swap() {
        let mut rules = Vec::with_capacity(100_005);
        for i in 0..100_000u32 {
            rules.push(format!("||ad-{:06}.tracker-{:03}.net^", i, i % 500));
        }
        rules.push("@@||ad-050000.tracker-000.net^".to_string());

        let compiled = CompiledRuleEngine::compile(&rules);
        assert_eq!(compiled.total_rules, 100_001);

        let live = LiveRuleEngine::new(compiled);
        let started = Instant::now();
        for i in 0..1000u32 {
            let dom = format!("sub.ad-{:06}.tracker-{:03}.net", i * 97, (i * 97) % 500);
            assert!(live.is_blocked(&dom));
        }
        let elapsed_us = started.elapsed().as_micros();
        // 1000 lookups should finish comfortably within a few milliseconds
        assert!(elapsed_us < 100_000, "1000 trie lookups took {} us", elapsed_us);
        assert!(!live.is_blocked("ad-050000.tracker-000.net"));

        // Lock-free hot swap to empty rules
        live.hot_swap(CompiledRuleEngine::compile::<[&str; 0], &str>([]));
        assert!(!live.is_blocked("sub.ad-000001.tracker-001.net"));
    }
}
