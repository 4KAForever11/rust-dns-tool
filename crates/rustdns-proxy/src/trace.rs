use super::*;
use rule_engine::RuleDecision;
use serde_json::{json, Value};

fn matching_line(lines: &[String], domain: &str, decision: RuleDecision) -> Option<String> {
    let matched = matching_rule(lines, domain, decision)?;
    let n = lines.iter().position(|l| l == &matched)? + 1;
    Some(format!("第 {n} 行 · {matched}"))
}
fn matching_rule(lines: &[String], domain: &str, decision: RuleDecision) -> Option<String> {
    if lines.is_empty() || CompiledRuleEngine::compile(lines).evaluate(domain) != decision {
        return None;
    }
    if lines.len() == 1 {
        return Some(lines[0].clone());
    }
    let (left, right) = lines.split_at(lines.len() / 2);
    matching_rule(left, domain, decision).or_else(|| matching_rule(right, domain, decision))
}

impl LocalProxyManager {
    pub fn explain(&self, domain: &str, v6: bool, process: &str, draft: &str) -> Vec<Value> {
        let mut steps = self.explain_path(domain, v6, process, draft);
        for stage in [
            "专注模式",
            "域名过滤",
            "本地覆写",
            "Hosts",
            "双栈选择",
            "缓存",
            "上游选择",
            "IP 优选",
        ] {
            if !steps.iter().any(|v| v["name"] == stage) {
                steps.push(json!({"name":stage,"source":"前序已结束","result":"未执行","ms":0.0}));
            }
        }
        steps
    }

    pub fn preview_override(
        &self,
        domain: &str,
        v6: bool,
        hosts: bool,
    ) -> Result<Option<String>, String> {
        use rustdns_core::{
            dns_protocol::build_dns_query, models::RecordType, proxy_packet::parse_incoming_query,
        };
        let rt = self
            .session
            .lock()
            .map_err(|e| e.to_string())?
            .as_ref()
            .map(|s| s.runtime.clone());
        let rules = if let Some(rt) = &rt {
            rt.local.load_full()
        } else {
            let cfg = local_rules::load(&self.store)?;
            if cfg.enabled {
                Some(Arc::new(local_rules::Rules::parse_at(
                    &cfg.text,
                    &self.store.base_dir,
                )?))
            } else {
                None
            }
        };
        let Some(rules) = rules else { return Ok(None) };
        let packet = build_dns_query(1, domain, if v6 { RecordType::Aaaa } else { RecordType::A })
            .map_err(|e| e.to_string())?;
        let query = parse_incoming_query(&packet).map_err(|e| e.to_string())?;
        Ok(rules
            .answer(&query, |d| {
                if !hosts {
                    return None;
                }
                if let Some(r) = &rt {
                    return r.lookup_hosts_ip(d).map(|x| x.0);
                }
                hosts_manager::lookup_hosts_takeover(&self.store, d)?
                    .ip
                    .parse()
                    .ok()
            })
            .map(|h| format!("{} · {} {}", h.label, h.rcode, h.answers.join(", "))))
    }

    fn explain_path(&self, domain: &str, v6: bool, process: &str, draft: &str) -> Vec<Value> {
        let mut steps = vec![];
        let start = std::cell::Cell::new(Instant::now());
        macro_rules! step {
            ($name:expr,$src:expr,$out:expr) => {{
                let out = $out;
                let (jt, jst): (Option<&str>, Option<&str>) = match $name {
                    "应用策略" => (Some("apps"), None),
                    "专注模式" => (Some("links"), None),
                    "域名过滤" => (Some("security"), None),
                    "本地覆写" => (Some("proxy"), Some("local")),
                    "Hosts" => (Some("hosts"), None),
                    "双栈选择" => (Some("proxy"), Some("routing")),
                    "缓存" => (Some("proxy"), Some("cache")),
                    "上游选择" => (Some("proxy"), Some("routing")),
                    _ => (None, None),
                };
                steps.push(json!({
                    "name": $name,
                    "source": $src,
                    "result": out,
                    "jumpTab": jt,
                    "jumpSubTab": jst,
                    "ms": start.get().elapsed().as_secs_f64() * 1000.
                }));
                start.set(Instant::now());
            }};
        }
        let store = &self.store;
        let mut cfg = load_proxy_config(store);
        let co = compute_live_coexist_runtime(store);
        let presets = store.list_all_presets();
        let policies = load_app_policies(store);
        let policy = policies.get(process);
        let mut custom = policy
            .and_then(|p| p.custom_upstream_preset_id.as_ref())
            .and_then(|id| presets.iter().find(|p| &p.id == id))
            .and_then(ResolvedUpstream::from_preset);
        step!(
            "应用策略",
            policy
                .map(|p| p.display_name.as_str())
                .unwrap_or("默认策略"),
            custom
                .as_ref()
                .map(|p| format!("指定上游 {}", p.label))
                .unwrap_or("沿用分流策略".into())
        );
        step!("安全检查", "动态进程状态", "未执行 · 不累计限速与威胁计数");
        step!("脚本", "Rhai", "未执行 · 模拟不运行脚本");
        let boost = BOOST.load_full();
        let accelerated = boost.as_ref().is_some_and(|b| b.matches(domain));
        if boost.as_ref().is_some_and(|b| b.is_suppressed(domain)) {
            step!("专注模式", "后台域名压制", "拦截");
            return steps;
        }
        if accelerated && custom.is_none() {
            custom = boost
                .as_ref()
                .and_then(|b| b.upstream.as_ref())
                .and_then(|id| presets.iter().find(|p| &p.id == id))
                .and_then(ResolvedUpstream::from_preset);
        }
        step!(
            "专注模式",
            "临时策略",
            if accelerated {
                "命中加速 · 绕过缓存"
            } else if boost.is_some() {
                "未命中"
            } else {
                "未启用"
            }
        );
        let temp_hit = filters::match_temp_allow(
            domain,
            if process.is_empty() {
                None
            } else {
                Some(process)
            },
        );
        if let Some(ta) = temp_hit {
            let scope = ta
                .process_name
                .as_deref()
                .map(|p| format!("仅应用 {p}"))
                .unwrap_or_else(|| "全局生效".to_string());
            step!(
                "域名过滤",
                format!("临时放行 · {} ({scope} · 剩余 {}s)", ta.domain, ta.remaining_secs),
                "临时放行 · 跳过拦截"
            );
        } else if filters::paused() && draft.is_empty() {
            step!("域名过滤", "临时暂停", "跳过过滤");
        } else if policy.is_some_and(|p| !p.block_trackers) {
            step!("域名过滤", "应用策略", "跳过过滤");
        } else {
            let extra: Vec<String> = draft.lines().map(String::from).collect();
            cfg.block_rules.extend(extra.clone());
            let engine = compile_combined_rule_engine(store, &cfg);
            let decision = engine.evaluate(domain);
            let mut source = "本地规则与启用的订阅".to_owned();
            if decision != RuleDecision::None {
                if let Some(line) = matching_line(&extra, domain, decision) {
                    source = format!("模拟草稿 · {line}")
                } else if let Some(line) =
                    matching_line(&load_proxy_config(store).block_rules, domain, decision)
                {
                    source = format!("本地规则 · {line}")
                } else {
                    for sub in cfg.rule_subscriptions.iter().filter(|s| s.enabled) {
                        if let Ok(raw) = fs::read_to_string(rule_sub_cache_path(store, &sub.id)) {
                            if let Some(line) = matching_line(
                                &raw.lines().map(String::from).collect::<Vec<_>>(),
                                domain,
                                decision,
                            ) {
                                source = format!("订阅 {} · {line}", sub.name);
                                break;
                            }
                        }
                    }
                }
            }
            let blocked = engine.is_blocked(domain);
            step!(
                "域名过滤",
                source,
                if blocked {
                    format!("拦截 · {:?}", cfg.block_mode)
                } else if decision == RuleDecision::None {
                    "未命中".into()
                } else {
                    "白名单放行".into()
                }
            );
            if blocked {
                return steps;
            }
        }
        match self.preview_override(domain, v6, cfg.enable_hosts_override && !co.hosts_suspended) {
            Ok(Some(hit)) => {
                step!("本地覆写", "Acrylic", hit);
                return steps;
            }
            Ok(None) => step!("本地覆写", "Acrylic", "无本地应答"),
            Err(e) => {
                step!("本地覆写", "配置错误", e);
                return steps;
            }
        }
        if cfg.enable_hosts_override && !co.hosts_suspended {
            if let Some(h) = hosts_manager::lookup_hosts_takeover(store, domain) {
                step!(
                    "Hosts",
                    format!("{} · 第 {} 行", h.group_name, h.line),
                    if h.ip.contains(':') == v6 {
                        h.ip
                    } else {
                        "地址族不匹配 · 空应答".into()
                    }
                );
                return steps;
            }
            step!("Hosts", "系统文件与托管分组", "未命中");
        } else {
            step!("Hosts", "代理共存与 Hosts 设置", "已暂停或关闭");
        }
        let rt = self
            .session
            .lock()
            .ok()
            .and_then(|s| s.as_ref().map(|x| x.runtime.clone()));
        if v6 {
            let filter = cfg
                .drop_aaaa_rules
                .iter()
                .find(|r| router::domain_matches_pattern(domain, r));
            let slow = cfg.smart_dual_stack_enabled
                && rt.as_ref().is_some_and(|r| {
                    r.speed_pick
                        .should_prefer_ipv4_over_ipv6(domain, cfg.ipv4_advantage_ms)
                });
            step!(
                "双栈选择",
                filter.map(String::as_str).unwrap_or("智能双栈"),
                if slow || filter.is_some() {
                    "抑制 AAAA · 空应答"
                } else {
                    "允许 IPv6"
                }
            );
            if slow || filter.is_some() {
                return steps;
            }
        } else {
            step!("双栈选择", "A 查询", "不适用 AAAA 抑制");
        }
        if !accelerated && cfg.cache_enabled && custom.is_none() {
            if let Some((answers, ttl)) = rt
                .as_ref()
                .and_then(|r| r.cache.lock().ok()?.peek(domain, if v6 { 28 } else { 1 }))
            {
                step!("缓存", format!("剩余 {ttl} 秒"), answers.join(" · "));
                return steps;
            }
            step!("缓存", "代理内存", "无新鲜记录");
        } else {
            step!("缓存", "配置或应用专用上游", "绕过缓存");
        }
        let (a, b, g) = resolve_upstreams_for_snapshot(&cfg, &presets);
        let dhcp = rt.and_then(|r| r.dhcp_upstream.lock().ok()?.clone());
        let mut source = cfg
            .route_rules
            .iter()
            .find(|r| r.enabled && router::domain_matches_pattern(domain, &r.pattern))
            .map(|r| format!("分流规则 · {}", r.pattern))
            .unwrap_or_else(|| {
                if cfg.enable_intranet_dhcp_fallback
                    && dhcp.is_some()
                    && router::is_intranet_domain(domain)
                {
                    "内网 DHCP".into()
                } else {
                    "默认上游".into()
                }
            });
        let route = if let Some(c) = custom {
            source = if policy
                .and_then(|p| p.custom_upstream_preset_id.as_ref())
                .is_some()
            {
                "应用策略"
            } else {
                "专注模式"
            }
            .into();
            RouteDecision::Single(c)
        } else {
            decide_upstream_route_ex(
                domain,
                &cfg,
                &presets,
                dhcp.as_ref(),
                &a,
                b.as_ref(),
                g.as_ref(),
                co.force_geo_split,
            )
        };
        let label = match route {
            RouteDecision::PrimaryWithHedge => {
                if let Some(b) = b.filter(|_| cfg.hedged_enabled) {
                    format!("{} / {}", a.label, b.label)
                } else {
                    a.label
                }
            }
            RouteDecision::Single(t) => t.label,
            RouteDecision::GlobalSplit(t) => {
                source = "全球分流".into();
                t.label
            }
        };
        step!("上游选择", source, label);
        step!(
            "IP 优选",
            "不发起网络请求",
            if accelerated {
                "StrictRace · 未执行探测"
            } else if cfg.speed_pick.enabled {
                "已配置 · 未执行探测"
            } else {
                "未启用"
            }
        );

        steps
    }
}
#[test]
fn rule_source() {
    let rules = vec!["||example.com^".into(), "@@||ok.example.com^".into()];
    assert_eq!(
        matching_line(&rules, "ok.example.com", RuleDecision::Allow),
        Some(format!("第 2 行 · {}", rules[1]))
    );
    assert_eq!(
        matching_line(&rules, "ad.example.com", RuleDecision::Block),
        Some(format!("第 1 行 · {}", rules[0]))
    );
}

tokio::task_local! {
 static TIMINGS: std::cell::RefCell<(Instant,Vec<Value>,String)>;
}
pub(super) fn mark(label: &str) {
    let _ = TIMINGS.try_with(|state| {
        let mut t = state.borrow_mut();
        let now = Instant::now();
        let elapsed = now.duration_since(t.0).as_secs_f64() * 1000.;
        t.0 = now;
        if !t.2.is_empty() {
            let name = t.2.clone();
            t.1.push(json!({"name":name,"ms":elapsed}));
        }
        t.2 = label.to_owned();
    });
}
pub(super) fn finish(log: &ProxyQueryLogEntry) {
    let _ = TIMINGS.try_with(|state| {
        mark("");
        let mut t = state.borrow_mut();
        if let Some(last) = t.1.last_mut() {
            last["result"] = json!(format!("{} · {} · {}", log.action, log.upstream, log.rcode));
        }
    });
}
impl LocalProxyManager {
    pub async fn live_trace(
        &self,
        domain: &str,
        qt: rustdns_core::models::RecordType,
    ) -> Result<Value, String> {
        use rustdns_core::dns_protocol::{build_dns_query, parse_dns_response};
        let rt = self
            .session
            .lock()
            .ok()
            .and_then(|s| s.as_ref().map(|x| x.runtime.clone()))
            .ok_or("代理已停止")?;
        let id = rand::random::<u16>();
        let packet = build_dns_query(id, domain, qt).map_err(|e| e.to_string())?;
        let begin = Instant::now();
        TIMINGS
            .scope(
                std::cell::RefCell::new((begin, Vec::new(), "应用策略与安全检查".into())),
                async {
                    let response = rt
                        .process_dns_query(&packet, SocketAddr::from(([127, 0, 0, 1], 0)), false)
                        .await;
                    let answer =
                        parse_dns_response(&response, Some(id)).map_err(|e| e.to_string())?;
                    let actual = format!(
                        "本地代理 · {:.2} ms · {} · {}",
                        begin.elapsed().as_secs_f64() * 1000.,
                        answer.rcode_name,
                        answer
                            .records
                            .into_iter()
                            .map(|r| r.value)
                            .collect::<Vec<_>>()
                            .join(" / ")
                    );
                    Ok(json!({"actual":actual,"timings":TIMINGS.with(|t|t.borrow().1.clone())}))
                },
            )
            .await
    }
}

#[test]
fn trace_stops_after_acrylic_answers() {
    let dir = std::env::temp_dir().join(format!("dns-explain-{}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    let store = AppStore::new(dir.clone());
    let mgr = LocalProxyManager::new(store);
    mgr.save_local_rules(local_rules::Config {
        enabled: true,
        text: r"192.0.2.1 a.example
NX *.blocked.example
CNAME cname.example a.example
NX /^regex\.example$"
            .into(),
    })
    .unwrap();
    for (domain, answer) in [
        ("a.example", "192.0.2.1"),
        ("b.blocked.example", "NXDOMAIN"),
        ("cname.example", "192.0.2.1"),
        ("regex.example", "NXDOMAIN"),
    ] {
        let steps = mgr.explain(domain, false, "", "");
        assert!(
            steps
                .iter()
                .any(|s| s["name"] == "本地覆写" && s["result"].as_str().unwrap().contains(answer)),
            "{steps:?}"
        );
        assert!(steps
            .iter()
            .any(|s| s["name"] == "上游选择" && s["result"] == "未执行"));
    }
    let _ = fs::remove_dir_all(dir);
}
