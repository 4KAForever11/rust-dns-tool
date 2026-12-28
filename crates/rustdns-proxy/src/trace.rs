use super::*;
use rule_engine::RuleDecision;
use serde_json::{json, Value};

fn matching_line(lines: &[String], domain: &str, decision: RuleDecision) -> Option<String> {
    if lines.is_empty() || CompiledRuleEngine::compile(lines).evaluate(domain) != decision {
        return None;
    }
    if lines.len() == 1 {
        return Some(lines[0].clone());
    }
    let (left, right) = lines.split_at(lines.len() / 2);
    matching_line(left, domain, decision).or_else(|| matching_line(right, domain, decision))
}

impl LocalProxyManager {
    pub fn explain(&self, domain: &str, v6: bool, process: &str, draft: &str) -> Vec<Value> {
        let mut steps = vec![];
        let start = std::cell::Cell::new(Instant::now());
        macro_rules! step {($name:expr,$src:expr,$out:expr)=>{{
 let out=$out;
 steps.push(json!({"name":$name,"source":$src,"result":out,"ms":start.get().elapsed().as_secs_f64()*1000.}));
 start.set(Instant::now());
 }}}
        let store = &self.store;
        let mut cfg = load_proxy_config(store);
        let co = compute_live_coexist_runtime(store);
        let presets = store.list_all_presets();
        let policies = load_app_policies(store);
        let policy = policies.get(process);
        let custom = policy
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
        if filters::paused() && draft.is_empty(){step!("域名过滤","临时暂停","跳过过滤");} else if policy.is_some_and(|p| !p.block_trackers) {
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
        }
        if cfg.cache_enabled && custom.is_none() {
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
            source = "应用策略".into();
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

        steps
    }
}
#[test]
fn rule_source() {
    let rules = vec!["||example.com^".into(), "@@||ok.example.com^".into()];
    assert_eq!(
        matching_line(&rules, "ok.example.com", RuleDecision::Allow),
        Some(rules[1].clone())
    );
    assert_eq!(
        matching_line(&rules, "ad.example.com", RuleDecision::Block),
        Some(rules[0].clone())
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
