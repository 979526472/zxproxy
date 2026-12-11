use super::clash::{parse_clash_proxies_json, parse_clash_proxies_yaml, parse_clash_proxy_json};
use super::uri::parse_share_uri;
use crate::config::{sb_outbound_to_node, ProxyNode, SbOutbound};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use std::sync::OnceLock;

/// Strategy trait for parsing a node import or subscription payload.
pub trait NodeFormatParser: Send + Sync {
    /// Human-readable strategy identifier for diagnostics/logging.
    fn name(&self) -> &'static str;
    /// Fast structural sniff to decide whether this strategy applies.
    fn can_parse(&self, input: &str) -> bool;
    /// Attempt to extract `ProxyNode` items from the input.
    fn parse(&self, input: &str) -> Result<Vec<ProxyNode>, String>;
}

/// Strategy for Sing-box JSON and Clash JSON payloads (`{...}` or `[...]`).
pub struct JsonFormatParser;

impl NodeFormatParser for JsonFormatParser {
    fn name(&self) -> &'static str {
        "json"
    }

    fn can_parse(&self, input: &str) -> bool {
        input.starts_with('[') || input.starts_with('{')
    }

    fn parse(&self, input: &str) -> Result<Vec<ProxyNode>, String> {
        let val: serde_json::Value =
            serde_json::from_str(input).map_err(|e| format!("JSON 格式错误: {}", e))?;
        let nodes: Vec<ProxyNode> = if let Some(arr) = val.get("proxies").and_then(|v| v.as_array())
        {
            parse_clash_proxies_json(arr)
        } else if let Some(arr) = val.as_array() {
            let sb_nodes: Vec<ProxyNode> = serde_json::from_value::<Vec<SbOutbound>>(val.clone())
                .map(|obs| obs.into_iter().filter_map(sb_outbound_to_node).collect())
                .unwrap_or_default();
            if sb_nodes.is_empty() {
                parse_clash_proxies_json(arr)
            } else {
                sb_nodes
            }
        } else if let Some(arr) = val.get("outbounds") {
            let obs: Vec<SbOutbound> = serde_json::from_value(arr.clone())
                .map_err(|e| format!("解析 outbounds 失败: {}", e))?;
            obs.into_iter().filter_map(sb_outbound_to_node).collect()
        } else {
            let sb_node = serde_json::from_value::<SbOutbound>(val.clone())
                .ok()
                .and_then(sb_outbound_to_node);
            if let Some(n) = sb_node {
                vec![n]
            } else if let Some(n) = parse_clash_proxy_json(&val) {
                vec![n]
            } else {
                return Err("解析单个节点失败，请检查节点字段是否完整".to_string());
            }
        };
        if nodes.is_empty() {
            return Err(
                "未在 JSON 中找到有效节点（支持 vless / http / socks / hysteria2 / trojan）"
                    .to_string(),
            );
        }
        Ok(nodes)
    }
}

/// Strategy for Clash YAML `proxies:` blocks.
pub struct ClashYamlFormatParser;

impl NodeFormatParser for ClashYamlFormatParser {
    fn name(&self) -> &'static str {
        "clash-yaml"
    }

    fn can_parse(&self, input: &str) -> bool {
        input.contains("proxies:")
    }

    fn parse(&self, input: &str) -> Result<Vec<ProxyNode>, String> {
        let nodes = parse_clash_proxies_yaml(input);
        if nodes.is_empty() {
            Err("未在 Clash YAML 中解析到有效节点".to_string())
        } else {
            Ok(nodes)
        }
    }
}

/// Strategy for line-delimited share URIs (`vless://`, `hy2://`, `http://`, `socks5://`, ...).
pub struct ShareUriListFormatParser;

impl NodeFormatParser for ShareUriListFormatParser {
    fn name(&self) -> &'static str {
        "share-uri-list"
    }

    fn can_parse(&self, input: &str) -> bool {
        input.contains("://")
    }

    fn parse(&self, input: &str) -> Result<Vec<ProxyNode>, String> {
        let nodes: Vec<ProxyNode> = input.lines().filter_map(parse_share_uri).collect();
        if nodes.is_empty() {
            Err("未解析到有效的分享链接".to_string())
        } else {
            Ok(nodes)
        }
    }
}

fn try_decode_base64(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 8 {
        return None;
    }
    let decoded = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;
    String::from_utf8(decoded).ok()
}

/// Strategy for Base64-wrapped payloads; decodes and delegates to inner format strategies.
pub struct Base64FormatParser {
    inner: Vec<Box<dyn NodeFormatParser>>,
}

impl Base64FormatParser {
    pub fn with_inner(inner: Vec<Box<dyn NodeFormatParser>>) -> Self {
        Self { inner }
    }
}

impl NodeFormatParser for Base64FormatParser {
    fn name(&self) -> &'static str {
        "base64"
    }

    fn can_parse(&self, input: &str) -> bool {
        !input.starts_with('{') && !input.starts_with('[') && input.len() >= 8
    }

    fn parse(&self, input: &str) -> Result<Vec<ProxyNode>, String> {
        let decoded = try_decode_base64(input).ok_or_else(|| "Base64 解码失败".to_string())?;
        let cleaned = decoded.trim_start_matches('\u{feff}').trim();
        for strategy in &self.inner {
            if strategy.can_parse(cleaned) {
                if let Ok(nodes) = strategy.parse(cleaned) {
                    if !nodes.is_empty() {
                        return Ok(nodes);
                    }
                }
            }
        }
        Err("Base64 解码后未找到有效节点".to_string())
    }
}

fn build_plain_strategies() -> Vec<Box<dyn NodeFormatParser>> {
    vec![
        Box::new(JsonFormatParser),
        Box::new(ClashYamlFormatParser),
        Box::new(ShareUriListFormatParser),
    ]
}

/// Ordered strategy registry for parsing node imports and subscriptions.
pub struct NodeParserRegistry {
    strategies: Vec<Box<dyn NodeFormatParser>>,
}

impl NodeParserRegistry {
    pub fn default_registry() -> Self {
        let mut strategies = build_plain_strategies();
        strategies.push(Box::new(Base64FormatParser::with_inner(
            build_plain_strategies(),
        )));
        Self { strategies }
    }

    pub fn parse_with_error(
        &self,
        raw: &str,
        empty_err: &str,
        miss_err: &str,
    ) -> Result<Vec<ProxyNode>, String> {
        let cleaned = raw.trim_start_matches('\u{feff}').trim();
        if cleaned.is_empty() {
            return Err(empty_err.to_string());
        }

        // Preserve strict JSON error reporting when input is explicitly JSON.
        if (cleaned.starts_with('{') || cleaned.starts_with('[')) && !cleaned.contains('\n') {
            return JsonFormatParser.parse(cleaned);
        }

        let mut last_json_err: Option<String> = None;
        for strategy in &self.strategies {
            if strategy.can_parse(cleaned) {
                match strategy.parse(cleaned) {
                    Ok(nodes) if !nodes.is_empty() => return Ok(nodes),
                    Err(e) if strategy.name() == "json" => last_json_err = Some(e),
                    _ => {}
                }
            }
        }

        if let Some(err) = last_json_err {
            return Err(err);
        }
        Err(miss_err.to_string())
    }
}

static DEFAULT_FORMAT_REGISTRY: OnceLock<NodeParserRegistry> = OnceLock::new();

fn registry() -> &'static NodeParserRegistry {
    DEFAULT_FORMAT_REGISTRY.get_or_init(NodeParserRegistry::default_registry)
}

/// Parse pasted node import content (Sing-box JSON, Clash JSON/YAML, Share URIs, or Base64).
pub fn parse_nodes_import(raw: &str) -> Result<Vec<ProxyNode>, String> {
    registry().parse_with_error(
        raw,
        "粘贴内容为空",
        "无法识别的格式，请粘贴 JSON（单个对象或数组）、Clash YAML 或 vless:// / hy2:// / trojan:// / ss:// / http:// / socks5:// 链接",
    )
}

/// Parse remote subscription content (Sing-box JSON, Clash JSON/YAML, Share URIs, or Base64).
pub fn parse_subscription_content(raw: &str) -> Result<Vec<ProxyNode>, String> {
    registry().parse_with_error(
        raw,
        "订阅内容为空",
        "未在订阅中解析到支持的节点（当前支持 VLESS / Trojan / Shadowsocks / Hysteria2 / SOCKS5 / HTTP，兼容 Sing-box JSON、Clash YAML/JSON、Base64 与分享链接）",
    )
}
