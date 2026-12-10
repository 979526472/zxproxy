use askama::Template;

pub const ASSET_VERSION: &str = crate::VERSION;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    asset_version: &'static str,
    reset_password_cmd: String,
}

fn reset_password_command() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let dir_str = dir.to_string_lossy();
            if !dir_str.is_empty() && dir_str != "/" {
                return format!("{}/zxproxy.sh reset-password", dir_str);
            }
        }
    }
    "/Plugin/zxproxy/zxproxy.sh reset-password".to_string()
}

#[derive(Template)]
#[template(path = "pages/dashboard.html")]
struct DashboardTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/subscriptions.html")]
struct SubscriptionsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/nodes.html")]
struct NodesTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/outbound_groups.html")]
struct OutboundGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/domain_groups.html")]
struct DomainGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/ip_groups.html")]
struct IpGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

/// Returns whether the given request path corresponds to an authenticated UI page.
pub fn is_page_route(path: &str) -> bool {
    matches!(
        path,
        "/" | "/index.html"
            | "/dashboard"
            | "/subscriptions"
            | "/nodes"
            | "/outbound-groups"
            | "/domain-groups"
            | "/ip-groups"
    )
}

/// Renders an HTML page (including `/login`) via Askama templates.
pub fn render_page(path: &str) -> Option<String> {
    let app_version = crate::VERSION;
    let release_time = crate::RELEASE_TIME;
    let rendered = match path {
        "/login" => LoginTemplate {
            asset_version: ASSET_VERSION,
            reset_password_cmd: reset_password_command(),
        }
        .render(),
        "/" | "/index.html" | "/dashboard" => DashboardTemplate {
            active_tab: "dashboard",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/subscriptions" => SubscriptionsTemplate {
            active_tab: "subscriptions",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/nodes" => NodesTemplate {
            active_tab: "nodes",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/outbound-groups" => OutboundGroupsTemplate {
            active_tab: "outbound-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/domain-groups" => DomainGroupsTemplate {
            active_tab: "domain-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/ip-groups" => IpGroupsTemplate {
            active_tab: "ip-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        _ => return None,
    };
    rendered.ok()
}

/// Builds a safe `/login` redirect location preserving the requested page path.
pub fn build_login_redirect(raw_path: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or("/");
    if path == "/" || path == "/index.html" || !is_page_route(path) {
        "/login".to_string()
    } else {
        format!("/login?next={}", path)
    }
}

/// Looks up an embedded static asset by request path, returning `(content_type, bytes)`.
pub fn lookup_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/assets/app.css" => Some(("text/css; charset=utf-8", include_bytes!("assets/app.css"))),
        "/assets/common.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/common.js"),
        )),
        "/assets/pages/login.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/login.js"),
        )),
        "/assets/pages/dashboard.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/dashboard.js"),
        )),
        "/assets/pages/subscriptions.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/subscriptions.js"),
        )),
        "/assets/pages/nodes.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/nodes.js"),
        )),
        "/assets/pages/outbound_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/outbound_groups.js"),
        )),
        "/assets/pages/domain_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/domain_groups.js"),
        )),
        "/assets/pages/ip_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/ip_groups.js"),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_page_route() {
        assert!(is_page_route("/"));
        assert!(is_page_route("/index.html"));
        assert!(is_page_route("/dashboard"));
        assert!(is_page_route("/subscriptions"));
        assert!(is_page_route("/nodes"));
        assert!(is_page_route("/outbound-groups"));
        assert!(is_page_route("/domain-groups"));
        assert!(is_page_route("/ip-groups"));
        assert!(!is_page_route("/login"));
        assert!(!is_page_route("/api/status"));
        assert!(!is_page_route("/assets/app.css"));
        assert!(!is_page_route("/unknown"));
    }

    #[test]
    fn test_render_all_pages_contain_expected_structure() {
        let login = render_page("/login").expect("login page should render");
        assert!(login.contains("id=\"login-pw\""));
        assert!(login.contains("/assets/app.css?v="));
        assert!(login.contains("/assets/pages/login.js?v="));
        assert!(!login.contains("id=\"tab-dashboard\""));

        let cases = [
            (
                "/",
                "id=\"tab-dashboard\"",
                "/assets/pages/dashboard.js",
                "href=\"/\"",
            ),
            (
                "/subscriptions",
                "id=\"tab-subscriptions\"",
                "/assets/pages/subscriptions.js",
                "href=\"/subscriptions\"",
            ),
            (
                "/nodes",
                "id=\"tab-nodes\"",
                "/assets/pages/nodes.js",
                "href=\"/nodes\"",
            ),
            (
                "/outbound-groups",
                "id=\"tab-outbound-groups\"",
                "/assets/pages/outbound_groups.js",
                "href=\"/outbound-groups\"",
            ),
            (
                "/domain-groups",
                "id=\"tab-domain-groups\"",
                "/assets/pages/domain_groups.js",
                "href=\"/domain-groups\"",
            ),
            (
                "/ip-groups",
                "id=\"tab-ip-groups\"",
                "/assets/pages/ip_groups.js",
                "href=\"/ip-groups\"",
            ),
        ];

        for (route, section_id, page_js, active_href) in cases {
            let html = render_page(route).unwrap_or_else(|| panic!("failed to render {}", route));
            assert!(
                html.contains(section_id),
                "{} missing {}",
                route,
                section_id
            );
            assert!(html.contains(page_js), "{} missing {}", route, page_js);
            assert!(
                html.contains(&format!("class=\"nav-btn active\" {}", active_href)),
                "{} should mark {} active",
                route,
                active_href
            );
            assert!(
                html.contains("id=\"modal-pw\""),
                "{} missing shared password modal",
                route
            );
            assert!(
                html.contains("id=\"modal-version\""),
                "{} missing shared version modal",
                route
            );
            assert!(
                html.contains("id=\"ver-check-btn\""),
                "{} missing update check button",
                route
            );
            assert!(
                html.contains(&format!(
                    "class=\"brand-ver\" onclick=\"openVersionModal()\" title=\"查看版本信息\">{}",
                    crate::VERSION
                )),
                "{} missing brand version badge",
                route
            );
            assert!(
                html.contains(&format!("data-release-time=\"{}\"", crate::RELEASE_TIME)),
                "{} missing release time attribute",
                route
            );
            assert!(
                !html.contains("<span>GitHub</span>"),
                "{} should replace header GitHub button with version info button",
                route
            );
            assert!(
                html.contains("github.com/geekdex/zxproxy"),
                "{} should keep footer GitHub link",
                route
            );
            assert!(
                html.contains("/assets/common.js?v="),
                "{} missing common.js",
                route
            );
        }

        let dash_html = render_page("/").expect("dashboard must render");
        for id in [
            "id=\"st-speed\"",
            "id=\"st-traffic\"",
            "id=\"st-fakeip\"",
            "id=\"st-cpu\"",
            "id=\"st-mem\"",
            "id=\"st-rss\"",
            "id=\"st-load\"",
            "id=\"st-sys-uptime\"",
            "id=\"chart-wrap-cpu-mem\"",
            "id=\"chart-tip-cpu-mem\"",
            "id=\"chart-wrap-load\"",
            "id=\"chart-tip-load\"",
            "id=\"chart-wrap-temp\"",
            "id=\"chart-tip-temp\"",
            "id=\"chart-wrap-rss\"",
            "id=\"chart-tip-rss\"",
            "id=\"conn-filter-peer\"",
            "id=\"conn-filter-target\"",
            "id=\"conn-limit-sel\"",
            "id=\"conn-capture-btn\"",
            "id=\"logs-capture-badge\"",
        ] {
            assert!(dash_html.contains(id), "dashboard missing {}", id);
        }

        assert!(render_page("/nonexistent").is_none());

        let nodes_html = render_page("/nodes").expect("nodes must render");
        assert!(nodes_html.contains("http://www.gstatic.com/generate_204"));
        assert!(nodes_html.contains("http://cp.cloudflare.com/generate_204"));
        assert!(nodes_html.contains("id=\"node-pager\""));
        assert!(nodes_html.contains("id=\"btn-test-selected\""));

        let og_html = render_page("/outbound-groups").expect("outbound-groups must render");
        assert!(og_html.contains("id=\"og-dyn-speedtest\""));
        assert!(og_html.contains("http://www.gstatic.com/generate_204"));
        assert!(og_html.contains("http://cp.cloudflare.com/generate_204"));
        assert!(og_html.contains("id=\"og-view-card-btn\""));
        assert!(og_html.contains("id=\"og-view-list-btn\""));
        assert!(og_html.contains("id=\"og-pager\""));

        for (route, card_id, list_id, pager_id) in [
            (
                "/subscriptions",
                "id=\"sub-view-card-btn\"",
                "id=\"sub-view-list-btn\"",
                "id=\"sub-pager\"",
            ),
            (
                "/domain-groups",
                "id=\"dg-view-card-btn\"",
                "id=\"dg-view-list-btn\"",
                "id=\"dg-pager\"",
            ),
            (
                "/ip-groups",
                "id=\"ig-view-card-btn\"",
                "id=\"ig-view-list-btn\"",
                "id=\"ig-pager\"",
            ),
        ] {
            let html = render_page(route).unwrap();
            assert!(html.contains(card_id), "{} missing {}", route, card_id);
            assert!(html.contains(list_id), "{} missing {}", route, list_id);
            assert!(html.contains(pager_id), "{} missing {}", route, pager_id);
        }
    }

    #[test]
    fn test_build_login_redirect() {
        assert_eq!(build_login_redirect("/"), "/login");
        assert_eq!(build_login_redirect("/index.html"), "/login");
        assert_eq!(build_login_redirect("/nodes"), "/login?next=/nodes");
        assert_eq!(
            build_login_redirect("/domain-groups?foo=1"),
            "/login?next=/domain-groups"
        );
        assert_eq!(build_login_redirect("/evil"), "/login");
    }

    #[test]
    fn test_lookup_asset() {
        let (ct_css, css) = lookup_asset("/assets/app.css").expect("app.css must exist");
        assert!(ct_css.starts_with("text/css"));
        assert!(!css.is_empty());

        for js_path in [
            "/assets/common.js",
            "/assets/pages/login.js",
            "/assets/pages/dashboard.js",
            "/assets/pages/subscriptions.js",
            "/assets/pages/nodes.js",
            "/assets/pages/outbound_groups.js",
            "/assets/pages/domain_groups.js",
            "/assets/pages/ip_groups.js",
        ] {
            let (ct, bytes) =
                lookup_asset(js_path).unwrap_or_else(|| panic!("asset {} must exist", js_path));
            assert!(ct.starts_with("application/javascript"));
            assert!(!bytes.is_empty());
        }

        assert!(lookup_asset("/assets/missing.js").is_none());
        assert!(lookup_asset("/assets/../mod.rs").is_none());

        let common_js = std::str::from_utf8(lookup_asset("/assets/common.js").unwrap().1).unwrap();
        assert!(common_js.contains("paginateItems"));
        assert!(common_js.contains("renderPagerBar"));
        assert!(common_js.contains("copyText"));
        assert!(common_js.contains("pagerSig"));
        assert!(common_js.contains("isInteractingInside(el)"));

        let dash_js =
            std::str::from_utf8(lookup_asset("/assets/pages/dashboard.js").unwrap().1).unwrap();
        assert!(dash_js.contains("hasRecentConnsSelection"));
        assert!(dash_js.contains("isRecentConnsFrozenForInteraction"));

        let dg_js =
            std::str::from_utf8(lookup_asset("/assets/pages/domain_groups.js").unwrap().1).unwrap();
        assert!(dg_js.contains("STATE.groups.unshift("));
        assert!(!dg_js.contains("STATE.groups.push("));

        let ig_js =
            std::str::from_utf8(lookup_asset("/assets/pages/ip_groups.js").unwrap().1).unwrap();
        assert!(ig_js.contains("STATE.ip_groups.unshift("));
        assert!(!ig_js.contains("STATE.ip_groups.push("));

        let nodes_js =
            std::str::from_utf8(lookup_asset("/assets/pages/nodes.js").unwrap().1).unwrap();
        assert!(nodes_js.contains("testSingleNode"));
        assert!(nodes_js.contains("testSelectedNodes"));
        assert!(nodes_js.contains("!PAGER_FORCE_UPDATE"));
    }
}
