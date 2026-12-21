use super::*;

fn pins() -> Value {
    object([
        ("package_digest", text("sha256:package")),
        ("schema_digest", text("sha256:schema")),
    ])
}

fn run_sources(files: &[(&str, &str, &str)], symbols: &[(&str, &str, &str, &str)]) -> Outcome {
    let sources: Vec<Source<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, (path, module, src))| Source {
            path,
            module,
            text: src,
            digest: match idx {
                0 => "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                1 => "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                2 => "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                _ => "sha256:4444444444444444444444444444444444444444444444444444444444444444",
            },
        })
        .collect();
    let admitted: BTreeSet<&str> = sources.iter().map(|s| s.path).collect();
    evidence_group(
        &sources,
        &admitted,
        &pins(),
        false,
        |path, name, kind, _line| {
            symbols
                .iter()
                .find(|(p, n, k, _)| *p == path && *n == name && *k == kind)
                .map(|(_, _, _, id)| (*id).to_owned())
        },
    )
    .unwrap()
}

fn facts(outcome: &Outcome) -> &[Value] {
    outcome
        .group
        .get("facts")
        .and_then(Value::as_array)
        .unwrap()
}

fn coverage(outcome: &Outcome) -> &str {
    outcome
        .group
        .get("coverage")
        .and_then(Value::as_str)
        .unwrap()
}

fn uncertainty_details(outcome: &Outcome) -> Vec<&str> {
    outcome
        .uncertainty
        .iter()
        .filter_map(|u| u.get("detail").and_then(Value::as_str))
        .collect()
}

#[test]
fn observed_tools_use_native_anchors_and_report_dynamic_scope() {
    let source = "from mcp.server.fastmcp import FastMCP as MCP\nserver = MCP('demo')\n@server.tool(name='find', description='Search records')\ndef lookup(query: str, limit: int = 10) -> list[str]:\n    return [query]\n";
    let syms = [
        (
            "src/server.py",
            "server.server",
            "variable",
            "native-server",
        ),
        (
            "src/server.py",
            "server.lookup",
            "function",
            "native-handler",
        ),
    ];
    let outcome = run_sources(&[("src/server.py", "server", source)], &syms);
    assert_eq!(coverage(&outcome), "complete");
    assert!(outcome.uncertainty.is_empty());
    let rows = facts(&outcome);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get("subject").and_then(Value::as_str),
        Some("native-handler")
    );
    assert_eq!(
        rows[0]
            .get("references")
            .and_then(|v| v.get("server"))
            .and_then(Value::as_str),
        Some("native-server")
    );
    let payload = rows[0].get("payload").unwrap();
    assert_eq!(payload.get("name").and_then(Value::as_str), Some("find"));
    assert_eq!(
        payload.get("description").and_then(Value::as_str),
        Some("Search records")
    );
    assert_eq!(
        payload.get("handler_native").and_then(Value::as_str),
        Some("native-handler")
    );
    assert_eq!(
        payload.get("server_native").and_then(Value::as_str),
        Some("native-server")
    );
    assert_eq!(
        payload.get("return_annotation").and_then(Value::as_str),
        Some("list[str]")
    );
    let params = payload.get("parameters").and_then(Value::as_array).unwrap();
    assert_eq!(params.len(), 2);
    assert_eq!(params[0].get("name").and_then(Value::as_str), Some("query"));
    assert_eq!(
        params[0].get("annotation").and_then(Value::as_str),
        Some("str")
    );
    assert_eq!(params[0].get("has_default"), Some(&Value::Bool(false)));
    assert_eq!(params[1].get("name").and_then(Value::as_str), Some("limit"));
    assert_eq!(params[1].get("has_default"), Some(&Value::Bool(true)));
    let limits = payload
        .get("limitations")
        .and_then(Value::as_array)
        .unwrap();
    assert!(limits
        .iter()
        .any(|v| v.as_str() == Some("runtime-catalog-unobserved")));

    // Passing server into an unknown function taints the server and reports partial coverage.
    let dynamic = format!("{source}\ninstall(server)\n");
    let outcome = run_sources(&[("src/server.py", "server", &dynamic)], &syms);
    assert_eq!(coverage(&outcome), "partial");
    assert!(facts(&outcome).is_empty());
    assert!(uncertainty_details(&outcome).contains(&"fastmcp-server-escaped"));
}

#[test]
fn module_import_alias_and_provable_subclass_succeed() {
    let base = "import mcp.server.fastmcp as fm\nclass AppMCP(fm.FastMCP):\n    \"\"\"Typed app server.\"\"\"\n    pass\n";
    let main = "from .base import AppMCP\nserver = AppMCP('demo')\n@server.tool\ndef ping() -> str:\n    \"\"\"Health check.\"\"\"\n    return 'ok'\n\nif __name__ == '__main__':\n    server.run()\n";
    let outcome = run_sources(
        &[
            ("src/app/base.py", "app.base", base),
            ("src/app/main.py", "app.main", main),
        ],
        &[
            ("src/app/main.py", "app.main.server", "variable", "srv-1"),
            ("src/app/main.py", "app.main.ping", "function", "fn-ping"),
        ],
    );
    assert_eq!(coverage(&outcome), "complete", "{:?}", outcome.uncertainty);
    let rows = facts(&outcome);
    assert_eq!(rows.len(), 1);
    let payload = rows[0].get("payload").unwrap();
    assert_eq!(payload.get("name").and_then(Value::as_str), Some("ping"));
    assert_eq!(
        payload.get("description").and_then(Value::as_str),
        Some("Health check.")
    );
    let paths: Vec<&str> = rows[0]
        .get("sources")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|s| s.get("path").and_then(Value::as_str))
        .collect();
    assert_eq!(paths, vec!["src/app/base.py", "src/app/main.py"]);
}

#[test]
fn subclass_overriding_tool_is_unverified_and_partial() {
    let src = "from mcp.server.fastmcp import FastMCP\nclass CustomMCP(FastMCP):\n    def tool(self, *args, **kwargs):\n        return super().tool(*args, **kwargs)\nserver = CustomMCP('demo')\n@server.tool()\ndef ping():\n    return 'ok'\n";
    let outcome = run_sources(
        &[("src/server.py", "server", src)],
        &[
            ("src/server.py", "server.server", "variable", "srv-1"),
            ("src/server.py", "server.ping", "function", "fn-ping"),
        ],
    );
    assert_eq!(coverage(&outcome), "partial");
    assert!(facts(&outcome).is_empty());
    assert!(uncertainty_details(&outcome).contains(&"fastmcp-subclass-unverified"));
}

#[test]
fn nested_registrar_called_unconditionally_tracks_cross_file_closure() {
    let server_py = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('orders')\n";
    let handlers_py = "def get_order(order_id: str) -> dict[str, str]:\n    \"\"\"Fetch one order.\"\"\"\n    return {'id': order_id}\n";
    let reg_py = "from .handlers import get_order\ndef register_tools(mcp):\n    mcp.tool(name='orders.get')(get_order)\n    @mcp.tool(name='orders.ping')\n    def ping() -> str:\n        return 'ok'\n";
    let main_py = "from .server import server\nfrom .registrars import register_tools\nregister_tools(server)\n";
    let outcome = run_sources(
        &[
            ("src/app/server.py", "app.server", server_py),
            ("src/app/handlers.py", "app.handlers", handlers_py),
            ("src/app/registrars.py", "app.registrars", reg_py),
            ("src/app/main.py", "app.main", main_py),
        ],
        &[
            (
                "src/app/server.py",
                "app.server.server",
                "variable",
                "srv-orders",
            ),
            (
                "src/app/handlers.py",
                "app.handlers.get_order",
                "function",
                "fn-get-order",
            ),
            (
                "src/app/registrars.py",
                "app.registrars.register_tools",
                "function",
                "fn-reg",
            ),
            (
                "src/app/registrars.py",
                "app.registrars.register_tools.<locals>.ping",
                "function",
                "fn-nested-ping",
            ),
        ],
    );
    assert_eq!(coverage(&outcome), "complete", "{:?}", outcome.uncertainty);
    let rows = facts(&outcome);
    assert_eq!(rows.len(), 2);
    let get_fact = rows
        .iter()
        .find(|f| {
            f.get("payload")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                == Some("orders.get")
        })
        .unwrap();
    assert_eq!(
        get_fact.get("subject").and_then(Value::as_str),
        Some("fn-get-order")
    );
    assert_eq!(
        get_fact
            .get("references")
            .and_then(|r| r.get("registrar"))
            .and_then(Value::as_str),
        Some("fn-reg")
    );
    let sources_paths: Vec<&str> = get_fact
        .get("sources")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|s| s.get("path").and_then(Value::as_str))
        .collect();
    assert_eq!(
        sources_paths,
        vec![
            "src/app/handlers.py",
            "src/app/main.py",
            "src/app/registrars.py",
            "src/app/server.py"
        ]
    );
}

#[test]
fn lookalike_rebinding_dynamic_name_conditional_and_uncalled_registrar_never_claim_complete() {
    let syms = [
        ("src/server.py", "server.server", "variable", "srv-1"),
        ("src/server.py", "server.handler", "function", "fn-1"),
        (
            "src/server.py",
            "server.register_unused",
            "function",
            "fn-reg",
        ),
        (
            "src/server.py",
            "server.register_unused.<locals>.ghost",
            "function",
            "fn-ghost",
        ),
    ];

    // 1. Third-party lookalike FastMCP
    let lookalike = "from thirdparty.fastmcp import FastMCP\nserver = FastMCP('fake')\n@server.tool()\ndef handler():\n    return 1\n";
    let out = run_sources(&[("src/server.py", "server", lookalike)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-lookalike-server"));

    // 2. Server rebinding
    let rebind = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\n@server.tool()\ndef handler():\n    return 1\nserver = object()\n";
    let out = run_sources(&[("src/server.py", "server", rebind)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-server-rebound"));

    // 3. Dynamic tool name
    let dynamic_name = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\n@server.tool(name=compute_name())\ndef handler():\n    return 1\n";
    let out = run_sources(&[("src/server.py", "server", dynamic_name)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-dynamic-tool-name"));

    // 4. Uncalled registrar
    let uncalled = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\ndef register_unused(mcp):\n    @mcp.tool()\n    def ghost():\n        return 1\n";
    let out = run_sources(&[("src/server.py", "server", uncalled)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-uncalled-registrar"));

    // 5. Conditional registration
    let conditional = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\nif FEATURE_FLAG:\n    @server.tool()\n    def handler():\n        return 1\n";
    let out = run_sources(&[("src/server.py", "server", conditional)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-conditional-registration"));

    // 6. Wrapper decorator stacked with @server.tool()
    let wrapped = "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\n@audit_log\n@server.tool()\ndef handler():\n    return 1\n";
    let out = run_sources(&[("src/server.py", "server", wrapped)], &syms);
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"fastmcp-wrapper-unknown"));

    // 7. Local shadowing of `mcp` package
    let shadowed = run_sources(
        &[
            ("src/mcp/server/fastmcp.py", "mcp.server.fastmcp", "class FastMCP:\n    pass\n"),
            (
                "src/server.py",
                "server",
                "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('a')\n@server.tool()\ndef handler():\n    return 1\n",
            ),
        ],
        &syms,
    );
    assert_eq!(coverage(&shadowed), "partial");
    assert!(facts(&shadowed).is_empty());
    assert!(uncertainty_details(&shadowed).contains(&"fastmcp-local-shadow"));
}
