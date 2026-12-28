use crate::doctor::backend::{Endpoint, Invocation, Session};
use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::manifest::{DESKTOP_MCP_PYTHON, DESKTOP_MCP_SCRIPT};
use serde_json::{Value as Json, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

const PROTOCOL_VERSION: &str = "2025-06-18";
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUIRED_TOOLS: [&str; 7] = [
    "screenshot",
    "click",
    "drag",
    "type_text",
    "key",
    "windows",
    "screen_info",
];

pub fn desktop_mcp(probe: &Probe) -> CheckResult {
    let home = probe.backend.account()?.home;
    let claude = claude_server(probe, &home.join(".claude.json"));
    let codex = codex_server(probe, &home.join(".codex/config.toml"));
    let mut commands = BTreeSet::new();
    let mut problems = Vec::new();
    for (agent, server) in [("Claude Code", claude), ("Codex", codex)] {
        match server {
            Ok(arguments) => {
                commands.insert(arguments);
            }
            Err(problem) => problems.push(format!("{agent}: {problem}")),
        }
    }
    let mut tool_count = 0;
    for arguments in commands {
        match list_tools(probe, arguments) {
            Ok(tools) => {
                tool_count = tools.len();
                let missing: Vec<&str> = REQUIRED_TOOLS
                    .into_iter()
                    .filter(|tool| !tools.contains(*tool))
                    .collect();
                if !missing.is_empty() {
                    problems.push(format!("the server lacks {}", missing.join(", ")));
                }
            }
            Err(problem) => problems.push(format!("the server does not work: {problem}")),
        }
    }
    if problems.is_empty() {
        Ok(Verdict::Healthy(format!(
            "Claude Code and Codex start {DESKTOP_MCP_SCRIPT} with {tool_count} tools"
        )))
    } else {
        Err(problems.join("; "))
    }
}

fn claude_server(probe: &Probe, path: &Path) -> Result<Vec<String>, String> {
    let text = read(probe, path)?;
    let settings: Json =
        serde_json::from_str(&text).map_err(|_| format!("{} is not valid JSON", path.display()))?;
    pinned_arguments(&settings["mcpServers"]["desktop"])
}

fn codex_server(probe: &Probe, path: &Path) -> Result<Vec<String>, String> {
    let text = read(probe, path)?;
    let settings: toml::Table = text
        .parse()
        .map_err(|_| format!("{} is not valid TOML", path.display()))?;
    let server = settings
        .get("mcp_servers")
        .and_then(|servers| servers.get("desktop"))
        .map_or(Json::Null, |server| json!(server));
    let arguments = pinned_arguments(&server)?;
    if server["default_tools_approval_mode"] != json!("approve") {
        return Err("default_tools_approval_mode is not \"approve\"".to_owned());
    }
    Ok(arguments)
}

fn read(probe: &Probe, path: &Path) -> Result<String, String> {
    probe
        .backend
        .read(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn pinned_arguments(server: &Json) -> Result<Vec<String>, String> {
    if !server.is_object() {
        return Err("the desktop server is not configured".to_owned());
    }
    if server["enabled"] == json!(false) {
        return Err("the desktop server is disabled".to_owned());
    }
    let allowed: [&[&str]; 2] = [&[DESKTOP_MCP_SCRIPT], &["-u", DESKTOP_MCP_SCRIPT]];
    allowed
        .into_iter()
        .find(|arguments| {
            server["command"] == json!(DESKTOP_MCP_PYTHON) && server["args"] == json!(arguments)
        })
        .map(|arguments| arguments.iter().map(|text| (*text).to_owned()).collect())
        .ok_or_else(|| {
            format!("the desktop server must run {DESKTOP_MCP_PYTHON} {DESKTOP_MCP_SCRIPT}")
        })
}

fn list_tools(probe: &Probe, arguments: Vec<String>) -> Result<BTreeSet<String>, String> {
    let server = Invocation::new(DESKTOP_MCP_PYTHON, arguments);
    let mut session = probe.backend.connect(&Endpoint::StandardStreams(server))?;
    let hello = request(
        session.as_mut(),
        0,
        "initialize",
        &json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "nue-doctor", "version": env!("CARGO_PKG_VERSION")},
        }),
    )?;
    if !hello["protocolVersion"].is_string() || !hello["capabilities"]["tools"].is_object() {
        return Err(format!("initialize: the server offers no tools: {hello}"));
    }
    session.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    let listed = request(session.as_mut(), 1, "tools/list", &json!({}))?;
    let tools = listed["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str())
        .map(str::to_owned)
        .collect();
    session.finish(EXIT_TIMEOUT)?;
    Ok(tools)
}

fn request(
    session: &mut dyn Session,
    id: u64,
    method: &str,
    parameters: &Json,
) -> Result<Json, String> {
    let describe = |reason: String| format!("{method}: {reason}");
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": parameters,
        }))
        .map_err(describe)?;
    let mut reply = session.receive(REPLY_TIMEOUT).map_err(describe)?;
    if reply["id"] != json!(id) || !reply["result"].is_object() {
        return Err(describe(format!("unexpected reply {reply}")));
    }
    Ok(reply["result"].take())
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::mock::{CLAUDE_SETTINGS, CODEX_SETTINGS, McpFault, assert_check};

    const CLAUDE_PATH: &str = "/home/agent/.claude.json";
    const CODEX_PATH: &str = "/home/agent/.codex/config.toml";

    #[test]
    fn both_agents_must_pin_the_system_python_and_script() {
        assert_check("screen.desktop-mcp", Status::Ok, "7 tools", |_| {});
        for (from, to) in [
            ("/usr/bin/python3", "python3"),
            ("/usr/bin/python3", "/usr/bin/env"),
            ("/usr/bin/python3", "/opt/venv/bin/python3"),
            ("/usr/local/lib/nue/desktop_mcp.py", "/tmp/desktop_mcp.py"),
            ("[\"/usr/local", "[\"-m\", \"/usr/local"),
        ] {
            for (path, settings, agent) in [
                (CLAUDE_PATH, CLAUDE_SETTINGS, "Claude Code: "),
                (CODEX_PATH, CODEX_SETTINGS, "Codex: "),
            ] {
                assert_check("screen.desktop-mcp", Status::Fail, agent, |backend| {
                    backend.file(path, &settings.replace(from, to));
                });
            }
        }
    }

    #[test]
    fn unbuffered_python_is_allowed() {
        assert_check("screen.desktop-mcp", Status::Ok, "7 tools", |backend| {
            for (path, settings) in [(CLAUDE_PATH, CLAUDE_SETTINGS), (CODEX_PATH, CODEX_SETTINGS)] {
                let unbuffered = settings.replace("[\"/usr/local", "[\"-u\", \"/usr/local");
                backend.file(path, &unbuffered);
            }
        });
    }

    #[test]
    fn missing_malformed_and_disabled_settings_fail() {
        for path in [CLAUDE_PATH, CODEX_PATH] {
            assert_check(
                "screen.desktop-mcp",
                Status::Fail,
                "cannot read",
                |backend| {
                    backend.remove(path);
                },
            );
            assert_check(
                "screen.desktop-mcp",
                Status::Fail,
                "is not valid",
                |backend| {
                    backend.file(path, "{ broken");
                },
            );
        }
        assert_check(
            "screen.desktop-mcp",
            Status::Fail,
            "not configured",
            |backend| {
                backend.file(CLAUDE_PATH, "{\"mcpServers\": {}}");
            },
        );
        assert_check(
            "screen.desktop-mcp",
            Status::Fail,
            "is disabled",
            |backend| {
                backend.file(CODEX_PATH, &format!("{CODEX_SETTINGS}enabled = false\n"));
            },
        );
    }

    #[test]
    fn a_codex_table_inside_a_string_is_not_a_configuration() {
        let quoted = format!("instructions = '''\n{CODEX_SETTINGS}'''\n");
        assert_check(
            "screen.desktop-mcp",
            Status::Fail,
            "Codex: the desktop server is not configured",
            |backend| {
                backend.file(CODEX_PATH, &quoted);
            },
        );
    }

    #[test]
    fn codex_must_approve_the_tools() {
        for replacement in ["\"prompt\"", "\"auto\""] {
            let settings = CODEX_SETTINGS.replace("\"approve\"", replacement);
            assert_check(
                "screen.desktop-mcp",
                Status::Fail,
                "approval_mode",
                |backend| {
                    backend.file(CODEX_PATH, &settings);
                },
            );
        }
    }

    #[test]
    fn the_server_must_complete_the_handshake() {
        for (fault, detail) in [
            (McpFault::DoesNotStart, "cannot start"),
            (McpFault::RejectsInitialize, "initialize: unexpected reply"),
            (McpFault::NoToolCapability, "offers no tools"),
            (McpFault::RejectsToolList, "tools/list: unexpected reply"),
            (McpFault::LacksScreenshot, "lacks screenshot"),
        ] {
            assert_check("screen.desktop-mcp", Status::Fail, detail, |backend| {
                backend.mcp_fault = Some(fault);
            });
        }
    }
}
