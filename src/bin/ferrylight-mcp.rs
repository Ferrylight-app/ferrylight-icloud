//! Read-only page projection over stdio. No runtime configuration.
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const VERSION: &str = "2025-11-25";
const TOOL: &str = "read_sample_page";

fn handle(req: &Value, cases: &[Value], ready: bool) -> Result<Value, (i32, &'static str)> {
    let params = &req["params"];
    match req["method"].as_str() {
        Some("initialize") => {
            if !params["protocolVersion"].is_string()
                || !params["capabilities"].is_object()
                || !params["clientInfo"]["name"].is_string()
                || !params["clientInfo"]["version"].is_string()
            {
                return Err((-32602, "Invalid initialization"));
            }
            let version = match params["protocolVersion"].as_str() {
                Some(v @ ("2025-06-18" | "2025-03-26")) => v,
                _ => VERSION,
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"ferrylight-icloud","version":env!("CARGO_PKG_VERSION")}
            }))
        }
        Some("ping") => Ok(json!({})),
        _ if !ready => Err((-32002, "Initialize first")),
        Some("tools/list") => {
            let names: Vec<_> = cases.iter().map(|c| &c["name"]).collect();
            Ok(json!({"tools":[{
                "name":TOOL,
                "description":"Project one built-in synthetic photo page using Rust.",
                "annotations":{"readOnlyHint":true,"openWorldHint":false},
                "inputSchema":{"type":"object","properties":{"sample":{"type":"string","enum":names}},
                               "required":["sample"],"additionalProperties":false}
            },{
                "name":"read_page",
                "description":"Project one normalized offline photo page. Supply no secrets.",
                "annotations":{"readOnlyHint":true,"openWorldHint":false},
                "inputSchema":{"type":"object","properties":{"page":{"type":"object"}},
                    "required":["page"],"additionalProperties":false}
            }]}))
        }
        Some("tools/call") => {
            let args = &params["arguments"];
            if params["name"] == "read_page"
                && args["page"].is_object()
                && args.as_object().is_some_and(|o| o.len() == 1)
            {
                let text = ferrylight_icloud::read_page(args["page"].to_string());
                return Ok(json!({"isError":text.starts_with(r#"{"error":"#),
                                 "content":[{"type":"text","text":text}]}));
            }
            if params["name"] != TOOL || args.as_object().map(|o| o.len()) != Some(1) {
                return Err((-32602, "Invalid tool or arguments"));
            }
            let case = cases
                .iter()
                .find(|c| c["name"] == args["sample"])
                .ok_or((-32602, "Unknown sample"))?;
            let text = ferrylight_icloud::read_page(case["input"].to_string());
            Ok(json!({"content":[{"type":"text","text":text}]}))
        }
        _ => Err((-32601, "Unknown method")),
    }
}

fn main() -> io::Result<()> {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../fixtures/pages.json")).unwrap();
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let (mut initialized, mut ready) = (false, false);
    loop {
        let mut line = Vec::new();
        if input.by_ref().take(65537).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.len() > 65536 {
            break;
        }
        let parsed = serde_json::from_slice::<Value>(&line);
        let mut id = Value::Null;
        let result = match parsed {
            Err(_) => Err((-32700, "Invalid JSON")),
            Ok(req) if req["jsonrpc"] == "2.0" && req["method"].is_string() => {
                if req.get("id").is_none() {
                    if initialized && req["method"] == "notifications/initialized" {
                        ready = true
                    }
                    continue;
                }
                if !(req["id"].is_string() || req["id"].is_i64()) {
                    Err((-32600, "Invalid request id"))
                } else {
                    id = req["id"].clone();
                    let init = req["method"] == "initialize";
                    if init && initialized {
                        Err((-32600, "Already initialized"))
                    } else if req.get("params").is_some_and(|p| !p.is_object()) {
                        Err((-32602, "Invalid parameters"))
                    } else {
                        let result = handle(&req, &cases, ready);
                        initialized |= init && result.is_ok();
                        result
                    }
                }
            }
            _ => Err((-32600, "Invalid request")),
        };
        let response = match result {
            Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
            Err((code, message)) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
            }
        };
        writeln!(output, "{response}")?;
        output.flush()?;
    }
    Ok(())
}
