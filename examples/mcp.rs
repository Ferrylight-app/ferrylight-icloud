//! One read-only tool over embedded synthetic examples. No runtime configuration.
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const VERSION: &str = "2025-11-25";
const TOOL: &str = "read_sample_page";

fn handle(req: &Value, cases: &[Value], ready: bool) -> Result<Value, (i32, &'static str)> {
    let params = &req["params"];
    match req["method"].as_str() {
        Some("initialize") => {
            let version = match params["protocolVersion"].as_str() {
                Some(v @ ("2025-06-18" | "2025-03-26")) => v,
                _ => VERSION,
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"ferrylight-samples","version":env!("CARGO_PKG_VERSION")}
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
            }]}))
        }
        Some("tools/call") => {
            let args = &params["arguments"];
            if params["name"] != TOOL || args.as_object().map(|o| o.len()) != Some(1) {
                return Err((-32602, "Expected one sample argument for read_sample_page"));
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
    let cases: Vec<Value> = serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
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
                id = req["id"].clone();
                if req["method"] == "initialize" {
                    initialized = true
                }
                handle(&req, &cases, ready)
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
