// SPDX-License-Identifier: Apache-2.0

//! Lab-only loopback decision service behind a mutually authenticated frontend.
//! The frontend resolves only explicitly bound synthetic reports sandboxes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::serve::ListenerExt;
use axum::{Json, Router, routing::post};
use openshell_policy_runtime_interface::L7PolicyContext;
use openshell_supervisor_network::l7::{L7Protocol, L7RequestInfo};
use openshell_supervisor_network::opa::OpaEngine;
use openshell_supervisor_network::policy_types::{
    EnforcementSetting, NetworkAction, NetworkInput, TlsSetting,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    subject: Subject,
    request: Request,
    #[serde(rename = "source")]
    _source: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Subject {
    workload: Workload,
    sandbox: Sandbox,
}

#[derive(Deserialize)]
struct Workload {
    namespace: String,
}

#[derive(Deserialize)]
struct Sandbox {
    uid: String,
}

// The EPE rule requests no user-controlled headers or body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    scheme: String,
    authority: String,
    method: String,
    path: String,
}

struct Bindings {
    weekly: OpaEngine,
}

impl Bindings {
    fn fixtures() -> miette::Result<Self> {
        let root = Path::new("/lab");
        let rego = root.join("sandbox-policy.rego");
        let samples = root;
        // Only these trusted, sandbox-wide fixtures can be loaded. AgentIO
        // cannot attest executable paths, so never relax a caller's policy.
        let load = |name: &str| {
            OpaEngine::from_files_for_endpoint_only_proxy(&rego, &samples.join(name), None)
        };
        Ok(Self {
            weekly: load("candidate.yaml")?,
        })
    }

    fn allowed(&self, call: Invocation) -> miette::Result<bool> {
        if call.subject.workload.namespace != "openshell-reporter-lab"
            || call.subject.sandbox.uid.is_empty()
        {
            return Ok(false);
        }
        let engine = &self.weekly;
        let req = call.request;
        // Accept only this lab's two canonical transports and synthetic endpoints.
        let (host, port) = match (req.scheme.as_str(), req.authority.as_str()) {
            ("http", "reports.openshell-reporter-lab.svc.cluster.local:8080") => {
                ("reports.openshell-reporter-lab.svc.cluster.local", 8080)
            }
            (
                "https",
                "reports.openshell-reporter-lab.svc.cluster.local"
                | "reports.openshell-reporter-lab.svc.cluster.local:443",
            ) => ("reports.openshell-reporter-lab.svc.cluster.local", 443),
            _ => return Ok(false),
        };
        if !req.path.starts_with('/')
            || req.path.len() > 256
            || req.path.contains("//")
            || req.path.split('/').any(|s| matches!(s, "." | ".."))
            || !req
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
            || !matches!(
                req.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
            )
        {
            return Ok(false);
        }
        let network = NetworkInput {
            host: host.to_owned(),
            port,
            binary_path: PathBuf::new(),
            binary_sha256: String::new(),
            ancestors: vec![],
            cmdline_paths: vec![],
        };
        let auth = engine.authorize_egress(&network)?;
        let NetworkAction::Allow {
            matched_policy: Some(policy_name),
        } = auth.action
        else {
            return Ok(false);
        };
        let [endpoint] = auth.endpoint_configs.as_slice() else {
            return Ok(false);
        };
        if endpoint.protocol.l7() != Some(L7Protocol::Rest)
            || endpoint.enforcement != EnforcementSetting::Enforce
            || endpoint.tls != TlsSetting::Auto
        {
            return Ok(false);
        }
        let context = L7PolicyContext {
            host: network.host,
            port: network.port,
            policy_name,
            ..Default::default()
        };
        let request = L7RequestInfo {
            action: req.method,
            target: req.path,
            query_params: HashMap::new(),
            graphql: None,
            jsonrpc: None,
        };
        let evaluator = engine.clone_engine_for_tunnel(auth.generation)?;
        Ok(evaluator.evaluate_request(&context, &request)?.allowed)
    }
}

fn decision(bindings: &Bindings, body: &[u8]) -> Value {
    let allowed = serde_json::from_slice(body)
        .ok()
        .and_then(|invocation| bindings.allowed(invocation).ok())
        .unwrap_or(false);
    if allowed {
        json!({"action":"continue"})
    } else {
        json!({"action":"respond","reason":"openshell_denied","response":{"statusCode":403}})
    }
}

async fn callout(State(bindings): State<Arc<Bindings>>, body: Bytes) -> Json<Value> {
    Json(decision(&bindings, &body))
}

#[tokio::main]
async fn main() -> miette::Result<()> {
    use miette::IntoDiagnostic;
    let app = Router::new()
        .route("/callout", post(callout))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Arc::new(Bindings::fixtures()?));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18080")
        .await
        .into_diagnostic()?;
    println!(
        "http://{}/callout",
        listener.local_addr().into_diagnostic()?
    );
    let listener =
        listener.tap_io(|stream| openshell_core::net::set_tcp_nodelay_best_effort(stream));
    axum::serve(listener, app).await.into_diagnostic()
}
