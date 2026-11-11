use crate::block;
use crate::error::ProxyError;
use crate::pipeline::{self, Inspected, Outcome};
use bytes::Bytes;
use http::{HeaderMap, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use waf_core::{EngineConfig, Mode, Program};

#[derive(Clone)]
pub struct WafEngine {
    program: Arc<Program>,
    config: EngineConfig,
    upstream_base: Arc<str>,
    client: Client<HttpConnector, Full<Bytes>>,
    block_page: Arc<str>,
}

impl WafEngine {
    pub fn new(
        program: Program,
        config: EngineConfig,
        upstream_base: impl Into<String>,
        block_page: Option<String>,
    ) -> Self {
        let base = upstream_base.into().trim_end_matches('/').to_string();
        let client = Client::builder(TokioExecutor::new()).build_http();
        Self {
            program: Arc::new(program),
            config,
            upstream_base: Arc::from(base),
            client,
            block_page: Arc::from(block_page.unwrap_or_else(|| block::DEFAULT_PAGE.to_owned())),
        }
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    pub fn config(&self) -> EngineConfig {
        self.config
    }
}

pub async fn serve(addr: SocketAddr, engine: WafEngine) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(listen = %addr, upstream = %engine.upstream_base, "waf-proxy listening");
    loop {
        let (stream, peer) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let engine = engine.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| handle(engine.clone(), peer, req));
            if let Err(err) = auto::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(error = %err, "connection terminated");
            }
        });
    }
}

async fn handle(
    engine: WafEngine,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let json = block::wants_json(req.headers());

    match pipeline::inspect(&engine.program, engine.config, peer, req).await {
        Ok(Outcome::Allow(inspected)) => {
            if engine.config.mode == Mode::Monitor && pipeline::would_block(&inspected.verdict) {
                tracing::info!(
                    %peer,
                    %method,
                    %path,
                    rule = inspected.verdict.hits.first().map(|h| h.rule_id).unwrap_or(0),
                    score = inspected.verdict.anomaly_score,
                    "request would be blocked (monitor mode)"
                );
            }
            Ok(forward(&engine, *inspected).await)
        }
        Ok(Outcome::Block(verdict)) => {
            let request_id = block::request_id();
            tracing::info!(
                request_id = %request_id,
                %peer,
                %method,
                %path,
                rule = verdict.hits.first().map(|h| h.rule_id).unwrap_or(0),
                rules = %verdict.hits.iter().map(|h| h.rule_id.to_string()).collect::<Vec<_>>().join(","),
                score = verdict.anomaly_score,
                "request blocked"
            );
            Ok(block::block_response(
                &request_id,
                &host,
                json,
                &engine.block_page,
            ))
        }
        Err(ProxyError::BodyTooLarge { limit }) => Ok(status_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("{{\"error\":\"body exceeds {limit} bytes\"}}\n"),
        )),
        Err(err) => {
            tracing::warn!(error = %err, "inspection failure");
            Ok(status_response(
                StatusCode::BAD_GATEWAY,
                "{\"error\":\"bad gateway\"}\n",
            ))
        }
    }
}

async fn forward(engine: &WafEngine, inspected: Inspected) -> Response<Full<Bytes>> {
    let Inspected { parts, body, .. } = inspected;
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let uri_str = format!("{}{}", engine.upstream_base, pq);
    let uri = match uri_str.parse::<Uri>() {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!(error = %err, uri = %uri_str, "invalid upstream uri");
            return status_response(StatusCode::BAD_GATEWAY, "{\"error\":\"bad upstream\"}\n");
        }
    };

    let mut outbound = Request::from_parts(parts, Full::new(body));
    *outbound.uri_mut() = uri.clone();
    if let Some(authority) = uri.authority() {
        if let Ok(value) = http::HeaderValue::from_str(authority.as_str()) {
            outbound.headers_mut().insert(http::header::HOST, value);
        }
    }
    strip_hop_by_hop(outbound.headers_mut());

    match engine.client.request(outbound).await {
        Ok(response) => {
            let (mut parts, incoming) = response.into_parts();
            match incoming.collect().await {
                Ok(collected) => {
                    strip_hop_by_hop(&mut parts.headers);
                    parts.headers.remove(http::header::CONTENT_LENGTH);
                    parts.headers.insert(
                        http::HeaderName::from_static("x-waf-status"),
                        http::HeaderValue::from_static("pass"),
                    );
                    Response::from_parts(parts, Full::new(collected.to_bytes()))
                }
                Err(err) => {
                    tracing::warn!(error = %err, "upstream body error");
                    status_response(StatusCode::BAD_GATEWAY, "{\"error\":\"upstream body\"}\n")
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "upstream request failed");
            status_response(StatusCode::BAD_GATEWAY, "{\"error\":\"upstream\"}\n")
        }
    }
}

pub(crate) fn status_response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("x-waf-status", "reject")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("static status response")
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    const HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for name in HOP {
        headers.remove(*name);
    }
}
