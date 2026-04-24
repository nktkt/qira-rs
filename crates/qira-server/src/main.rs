//! `qira` — a minimal HTTP server that loads an ELF, traces it, and serves a
//! time-travel debugger UI at http://127.0.0.1:3100.

use anyhow::Result;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Html,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;

struct AppState {
    binary: qira_core::LoadedBinary,
    trace: qira_core::Trace,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().collect();
    let elf_path = args
        .get(1)
        .ok_or_else(|| anyhow::anyhow!("usage: qira <elf>"))?
        .clone();

    tracing::info!("loading {}", elf_path);
    let binary = qira_binary::load_elf(&PathBuf::from(&elf_path))?;
    tracing::info!(
        "loaded {:?} binary: entry=0x{:x}, {} segments, {} instructions",
        binary.arch,
        binary.entry,
        binary.segments.len(),
        binary.instructions.len()
    );

    tracing::info!("tracing...");
    let cfg = qira_tracer::TraceConfig::default();
    let trace = qira_tracer::trace_binary(&binary, &cfg)?;
    tracing::info!("trace recorded: {} events", trace.len());

    let state = Arc::new(AppState { binary, trace });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/binary", get(get_binary))
        .route("/api/trace", get(get_trace_meta))
        .route("/api/trace/event/:clnum", get(get_event))
        .route("/api/trace/events", get(get_events_range))
        .nest_service(
            "/static",
            tower_http::services::ServeDir::new("crates/qira-server/static"),
        )
        .layer(tower_http::cors::CorsLayer::permissive())
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3100").await?;
    tracing::info!("listening on http://127.0.0.1:3100");
    axum::serve(listener, app).await?;
    Ok(())
}

// ---------- HTML ----------

async fn serve_index() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
}

// ---------- /api/binary ----------

/// DTO for a segment that omits the (potentially huge) raw bytes.
#[derive(Serialize)]
struct SegmentDto {
    vaddr: u64,
    size: u64,
    readable: bool,
    writable: bool,
    executable: bool,
    /// Number of bytes in the segment (same as `size`, provided for convenience).
    data_len: usize,
}

#[derive(Serialize)]
struct BinaryDto<'a> {
    arch: qira_core::Architecture,
    entry: u64,
    segments: Vec<SegmentDto>,
    instructions: &'a [qira_core::DisasmInstruction],
}

async fn get_binary(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let segments: Vec<SegmentDto> = state
        .binary
        .segments
        .iter()
        .map(|s| SegmentDto {
            vaddr: s.vaddr,
            size: s.size,
            readable: s.readable,
            writable: s.writable,
            executable: s.executable,
            data_len: s.data.len(),
        })
        .collect();

    let dto = BinaryDto {
        arch: state.binary.arch,
        entry: state.binary.entry,
        segments,
        instructions: &state.binary.instructions,
    };

    Json(serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null))
}

// ---------- /api/trace ----------

#[derive(Serialize)]
struct TraceMetaDto {
    arch: qira_core::Architecture,
    entry: u64,
    total_events: usize,
}

async fn get_trace_meta(State(state): State<Arc<AppState>>) -> Json<TraceMetaDto> {
    Json(TraceMetaDto {
        arch: state.trace.arch,
        entry: state.trace.entry,
        total_events: state.trace.events.len(),
    })
}

// ---------- /api/trace/event/:clnum ----------

async fn get_event(
    State(state): State<Arc<AppState>>,
    Path(clnum): Path<u64>,
) -> std::result::Result<Json<qira_core::TraceEvent>, StatusCode> {
    let idx = clnum as usize;
    state
        .trace
        .events
        .get(idx)
        .cloned()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

// ---------- /api/trace/events?from=&to= ----------

#[derive(serde::Deserialize)]
struct EventRangeQuery {
    from: Option<u64>,
    to: Option<u64>,
}

const MAX_EVENTS_PER_RANGE: usize = 1000;

async fn get_events_range(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventRangeQuery>,
) -> Json<Vec<qira_core::TraceEvent>> {
    let total = state.trace.events.len();
    if total == 0 {
        return Json(Vec::new());
    }

    let from = q.from.unwrap_or(0) as usize;
    let to = q.to.map(|t| t as usize).unwrap_or(total);

    let from = from.min(total);
    let to = to.min(total).max(from);
    let to = (from + MAX_EVENTS_PER_RANGE).min(to);

    Json(state.trace.events[from..to].to_vec())
}
