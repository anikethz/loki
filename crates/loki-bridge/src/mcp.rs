//! `loki-bridge mcp`: the MCP server on standard input and output. It only
//! translates; the app applies the rules and asks the user.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use loki_core::{
    Secret,
    generator::GeneratorOptions,
    protocol::{ClientKind, CreateFields, Request, Response, UpdateFields},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, ReadBuf};
use uuid::Uuid;

use crate::app;

/// Set when the MCP client closes our input, so nothing waits for it any more.
static INPUT: app::Input = app::Input::new();

/// Standard input that notes its own end.
struct Watched<R>(R);

impl<R: AsyncRead + Unpin> AsyncRead for Watched<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let room = buffer.remaining() > 0;
        let result = Pin::new(&mut self.0).poll_read(context, buffer);
        match &result {
            Poll::Ready(Ok(())) if room && buffer.filled().len() == before => INPUT.closed(),
            Poll::Ready(Err(_)) => INPUT.closed(),
            _ => {}
        }
        result
    }
}

pub fn run() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let (input, output) = rmcp::transport::stdio();
        let service = Loki.serve((Watched(input), output)).await?;
        service.waiting().await?;
        anyhow::Ok(())
    });
    // A request still waiting at a prompt must not keep the process alive.
    runtime.shutdown_background();
    result
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchParams {
    /// Matched against title, username, URLs and tags. Empty lists everything.
    #[serde(default)]
    query: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct IdParams {
    /// Entry ID from search_entries.
    id: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunParams {
    /// Entry ID whose password the program receives.
    id: String,
    /// Native program (on Windows an .exe file): an absolute path on a local
    /// drive, or a bare name found on PATH. Scripts and batch files are refused.
    program: String,
    /// Arguments, passed as they are; no shell reads them.
    #[serde(default)]
    args: Vec<String>,
    /// Absolute path of the working folder.
    cwd: String,
}

/// How to generate a password. Defaults: 20 characters of every kind.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GenerateParams {
    /// 8 to 128.
    length: Option<usize>,
    lowercase: Option<bool>,
    uppercase: Option<bool>,
    digits: Option<bool>,
    symbols: Option<bool>,
}

impl From<GenerateParams> for GeneratorOptions {
    fn from(p: GenerateParams) -> Self {
        let default = Self::default();
        Self {
            length: p.length.unwrap_or(default.length),
            lowercase: p.lowercase.unwrap_or(default.lowercase),
            uppercase: p.uppercase.unwrap_or(default.uppercase),
            digits: p.digits.unwrap_or(default.digits),
            symbols: p.symbols.unwrap_or(default.symbols),
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateParams {
    title: String,
    #[serde(default)]
    username: String,
    /// Give either this or generate.
    password: Option<String>,
    /// Have Loki make the password, so that you never see it.
    generate: Option<GenerateParams>,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    tags: Vec<String>,
}

/// Fields left out keep their current value.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UpdateParams {
    id: String,
    title: Option<String>,
    username: Option<String>,
    /// At most one of password and generate.
    password: Option<String>,
    generate: Option<GenerateParams>,
    /// Replaces the whole list.
    urls: Option<Vec<String>>,
    notes: Option<String>,
    /// Replaces the whole list.
    tags: Option<Vec<String>>,
}

fn parse_id(id: &str) -> Result<Uuid, ErrorData> {
    Uuid::parse_str(id).map_err(|_| ErrorData::invalid_params("id is not a valid entry ID", None))
}

fn failed(message: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

/// The tool result for the app's reply. `done` answers a plain `ok`.
fn result(response: Response, done: Value) -> CallToolResult {
    let value = match response {
        Response::Ok => done,
        Response::Status {
            locked,
            vault_exists,
            entry_count,
        } => json!({
            "locked": locked,
            "vault_exists": vault_exists,
            "entry_count": entry_count,
        }),
        Response::Entries { entries } => json!({ "entries": entries }),
        Response::Entry { entry } => json!({ "entry": entry }),
        Response::Password { password } => json!({ "password": password }),
        Response::Created { id } => json!({ "id": id }),
        Response::RunResult(output) => json!(output),
        Response::Error { code, message } => {
            let code = json!(code);
            return failed(format!(
                "{}: {message}",
                code.as_str().unwrap_or("internal")
            ));
        }
        // Browser replies never answer an MCP request.
        Response::Paired { .. } | Response::Fill { .. } | Response::SaveState { .. } => {
            return failed("internal: unexpected reply");
        }
    };
    CallToolResult::structured(value)
}

async fn ask(
    context: &RequestContext<RoleServer>,
    request: Request,
    done: Value,
) -> Result<CallToolResult, ErrorData> {
    let name = context
        .client_info()
        .map_or_else(|| "MCP client".to_owned(), |info| info.name);
    // The reply may wait for the user, so keep it off the protocol's thread.
    // Cancelled when the client gives up on this request.
    let token = context.ct.clone();
    let reply = tokio::task::spawn_blocking(move || {
        let cancelled = || token.is_cancelled() || INPUT.gone();
        app::call(ClientKind::Mcp, &name, &request, &cancelled)
    })
    .await
    .map_err(|_| ErrorData::internal_error("the request failed", None))?;
    Ok(match reply {
        Ok(response) => result(response, done),
        Err(e) => failed(format!("internal: {e}")),
    })
}

struct Loki;

#[tool_router]
impl Loki {
    #[tool(description = "Whether Loki has a vault and is locked, and how many entries it holds.")]
    async fn vault_status(
        &self,
        Parameters(NoParams {}): Parameters<NoParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        ask(&context, Request::Status, json!({})).await
    }

    #[tool(
        description = "Search entries. Returns IDs, titles, usernames, URLs, tags and access \
                       settings, never passwords or notes."
    )]
    async fn search_entries(
        &self,
        Parameters(SearchParams { query }): Parameters<SearchParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        ask(&context, Request::Search { query }, json!({})).await
    }

    #[tool(description = "One entry's title, username, URLs and tags, without password or notes.")]
    async fn get_entry(
        &self,
        Parameters(IdParams { id }): Parameters<IdParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = parse_id(&id)?;
        ask(&context, Request::GetEntry { id }, json!({})).await
    }

    #[tool(
        description = "Return an entry's password. It enters your context. The user is asked \
                       first unless the entry allows get_password. Prefer copy_password or \
                       run_with_secret when you do not need to see it."
    )]
    async fn get_password(
        &self,
        Parameters(IdParams { id }): Parameters<IdParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = parse_id(&id)?;
        ask(&context, Request::GetPassword { id }, json!({})).await
    }

    #[tool(
        description = "Copy an entry's password to the user's clipboard without showing it to \
                       you. The clipboard clears after 30 seconds. The user is asked first \
                       unless the entry allows copy_password."
    )]
    async fn copy_password(
        &self,
        Parameters(IdParams { id }): Parameters<IdParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = parse_id(&id)?;
        ask(
            &context,
            Request::CopyPassword { id },
            json!({"copied": true}),
        )
        .await
    }

    #[tool(
        description = "Run a program that reads a password from standard input, without showing \
                       you the password, for example qpdf --password-file=- --decrypt in.pdf \
                       out.pdf. The user is asked first unless the entry allows \
                       run_with_secret. The entry's password and a newline \
                       are written to standard input. No shell is used. Returns the exit code \
                       and up to 64 KB of output, or no output at all if the password was \
                       in it; the program is stopped after 60 seconds."
    )]
    async fn run_with_secret(
        &self,
        Parameters(RunParams {
            id,
            program,
            args,
            cwd,
        }): Parameters<RunParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let request = Request::RunWithSecret {
            id: parse_id(&id)?,
            program,
            args,
            cwd,
        };
        ask(&context, request, json!({})).await
    }

    #[tool(
        description = "Add an entry. Give exactly one of password and generate. New entries \
                       ask the user before any use."
    )]
    async fn create_entry(
        &self,
        Parameters(p): Parameters<CreateParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let request = Request::CreateEntry(CreateFields {
            title: p.title,
            username: p.username,
            password: p.password.map(Secret::new),
            generate: p.generate.map(Into::into),
            urls: p.urls,
            notes: p.notes,
            tags: p.tags,
        });
        ask(&context, request, json!({})).await
    }

    #[tool(
        description = "Change an entry. The user is asked first, and sees each change, unless \
                       the entry allows update_entry."
    )]
    async fn update_entry(
        &self,
        Parameters(p): Parameters<UpdateParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let request = Request::UpdateEntry(UpdateFields {
            id: parse_id(&p.id)?,
            title: p.title,
            username: p.username,
            password: p.password.map(Secret::new),
            generate: p.generate.map(Into::into),
            urls: p.urls,
            notes: p.notes,
            tags: p.tags,
        });
        ask(&context, request, json!({"updated": true})).await
    }

    #[tool(
        description = "Delete an entry. The user is asked first unless the entry allows \
                       delete_entry."
    )]
    async fn delete_entry(
        &self,
        Parameters(IdParams { id }): Parameters<IdParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = parse_id(&id)?;
        ask(
            &context,
            Request::DeleteEntry { id },
            json!({"deleted": true}),
        )
        .await
    }
}

#[tool_handler]
impl ServerHandler for Loki {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(
                "Loki is the user's password manager. Find entries with search_entries. When a \
                 program can read a password from standard input, use run_with_secret so the \
                 password never enters your context. A `locked` error means the user has to \
                 unlock Loki in its window.",
            );
        info.server_info.name = "loki".into();
        info.server_info.version = env!("CARGO_PKG_VERSION").into();
        info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parses<T: serde::de::DeserializeOwned>(value: Value) -> bool {
        serde_json::from_value::<T>(value).is_ok()
    }

    #[test]
    fn unknown_parameters_are_rejected() {
        let id = Uuid::nil().to_string();
        assert!(!parses::<NoParams>(json!({"access": "allow"})));
        assert!(!parses::<IdParams>(json!({"id": id, "access": "allow"})));
        assert!(!parses::<CreateParams>(
            json!({"title": "t", "password": "p", "access": "allow"})
        ));
        assert!(!parses::<UpdateParams>(
            json!({"id": id, "access": "allow"})
        ));
        assert!(!parses::<UpdateParams>(
            json!({"id": id, "generate": {"access": "allow"}})
        ));
        assert!(parses::<UpdateParams>(json!({"id": id, "title": "t"})));
    }

    #[test]
    fn every_schema_is_closed_and_there_are_nine_tools() {
        let tools = Loki::tool_router().list_all();
        let mut names: Vec<_> = tools.iter().map(|t| t.name.to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "copy_password",
                "create_entry",
                "delete_entry",
                "get_entry",
                "get_password",
                "run_with_secret",
                "search_entries",
                "update_entry",
                "vault_status",
            ]
        );
        for tool in &tools {
            assert_eq!(
                tool.input_schema.get("additionalProperties"),
                Some(&Value::Bool(false)),
                "{}",
                tool.name
            );
        }
    }

    #[test]
    fn errors_are_marked_and_named() {
        let reply = result(
            Response::Error {
                code: loki_core::protocol::ErrorCode::Locked,
                message: "Loki is locked".into(),
            },
            json!({}),
        );
        assert_eq!(reply.is_error, Some(true));
        assert!(serde_json::to_string(&reply).unwrap().contains("locked: "));
    }
}
