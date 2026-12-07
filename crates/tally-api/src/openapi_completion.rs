//! Completes the generated `OpenAPI` document (BUG-079).
//!
//! The handlers annotated for `utoipa` describe their success responses. The published contract
//! also has to state the routes served outside those handlers (sign-in, account and invitation
//! administration, the upgrade proxy, metrics) and the problem responses every operation can
//! return, so generated clients and conformance tools see what the API really answers.
use utoipa::openapi::{
    ContentBuilder, OpenApi, Ref, RefOr, Required, Response, ResponseBuilder,
    path::{
        HttpMethod, Operation, OperationBuilder, ParameterBuilder, ParameterIn, PathItem,
        PathItemBuilder,
    },
    request_body::RequestBodyBuilder,
    schema::{
        ArrayBuilder, KnownFormat, ObjectBuilder, OneOfBuilder, SchemaFormat, SchemaType, Type,
    },
};

/// Routes served by the standalone host rather than the annotated handlers:
/// `(path, method, summary, has JSON body, public)`.
const HOST_OPERATIONS: &[(&str, &str, &str, bool, bool)] = &[
    (
        "/api/v1/auth/status",
        "get",
        "Setup and session status",
        false,
        true,
    ),
    (
        "/api/v1/auth/register",
        "post",
        "Create the first administrator or accept an invitation",
        true,
        true,
    ),
    (
        "/api/v1/auth/login",
        "post",
        "Sign in and start a 12-hour session",
        true,
        true,
    ),
    (
        "/api/v1/auth/logout",
        "post",
        "Sign out and revoke the session",
        false,
        false,
    ),
    (
        "/api/v1/auth/device",
        "post",
        "Ask to sign a terminal in through the browser",
        true,
        true,
    ),
    (
        "/api/v1/auth/device/token",
        "post",
        "Collect the session once a terminal sign-in is approved (202 while waiting)",
        true,
        true,
    ),
    (
        "/api/v1/auth/device/{code}",
        "get",
        "A terminal sign-in request, for the approval page",
        false,
        false,
    ),
    (
        "/api/v1/auth/device/{code}/approve",
        "post",
        "Approve a terminal sign-in as the signed-in account",
        false,
        false,
    ),
    (
        "/api/v1/auth/device/{code}/deny",
        "post",
        "Deny a terminal sign-in",
        false,
        false,
    ),
    (
        "/api/v1/auth/me",
        "get",
        "The signed-in account",
        false,
        false,
    ),
    (
        "/api/v1/auth/me",
        "post",
        "Update the signed-in account's name",
        true,
        false,
    ),
    (
        "/api/v1/auth/me/password",
        "post",
        "Change the signed-in account's password",
        true,
        false,
    ),
    (
        "/api/v1/auth/password-reset/request",
        "post",
        "Request a password-reset email",
        true,
        true,
    ),
    (
        "/api/v1/auth/password-reset/confirm",
        "post",
        "Set a new password with a reset token",
        true,
        true,
    ),
    (
        "/api/v1/auth/email",
        "get",
        "Email delivery settings (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/email",
        "post",
        "Save email delivery settings (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/email/test",
        "post",
        "Send a test email (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/users",
        "get",
        "List accounts (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/users/{id}",
        "post",
        "Update an account (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/users/{id}/name",
        "post",
        "Rename an account (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/users/{id}/password-reset",
        "post",
        "Send an account a password-reset email (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/users/{id}/role",
        "post",
        "Change an account's role (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/invitations",
        "get",
        "List invitations (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/invitations",
        "post",
        "Invite a person (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/invitations/{id}",
        "delete",
        "Revoke an invitation (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/local-host/credentials",
        "get",
        "List scanned computers' credentials (administrator)",
        false,
        false,
    ),
    (
        "/api/v1/auth/local-host/credentials",
        "post",
        "Create a credential for a scanned computer (administrator)",
        true,
        false,
    ),
    (
        "/api/v1/auth/local-host/credentials/{source_id}",
        "delete",
        "Revoke a scanned computer's credential (administrator)",
        false,
        false,
    ),
];

/// JSON request bodies of the host routes: `(path, method, fields)`; a trailing `?` makes a
/// field optional and `:uuid`, `:bool` or `:email` sets its type.
const BODIES: &[(&str, &str, &[&str])] = &[
    ("/api/v1/auth/login", "post", &["email:email", "password"]),
    (
        "/api/v1/auth/register",
        "post",
        &[
            "email:email",
            "first_name",
            "last_name",
            "password",
            "invitation_token?",
        ],
    ),
    ("/api/v1/auth/me", "post", &["first_name", "last_name"]),
    (
        "/api/v1/auth/me/password",
        "post",
        &["current_password", "new_password"],
    ),
    (
        "/api/v1/auth/password-reset/request",
        "post",
        &["email:email"],
    ),
    ("/api/v1/auth/users/{id}", "post", &["disabled:bool"]),
    (
        "/api/v1/auth/users/{id}/name",
        "post",
        &["first_name", "last_name"],
    ),
    ("/api/v1/auth/users/{id}/role", "post", &["role"]),
    (
        "/api/v1/auth/invitations",
        "post",
        &["email:email", "role?"],
    ),
    (
        "/api/v1/auth/local-host/credentials",
        "post",
        &["source_id:uuid"],
    ),
];

fn body_schema(fields: &[&str]) -> utoipa::openapi::Schema {
    let mut object = object();
    for field in fields {
        let (name, optional) = field
            .strip_suffix('?')
            .map_or((*field, false), |name| (name, true));
        let (name, kind) = name.split_once(':').unwrap_or((name, "string"));
        let property = match kind {
            "bool" => ObjectBuilder::new().schema_type(Type::Boolean),
            "uuid" => ObjectBuilder::new()
                .schema_type(Type::String)
                .format(Some(SchemaFormat::KnownFormat(KnownFormat::Uuid))),
            "email" => ObjectBuilder::new()
                .schema_type(Type::String)
                .format(Some(SchemaFormat::Custom("email".to_owned()))),
            _ if optional => {
                ObjectBuilder::new().schema_type(SchemaType::from_iter([Type::String, Type::Null]))
            }
            _ => ObjectBuilder::new().schema_type(Type::String),
        };
        object = object.property(name, property);
        if !optional {
            object = object.required(name);
        }
    }
    object.build().into()
}

fn object() -> ObjectBuilder {
    ObjectBuilder::new().schema_type(Type::Object)
}

fn json_content(schema: impl Into<RefOr<utoipa::openapi::Schema>>) -> utoipa::openapi::Content {
    ContentBuilder::new().schema(Some(schema)).build()
}

/// The error body documented for `path`: the API's `ProblemDetails`; for the account routes also
/// the `{"error": "..."}` body those handlers send; for the directory routes, which answer in
/// SCIM's own shape, any JSON object.
fn problem(path: &str, description: &str) -> RefOr<Response> {
    let schema: RefOr<utoipa::openapi::Schema> = if path.contains("/directory/") {
        object().build().into()
    } else if path.starts_with("/api/v1/auth/") {
        utoipa::openapi::Schema::OneOf(
            OneOfBuilder::new()
                .item(Ref::from_schema_name("ProblemDetails"))
                .item(
                    object()
                        .property("error", ObjectBuilder::new().schema_type(Type::String))
                        .required("error")
                        .build(),
                )
                .build(),
        )
        .into()
    } else {
        Ref::from_schema_name("ProblemDetails").into()
    };
    ResponseBuilder::new()
        .description(description)
        .content("application/json", json_content(schema))
        .build()
        .into()
}

fn operation(path: &str, summary: &str, body: bool, method: &str) -> Operation {
    let mut builder = OperationBuilder::new()
        .summary(Some(summary))
        .operation_id(Some(format!(
            "{method}_{}",
            path.trim_matches('/').replace(['/', '{', '}', '-'], "_")
        )))
        .response(
            if method == "delete" { "204" } else { "200" },
            if method == "delete" {
                ResponseBuilder::new().description("Done")
            } else {
                ResponseBuilder::new()
                    .description("Success")
                    .content("application/json", json_content(object().build()))
            },
        );
    for name in path
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split('}').next())
    {
        builder = builder.parameter(
            ParameterBuilder::new()
                .name(name)
                .parameter_in(ParameterIn::Path)
                .required(Required::True)
                .schema(Some(if name == "path" {
                    ObjectBuilder::new().schema_type(Type::String)
                } else {
                    ObjectBuilder::new()
                        .schema_type(Type::String)
                        .format(Some(SchemaFormat::KnownFormat(KnownFormat::Uuid)))
                })),
        );
    }
    if body {
        let schema = BODIES
            .iter()
            .find(|(body_path, body_method, _)| *body_path == path && *body_method == method)
            .map_or_else(
                || object().build().into(),
                |(_, _, fields)| body_schema(fields),
            );
        builder = builder.request_body(Some(
            RequestBodyBuilder::new()
                .required(Some(Required::True))
                .content("application/json", json_content(schema))
                .build(),
        ));
    }
    builder.build()
}

fn set(item: &mut PathItem, method: &str, operation: Operation) {
    match method {
        "get" => item.get = Some(operation),
        "post" => item.post = Some(operation),
        "delete" => item.delete = Some(operation),
        other => unreachable!("unsupported method {other}"),
    }
}

/// Adds the host-served routes and the standard problem responses to every operation.
#[allow(clippy::too_many_lines)] // One pass over the document: host routes, then responses.
pub(crate) fn complete(document: &mut OpenApi) {
    let paths = &mut document.paths.paths;
    for &(path, method, summary, body, _) in HOST_OPERATIONS {
        let item = paths.entry(path.to_owned()).or_default();
        set(item, method, operation(path, summary, body, method));
    }
    paths.insert(
        "/api/v1/tally/metrics".to_owned(),
        PathItemBuilder::new()
            .operation(
                HttpMethod::Get,
                OperationBuilder::new()
                    .summary(Some("Process metrics in Prometheus text format"))
                    .operation_id(Some("metrics"))
                    .response(
                        "200",
                        ResponseBuilder::new()
                            .description("Prometheus exposition format")
                            .content(
                                "text/plain",
                                json_content(
                                    ObjectBuilder::new().schema_type(Type::String).build(),
                                ),
                            )
                            .content(
                                "application/openmetrics-text",
                                json_content(
                                    ObjectBuilder::new().schema_type(Type::String).build(),
                                ),
                            ),
                    )
                    .build(),
            )
            .build(),
    );
    // The credential list is a JSON array, not an object.
    if let Some(list) = paths
        .get_mut("/api/v1/auth/local-host/credentials")
        .and_then(|item| item.get.as_mut())
    {
        list.responses.responses.insert(
            "200".to_owned(),
            ResponseBuilder::new()
                .description("Credentials of scanned computers")
                .content(
                    "application/json",
                    json_content(ArrayBuilder::new().items(object().build()).build()),
                )
                .build()
                .into(),
        );
    }
    let upgrade = |method: &str| {
        let mut op = operation(
            "/api/upgrade/{path}",
            "Gödel Gate upgrade service, reached through this host",
            false,
            "get",
        );
        op.operation_id = Some(format!("upgrade_{method}"));
        op
    };
    paths.insert(
        "/api/upgrade/{path}".to_owned(),
        PathItemBuilder::new()
            .operation(HttpMethod::Get, upgrade("get"))
            .operation(HttpMethod::Post, upgrade("post"))
            .build(),
    );

    let public: Vec<&str> = HOST_OPERATIONS
        .iter()
        .filter(|op| op.4)
        .map(|op| op.0)
        .chain([
            "/api/v1/tally/health/live",
            "/api/v1/tally/health/ready",
            "/api/v1/tally/version",
        ])
        .collect();
    for (path, item) in paths.iter_mut() {
        if path.contains("/scim/") {
            // SCIM answers in its own error format; the bearer token is required.
            for operation in [
                &mut item.get,
                &mut item.post,
                &mut item.put,
                &mut item.patch,
                &mut item.delete,
            ]
            .into_iter()
            .flatten()
            {
                operation
                    .responses
                    .responses
                    .entry("401".to_owned())
                    .or_insert_with(|| {
                        ResponseBuilder::new()
                            .description("A valid SCIM directory bearer token is required")
                            .content("application/scim+json", json_content(object().build()))
                            .build()
                            .into()
                    });
            }
            continue;
        }
        for operation in [
            &mut item.get,
            &mut item.post,
            &mut item.put,
            &mut item.patch,
            &mut item.delete,
        ]
        .into_iter()
        .flatten()
        {
            let has_body = operation.request_body.is_some();
            let has_input = has_body
                || operation
                    .parameters
                    .as_ref()
                    .is_some_and(|parameters| !parameters.is_empty());
            let mut add = vec![(400, "The request is malformed")];
            if !public.contains(&path.as_str()) {
                add.push((401, "Sign in first"));
                add.push((403, "The account's role does not permit this"));
            }
            if path.contains('{') || has_input {
                add.push((404, "No such item"));
            }
            if has_body {
                add.push((413, "The request body is too large"));
                add.push((415, "The request body must be application/json"));
            }
            if has_input {
                add.push((422, "The request is well-formed but refused"));
            }
            add.push((429, "Too many requests; see Retry-After"));
            add.push((
                503,
                "A dependency is unavailable or the service is busy; see Retry-After",
            ));
            for (code, description) in add {
                operation
                    .responses
                    .responses
                    .entry(code.to_string())
                    .or_insert_with(|| problem(path, description));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_contract_lists_host_routes_and_problem_responses() {
        let document = serde_json::to_value(crate::openapi()).unwrap();
        let paths = &document["paths"];
        for path in [
            "/api/v1/auth/login",
            "/api/v1/auth/users/{id}/role",
            "/api/v1/tally/metrics",
            "/api/upgrade/{path}",
        ] {
            assert!(paths.get(path).is_some(), "{path} is documented");
        }
        let login = &paths["/api/v1/auth/login"]["post"]["responses"];
        for status in ["400", "415", "422", "429"] {
            assert!(login.get(status).is_some(), "login documents {status}");
        }
        assert!(login.get("401").is_none(), "sign-in is public");
        let audit = &paths["/api/v1/tally/audit"]["get"]["responses"];
        for status in ["200", "400", "401", "403", "429", "503"] {
            assert!(audit.get(status).is_some(), "audit documents {status}");
        }
        assert_eq!(
            audit["401"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails"
        );
        let metrics = &paths["/api/v1/tally/metrics"]["get"]["responses"]["200"]["content"];
        assert!(metrics.get("text/plain").is_some(), "metrics is text");
    }
}
