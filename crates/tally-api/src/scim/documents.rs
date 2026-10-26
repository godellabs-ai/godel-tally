//! The supported Gate provisioning subset, including the enterprise department attribute.
use super::{ENTERPRISE, GROUP, PATCH, ScimError, USER, eq_filter, list_response};
use axum::{Json, http::StatusCode};
use serde_json::{Value, json};

pub(super) fn attr<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}
fn text(value: &Value) -> Result<Option<String>, ScimError> {
    if value.is_null() {
        return Ok(None);
    }
    let s = value
        .as_str()
        .ok_or_else(|| ScimError::bad("Text attributes must be strings"))?
        .trim();
    if s.len() > 1024 || s.chars().any(char::is_control) {
        return Err(ScimError::bad(
            "Text attribute is too long or contains control characters",
        ));
    }
    Ok((!s.is_empty()).then(|| s.to_owned()))
}
fn copy_text(from: &Value, to: &mut Value, fields: &[&str]) -> Result<(), ScimError> {
    for field in fields {
        if let Some(value) = attr(from, field).map(text).transpose()?.flatten() {
            to[*field] = json!(value);
        }
    }
    Ok(())
}
fn boolean(value: &Value) -> Result<bool, ScimError> {
    value
        .as_bool()
        .or_else(|| {
            value.as_str().and_then(|s| {
                if s.eq_ignore_ascii_case("true") {
                    Some(true)
                } else if s.eq_ignore_ascii_case("false") {
                    Some(false)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| ScimError::bad("active must be boolean"))
}
fn normalize_group(body: &Value, mut out: Value) -> Result<Value, ScimError> {
    if out["displayName"].as_str().is_none() {
        return Err(ScimError::bad("displayName is required"));
    }
    let mut members = Vec::new();
    if let Some(value) = attr(body, "members").filter(|v| !v.is_null()) {
        let values = value
            .as_array()
            .ok_or_else(|| ScimError::bad("members must be an array"))?;
        if values.len() > 2000 {
            return Err(ScimError::bad("At most 2000 group members per resource"));
        }
        for member in values {
            if attr(member, "type")
                .and_then(Value::as_str)
                .is_some_and(|v| !v.eq_ignore_ascii_case("User"))
            {
                return Err(ScimError::bad("Nested groups are not supported"));
            }
            let id = attr(member, "value")
                .and_then(Value::as_str)
                .and_then(|v| uuid::Uuid::parse_str(v).ok())
                .ok_or_else(|| ScimError::bad("members.value must be a User id"))?;
            let entry = json!({"value":id.to_string(),"type":"User"});
            if !members.contains(&entry) {
                members.push(entry);
            }
        }
    }
    out["members"] = json!(members);
    Ok(out)
}
fn normalize_emails(body: &Value) -> Result<Value, ScimError> {
    let mut emails = Vec::new();
    if let Some(value) = attr(body, "emails").filter(|v| !v.is_null()) {
        let entries = value
            .as_array()
            .ok_or_else(|| ScimError::bad("emails must be an array"))?;
        if entries.len() > 32 {
            return Err(ScimError::bad("Too many emails"));
        }
        for entry in entries {
            let mut email = json!({});
            copy_text(entry, &mut email, &["value", "type", "display"])?;
            if email["value"].as_str().is_none() {
                return Err(ScimError::bad("emails.value is required"));
            }
            if let Some(primary) = attr(entry, "primary") {
                email["primary"] = json!(boolean(primary)?);
            }
            emails.push(email);
        }
        if emails.iter().filter(|e| e["primary"] == true).count() > 1 {
            return Err(ScimError::bad("Only one primary email is allowed"));
        }
    }
    Ok(json!(emails))
}
pub(super) fn normalize(body: &Value, kind: &str) -> Result<Value, ScimError> {
    if !body.is_object() {
        return Err(ScimError::bad("Expected a resource object"));
    }
    let schema = if kind == "User" { USER } else { GROUP };
    if !attr(body, "schemas")
        .and_then(Value::as_array)
        .is_some_and(|s| s.iter().any(|v| v.as_str() == Some(schema)))
    {
        return Err(ScimError::bad("Missing resource schema"));
    }
    let mut out = json!({"schemas":[schema]});
    copy_text(body, &mut out, &["externalId", "displayName"])?;
    if kind == "Group" {
        return normalize_group(body, out);
    }
    copy_text(
        body,
        &mut out,
        &[
            "userName",
            "title",
            "preferredLanguage",
            "locale",
            "timezone",
        ],
    )?;
    if out["userName"].as_str().is_none() {
        return Err(ScimError::bad("userName is required"));
    }
    out["active"] = json!(
        attr(body, "active")
            .map(boolean)
            .transpose()?
            .unwrap_or(true)
    );
    if let Some(name) = attr(body, "name").filter(|v| !v.is_null()) {
        if !name.is_object() {
            return Err(ScimError::bad("name must be an object"));
        }
        let mut n = json!({});
        copy_text(
            name,
            &mut n,
            &[
                "formatted",
                "givenName",
                "familyName",
                "middleName",
                "honorificPrefix",
                "honorificSuffix",
            ],
        )?;
        out["name"] = n;
    }
    out["emails"] = normalize_emails(body)?;
    if let Some(extension) = attr(body, ENTERPRISE).filter(|v| !v.is_null()) {
        if !extension.is_object() {
            return Err(ScimError::bad("Enterprise extension must be an object"));
        }
        let mut enterprise = json!({});
        copy_text(
            extension,
            &mut enterprise,
            &[
                "department",
                "division",
                "organization",
                "costCenter",
                "employeeNumber",
            ],
        )?;
        if let Some(manager) = attr(extension, "manager").filter(|v| !v.is_null()) {
            if !manager.is_object() {
                return Err(ScimError::bad("manager must be an object"));
            }
            let mut m = json!({});
            copy_text(manager, &mut m, &["value", "displayName"])?;
            enterprise["manager"] = m;
        }
        out[ENTERPRISE] = enterprise;
        out["schemas"] = json!([USER, ENTERPRISE]);
    }
    Ok(out)
}
fn canonical(key: &str, fields: &[&str]) -> Result<String, ScimError> {
    fields
        .iter()
        .find(|f| f.eq_ignore_ascii_case(key))
        .map(|s| (*s).to_owned())
        .ok_or_else(|| {
            ScimError::new(
                StatusCode::BAD_REQUEST,
                "invalidPath",
                "Unsupported provisioning attribute path",
            )
        })
}
fn path_keys(path: &str, kind: &str) -> Result<Vec<String>, ScimError> {
    let mut path = path;
    if kind == "User"
        && path.len() > ENTERPRISE.len()
        && path
            .get(..ENTERPRISE.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ENTERPRISE))
        && path.as_bytes().get(ENTERPRISE.len()) == Some(&b':')
    {
        path = &path[ENTERPRISE.len() + 1..];
        let mut parts = path.split('.');
        let first = canonical(
            parts.next().unwrap_or(""),
            &[
                "department",
                "division",
                "organization",
                "costCenter",
                "employeeNumber",
                "manager",
            ],
        )?;
        let mut keys = vec![ENTERPRISE.to_owned(), first.clone()];
        if let Some(part) = parts.next() {
            if first != "manager" {
                return Err(ScimError::bad("Invalid enterprise path"));
            }
            keys.push(canonical(part, &["value", "displayName"])?);
        }
        if parts.next().is_some() {
            return Err(ScimError::bad("Invalid enterprise path"));
        }
        return Ok(keys);
    }
    let core = if kind == "User" { USER } else { GROUP };
    if let Some(prefix) = path.get(..core.len() + 1).filter(|p| {
        p.get(..core.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(core))
            && p.ends_with(':')
    }) {
        path = &path[prefix.len()..];
    }
    if path.eq_ignore_ascii_case(ENTERPRISE) && kind == "User" {
        return Ok(vec![ENTERPRISE.to_owned()]);
    }
    let mut parts = path.split('.');
    let first = canonical(
        parts.next().unwrap_or(""),
        if kind == "User" {
            &[
                "userName",
                "externalId",
                "displayName",
                "name",
                "active",
                "emails",
                "title",
                "preferredLanguage",
                "locale",
                "timezone",
            ]
        } else {
            &["externalId", "displayName", "members"]
        },
    )?;
    let mut keys = vec![first.clone()];
    if let Some(part) = parts.next() {
        if first != "name" {
            return Err(ScimError::bad("Unsupported subattribute"));
        }
        keys.push(canonical(
            part,
            &[
                "formatted",
                "givenName",
                "familyName",
                "middleName",
                "honorificPrefix",
                "honorificSuffix",
            ],
        )?);
    }
    if parts.next().is_some() {
        return Err(ScimError::bad("Invalid attribute path"));
    }
    Ok(keys)
}
fn merge_object(target: &mut Value, value: &Value) {
    if let (Some(current), Some(values)) = (target.as_object_mut(), value.as_object()) {
        for (k, v) in values {
            let key = current
                .keys()
                .find(|x| x.eq_ignore_ascii_case(k))
                .cloned()
                .unwrap_or_else(|| k.clone());
            if v.is_object() && current.get(&key).is_some_and(Value::is_object) {
                merge_object(&mut current[&key], v);
            } else {
                current.insert(key, v.clone());
            }
        }
    } else {
        *target = value.clone();
    }
}
fn edit(target: &mut Value, keys: &[String], op: &str, value: &Value) -> Result<(), ScimError> {
    let key = &keys[0];
    if !target.is_object() {
        *target = json!({});
    }
    if keys.len() > 1 {
        if target.get(key).is_none() {
            target[key] = json!({});
        }
        return edit(&mut target[key], &keys[1..], op, value);
    }
    if op == "remove" {
        target.as_object_mut().unwrap().remove(key);
    } else if op == "add" && target[key].is_array() {
        let values = value
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![value.clone()]);
        target[key].as_array_mut().unwrap().extend(values);
    } else if op == "add" && target[key].is_object() {
        merge_object(&mut target[key], value);
    } else {
        target[key] = value.clone();
    }
    Ok(())
}
fn filtered_patch(
    doc: &mut Value,
    path: &str,
    op: &str,
    value: &Value,
    kind: &str,
) -> Result<(), ScimError> {
    let (field, tail) = path
        .split_once('[')
        .ok_or_else(|| ScimError::bad("Invalid value path"))?;
    let (filter, suffix) = tail
        .split_once(']')
        .ok_or_else(|| ScimError::bad("Invalid value path"))?;
    let field = canonical(
        field,
        if kind == "Group" {
            &["members"]
        } else {
            &["emails"]
        },
    )?;
    let (attribute, expected) = eq_filter(filter)?;
    if !["value", "type"].contains(&attribute.as_str())
        || (field == "members" && attribute != "value")
    {
        return Err(ScimError::bad("Unsupported value filter"));
    }
    let values = doc[&field]
        .as_array_mut()
        .ok_or_else(|| ScimError::bad("Value path is not an array"))?;
    let matches = |v: &Value| {
        attr(v, &attribute)
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(&expected))
    };
    if op == "remove" && suffix.is_empty() {
        values.retain(|v| !matches(v));
        return Ok(());
    }
    let mut found = false;
    for item in values {
        if !matches(item) {
            continue;
        }
        found = true;
        if suffix.is_empty() {
            if op == "add" {
                merge_object(item, value);
            } else {
                *item = value.clone();
            }
        } else {
            let sub = canonical(
                suffix
                    .strip_prefix('.')
                    .ok_or_else(|| ScimError::bad("Invalid subattribute path"))?,
                &["value", "type", "primary", "display"],
            )?;
            edit(item, &[sub], op, value)?;
        }
    }
    if !found {
        return Err(ScimError::new(
            StatusCode::BAD_REQUEST,
            "noTarget",
            "No matching value for PATCH path",
        ));
    }
    Ok(())
}
pub(super) fn patch(current: &Value, body: &Value, kind: &str) -> Result<Value, ScimError> {
    if !attr(body, "schemas")
        .and_then(Value::as_array)
        .is_some_and(|s| s.contains(&json!(PATCH)))
    {
        return Err(ScimError::bad("PATCH requires PatchOp schema"));
    }
    let operations = attr(body, "Operations")
        .and_then(Value::as_array)
        .filter(|o| !o.is_empty() && o.len() <= 100)
        .ok_or_else(|| ScimError::bad("PATCH requires 1 to 100 Operations"))?;
    let mut next = current.clone();
    for operation in operations {
        let op = attr(operation, "op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if !["add", "replace", "remove"].contains(&op.as_str()) {
            return Err(ScimError::bad("Unknown PATCH operation"));
        }
        let value = attr(operation, "value").unwrap_or(&Value::Null);
        if op != "remove" && value.is_null() {
            return Err(ScimError::bad("PATCH value is required"));
        }
        let path = attr(operation, "path")
            .and_then(Value::as_str)
            .unwrap_or("");
        if path.is_empty() {
            let fields = value
                .as_object()
                .filter(|_| op != "remove")
                .ok_or_else(|| ScimError::bad("Pathless PATCH requires an object"))?;
            for (key, v) in fields {
                if key.eq_ignore_ascii_case("schemas") {
                    continue;
                }
                let keys = path_keys(key, kind)?;
                edit(&mut next, &keys, &op, v)?;
            }
        } else if path.contains('[') {
            filtered_patch(&mut next, path, &op, value, kind)?;
        } else {
            edit(&mut next, &path_keys(path, kind)?, &op, value)?;
        }
    }
    normalize(&next, kind)
}
fn schema_attribute(name: &str, kind: &str, multi: bool, required: bool) -> Value {
    json!({"name":name,"type":kind,"multiValued":multi,"required":required,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":if name=="userName"{"server"}else{"none"}})
}
#[utoipa::path(get,path="/api/v1/tally/scim/v2/Schemas",tag="Standalone SCIM provisioning",responses((status=200,body=Value)),security(("scimBearer"=[])))]
pub(super) async fn schemas() -> Json<Value> {
    let mut name = schema_attribute("name", "complex", false, false);
    name["subAttributes"] = json!([
        schema_attribute("givenName", "string", false, false),
        schema_attribute("familyName", "string", false, false),
        schema_attribute("formatted", "string", false, false)
    ]);
    let mut emails = schema_attribute("emails", "complex", true, false);
    emails["subAttributes"] = json!([
        schema_attribute("value", "string", false, false),
        schema_attribute("type", "string", false, false),
        schema_attribute("primary", "boolean", false, false)
    ]);
    let mut members = schema_attribute("members", "complex", true, false);
    members["subAttributes"] = json!([
        schema_attribute("value", "string", false, true),
        schema_attribute("type", "string", false, false)
    ]);
    let enterprise = [
        "department",
        "division",
        "organization",
        "costCenter",
        "employeeNumber",
    ]
    .map(|name| schema_attribute(name, "string", false, false));
    Json(list_response(
        vec![
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],"id":USER,"name":"User","attributes":[schema_attribute("userName","string",false,true),schema_attribute("externalId","string",false,false),schema_attribute("displayName","string",false,false),schema_attribute("active","boolean",false,false),name,emails]}),
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],"id":GROUP,"name":"Group","attributes":[schema_attribute("displayName","string",false,true),schema_attribute("externalId","string",false,false),members]}),
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],"id":ENTERPRISE,"name":"EnterpriseUser","attributes":enterprise}),
        ],
        3,
        1,
    ))
}
