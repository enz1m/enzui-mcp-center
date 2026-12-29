use super::*;

pub(super) fn validate_operation(operation: &AgentOperation) -> Result<(), BrokerError> {
    let valid = match operation {
        AgentOperation::ListApps {
            query,
            cursor,
            limit,
        }
        | AgentOperation::ListFunctions {
            query,
            cursor,
            limit,
            ..
        } => {
            (1..=MAX_PAGE_SIZE).contains(limit)
                && query.as_ref().is_none_or(|q| q.len() <= 512)
                && cursor.as_ref().is_none_or(|c| c.len() <= 128)
        }
        _ => true,
    };
    if !valid {
        return Err(BrokerError::new(
            "invalid_input",
            "Invalid discovery limit, query, or cursor",
        ));
    }
    match operation {
        AgentOperation::ListFunctions { app_id, .. } => validate_identifier(app_id, "app ID"),
        AgentOperation::InspectFunction {
            app_id,
            function_id,
        }
        | AgentOperation::Invoke {
            app_id,
            function_id,
            ..
        } => validate_identifier(app_id, "app ID")
            .and_then(|()| validate_identifier(function_id, "function ID")),
        _ => Ok(()),
    }
    .map_err(|_| BrokerError::new("invalid_input", "Invalid app or function ID"))
}

pub(crate) fn validate_registration(registration: &AppRegistration) -> Result<AppValidators> {
    validate_identifier(&registration.app.id, "app ID")?;
    validate_text(&registration.app.name, 128, "app name")?;
    validate_text(&registration.app.description, 512, "app description")?;
    validate_text(&registration.app.version, 64, "app version")?;
    if registration.functions.len() > MAX_FUNCTIONS_PER_APP {
        bail!("app registers too many functions");
    }
    let mut validators = BTreeMap::new();
    for function in &registration.functions {
        validate_identifier(&function.id, "function ID")?;
        if validators.contains_key(&function.id) {
            bail!("duplicate function ID {}", function.id);
        }
        validate_text(&function.title, 128, "function title")?;
        validate_text(&function.description, 512, "function description")?;
        if function.allowed_consent.is_empty() {
            bail!("function {} has no allowed consent scope", function.id);
        }
        if function.allowed_consent.len() > 3 || function.required_capabilities.len() > 64 {
            bail!("invalid consent or capability count");
        }
        for capability in &function.required_capabilities {
            validate_identifier(capability, "capability")?;
        }
        if function.max_result_bytes == 0 || function.max_result_bytes > MAX_RESULT_BYTES {
            bail!("function {} has an invalid result limit", function.id);
        }
        let input = validate_schema(&function.input_schema, "input schema")?;
        let output = validate_schema(&function.output_schema, "output schema")?;
        validators.insert(function.id.clone(), (input, output));
    }
    Ok(validators)
}

pub(super) fn validate_schema(schema: &Value, label: &str) -> Result<jsonschema::Validator> {
    let bytes = serde_json::to_vec(schema)?;
    if bytes.len() > MAX_SCHEMA_BYTES {
        bail!("{label} exceeds the size limit");
    }
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        bail!("{label} must have an object root");
    }
    compile_schema(schema).map_err(|_| anyhow!("invalid {label}"))
}

pub(super) fn compile_schema(schema: &Value) -> Result<jsonschema::Validator> {
    fn check(value: &Value, depth: usize, budget: &mut usize) -> Result<()> {
        if depth > 32 || *budget == 0 {
            bail!("schema complexity limit exceeded");
        }
        *budget -= 1;
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    if matches!(key.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef")
                        && value.as_str().is_none_or(|r| !r.starts_with('#'))
                    {
                        bail!("only local schema references are supported");
                    }
                    check(value, depth + 1, budget)?;
                }
            }
            Value::Array(values) => {
                for value in values {
                    check(value, depth + 1, budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    check(schema, 0, &mut 4096)?;
    fn resource_identifiers(schema: &Value, nested: bool) -> Result<()> {
        if nested && (schema.get("$id").is_some() || schema.get("id").is_some_and(Value::is_string))
        {
            bail!("nested schema resource identifiers are unsupported");
        }
        // Data defaults and property names are outside the schema namespace.
        for keyword in [
            "$defs",
            "definitions",
            "properties",
            "patternProperties",
            "dependentSchemas",
            "dependencies",
        ] {
            if let Some(children) = schema.get(keyword).and_then(Value::as_object) {
                for child in children.values() {
                    resource_identifiers(child, true)?;
                }
            }
        }
        for keyword in [
            "items",
            "prefixItems",
            "allOf",
            "anyOf",
            "oneOf",
            "additionalProperties",
            "additionalItems",
            "unevaluatedProperties",
            "unevaluatedItems",
            "propertyNames",
            "contains",
            "not",
            "if",
            "then",
            "else",
            "contentSchema",
        ] {
            if let Some(child) = schema.get(keyword) {
                if let Some(children) = child.as_array() {
                    for child in children {
                        resource_identifiers(child, true)?;
                    }
                } else {
                    resource_identifiers(child, true)?;
                }
            }
        }
        Ok(())
    }
    resource_identifiers(schema, false)?;
    // Recursive references can recur without consuming input, so the profile permits only acyclic local pointers.
    fn references<'a>(
        value: &'a Value,
        root: &'a Value,
        active: &mut HashSet<&'a str>,
        resolved: &mut HashMap<&'a str, (usize, usize)>,
        budget: &mut usize,
        depth: usize,
    ) -> Result<usize> {
        if *budget == 0 || depth > 64 {
            bail!("schema reference complexity limit exceeded");
        }
        *budget -= 1;
        let mut height = 0;
        match value {
            Value::Object(map) => {
                if map.contains_key("$dynamicRef") || map.contains_key("$recursiveRef") {
                    bail!("dynamic schema references are unsupported");
                }
                if let Some(reference) = map.get("$ref") {
                    let reference = reference.as_str().context("invalid schema reference")?;
                    let pointer = reference
                        .strip_prefix('#')
                        .context("nonlocal schema reference")?;
                    // URI decoding must not resolve a different target from the
                    // raw JSON Pointer used for cycle/expansion accounting.
                    if (!pointer.is_empty() && !pointer.starts_with('/')) || pointer.contains('%') {
                        bail!("schema references must be unescaped local JSON Pointers");
                    }
                    let target_height = if let Some((height, cost)) = resolved.get(reference) {
                        *budget = budget
                            .checked_sub(*cost)
                            .context("expanded schema size limit exceeded")?;
                        *height
                    } else {
                        if !active.insert(reference) {
                            bail!("recursive schema references are unsupported");
                        }
                        let before = *budget;
                        let target = root.pointer(pointer).context("unknown schema reference")?;
                        resource_identifiers(target, true)?;
                        let height = references(target, root, active, resolved, budget, depth + 1)?;
                        active.remove(reference);
                        resolved.insert(reference, (height, before - *budget));
                        height
                    };
                    height = height.max(target_height);
                }
                for value in map.values() {
                    height = height.max(references(
                        value,
                        root,
                        active,
                        resolved,
                        budget,
                        depth + 1,
                    )?);
                }
            }
            Value::Array(values) => {
                for value in values {
                    height = height.max(references(
                        value,
                        root,
                        active,
                        resolved,
                        budget,
                        depth + 1,
                    )?);
                }
            }
            _ => {}
        }
        if depth + height > 64 {
            bail!("expanded schema depth limit exceeded");
        }
        Ok(height + 1)
    }
    references(
        schema,
        schema,
        &mut HashSet::new(),
        &mut HashMap::new(),
        &mut 16384,
        0,
    )?;
    jsonschema::options()
        .with_pattern_options(
            jsonschema::PatternOptions::regex()
                .size_limit(1024 * 1024)
                .dfa_size_limit(1024 * 1024),
        )
        .build(schema)
        .map_err(|_| anyhow!("invalid or unsupported schema"))
}

pub(super) fn validate_compiled(
    validator: &jsonschema::Validator,
    value: &Value,
    label: &str,
) -> Result<(), BrokerError> {
    if value.is_object() && validator.is_valid(value) {
        return Ok(());
    }
    let mut message = format!("{label} did not match the function schema");
    if !value.is_object() {
        message.push_str(": an object is expected");
    } else if let Some(error) = validator.iter_errors(value).next() {
        message = format!("{message}: {}", expected(&error));
    }
    Err(BrokerError::new("schema_validation_failed", message))
}

// Says where the first mistake is and what belongs there. Neither the sent value
// nor a field name that the schema does not have may appear in it.
fn expected(error: &jsonschema::ValidationError<'_>) -> String {
    use jsonschema::error::ValidationErrorKind as Kind;
    const LONGEST: usize = 400;
    let invented = ["additionalProperties", "patternProperties", "propertyNames"];
    let rule = error.schema_path().as_str();
    let place = error.instance_path().as_str().trim_start_matches('/');
    let place = if place.is_empty() || invented.iter().any(|name| rule.contains(name)) {
        String::new()
    } else {
        format!("{}: ", place.replace('/', "."))
    };
    let what = match error.kind() {
        Kind::Enum { options } => format!("the value has to be one of {options}"),
        Kind::AdditionalProperties { .. } | Kind::UnevaluatedProperties { .. } => {
            "there is a field that the function does not have".to_owned()
        }
        Kind::PropertyNames { .. } => "a field has a name that is not allowed".to_owned(),
        _ => error.masked_with("the value").to_string(),
    };
    let mut text = format!("{place}{what}");
    if let Some((end, _)) = text.char_indices().nth(LONGEST) {
        text.truncate(end);
        text.push('…');
    }
    text
}

pub(crate) fn validate_identifier(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("{label} is invalid");
    }
    Ok(())
}

pub(super) fn validate_text(value: &str, max: usize, label: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.len() > max
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        bail!("{label} is invalid");
    }
    Ok(())
}
