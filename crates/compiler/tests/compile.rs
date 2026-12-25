use serde_json::{Value, json};
use toolgantry_compiler::*;

fn doc(paths: Value, components: Value) -> String {
    json!({ "openapi": "3.0.3", "info": { "title": "T", "version": "1" }, "paths": paths, "components": components }).to_string()
}

#[test]
fn yaml_with_integer_status_keys_and_path_level_params() {
    let c = compile(
        r#"
openapi: 3.0.0
info: {title: Shop, version: '2'}
servers: [{url: 'https://{env}.shop.test/v1/', variables: {env: {default: api}}}]
paths:
  /orders/{id}:
    parameters:
      - {name: id, in: path, required: true, schema: {type: string}}
    get:
      summary: Get order
      description: Fetch one order with its line items.
      responses:
        200: {description: ok, content: {application/json: {schema: {type: object, properties: {total: {type: number}}}}}}
"#,
    )
    .unwrap();
    assert_eq!(c.servers, ["https://api.shop.test/v1"]);
    let t = &c.tools[0];
    assert_eq!(t.name, "get_orders_by_id");
    assert_eq!(t.description, "Get order. Fetch one order with its line items.");
    assert_eq!(t.input_schema["required"], json!(["id"]));
    assert!(t.output_schema.is_some());
}

#[test]
fn nullable_exclusive_bounds_and_read_only_are_converted() {
    let c = compile(&doc(
        json!({ "/a": { "post": { "requestBody": { "content": { "application/json": { "schema": {
            "type": "object", "required": ["id", "n"], "properties": {
                "id": { "type": "string", "readOnly": true },
                "n": { "type": "integer", "nullable": true, "minimum": 1, "exclusiveMinimum": true, "example": 4 },
            } } } } } } } }),
        json!({}),
    ))
    .unwrap();
    let b = &c.tools[0].input_schema["properties"]["body"];
    assert!(b["properties"].get("id").is_none());
    assert_eq!(b["required"], json!(["n"]));
    assert_eq!(b["properties"]["n"], json!({ "type": ["integer", "null"], "exclusiveMinimum": 1 }));
}

#[test]
fn recursive_schemas_use_defs_at_the_root() {
    let c = compile(&doc(
        json!({ "/a": { "post": { "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Node" } } } } } } }),
        json!({ "schemas": { "Node": { "type": "object", "properties": { "next": { "$ref": "#/components/schemas/Node" } } } } }),
    ))
    .unwrap();
    let s = &c.tools[0].input_schema;
    assert_eq!(s["properties"]["body"]["properties"]["next"]["$ref"], "#/$defs/Node");
    assert_eq!(s["$defs"]["Node"]["properties"]["next"]["$ref"], "#/$defs/Node");
}

#[test]
fn exponential_schemas_stay_bounded() {
    let mut schemas = json!({ "S0": { "type": "string" } });
    for i in 1..40 {
        let r = json!({ "$ref": format!("#/components/schemas/S{}", i - 1) });
        schemas[format!("S{i}")] = json!({ "type": "object", "properties": { "a": r, "b": r, "c": r } });
    }
    let c = compile(&doc(
        json!({ "/a": { "post": { "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/S39" } } } } } } }),
        json!({ "schemas": schemas }),
    ))
    .unwrap();
    assert!(c.tools[0].input_schema.to_string().len() < 20_000);
}

#[test]
fn external_refs_are_reported_not_fetched() {
    let c = compile(&doc(
        json!({ "/a": { "get": { "parameters": [{ "name": "q", "in": "query", "schema": { "$ref": "http://169.254.169.254/x.json" } }] } } }),
        json!({}),
    ))
    .unwrap();
    assert!(c.tools[0].findings.iter().any(|f| f.code == "unresolved_ref"));
}

#[test]
fn credentials_never_become_arguments() {
    let c = compile(&doc(
        json!({ "/a": { "get": { "parameters": [
            { "name": "X-Api-Key", "in": "header", "required": true, "schema": { "type": "string" } },
            { "name": "Authorization", "in": "header", "schema": { "type": "string" } },
            { "name": "X-Forwarded-For", "in": "header", "schema": { "type": "string" } },
            { "name": "q", "in": "query", "schema": { "type": "string" } } ] } } }),
        json!({ "securitySchemes": { "k": { "type": "apiKey", "in": "header", "name": "X-API-Key" } } }),
    ))
    .unwrap();
    let props = c.tools[0].input_schema["properties"].as_object().unwrap();
    assert_eq!(props.keys().collect::<Vec<_>>(), ["q"]);
    assert_eq!(c.auth[0].kind, "api_key_header");
}

#[test]
fn colliding_parameter_names_stay_distinct() {
    let c = compile(&doc(
        json!({ "/a/{id}": { "get": { "parameters": [
            { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
            { "name": "id", "in": "query", "schema": { "type": "string" } } ] } } }),
        json!({}),
    ))
    .unwrap();
    let Binding::Http { params, .. } = &c.tools[0].binding else { panic!() };
    assert_eq!(params.iter().map(|p| p.arg.as_str()).collect::<Vec<_>>(), ["id", "id_query"]);
}

#[test]
fn unsupported_operations_are_skipped_with_a_reason() {
    let c = compile(&doc(
        json!({ "/ok": { "get": {} }, "/up": { "post": { "requestBody": { "required": true, "content": { "multipart/form-data": {} } } } },
                "/bad/{x}": { "get": {} } }),
        json!({}),
    ))
    .unwrap();
    assert_eq!(c.tools.len(), 1);
    assert_eq!(c.findings.len(), 2);
    assert!(c.findings[0].message.contains("multipart/form-data"));
}

#[test]
fn names_are_valid_unique_and_fastapi_noise_is_removed() {
    let long = "x".repeat(100);
    let c = compile(&doc(
        json!({ "/api/v1/users/{user_id}": { "get": { "operationId": "read_user_api_v1_users__user_id__get",
                    "parameters": [{ "name": "user_id", "in": "path", "required": true, "schema": {} }] } },
                "/b": { "get": { "operationId": "same name" }, "post": { "operationId": "same.name" } },
                "/c": { "get": { "operationId": long } } }),
        json!({}),
    ))
    .unwrap();
    let names: Vec<_> = c.tools.iter().map(|t| t.name.clone()).collect();
    assert_eq!(names[0], "read_user");
    assert_eq!(&names[1..3], ["same_name", "same_name_2"]);
    assert!(names[3].len() <= 64);
}

#[test]
fn swagger_2_is_upgraded() {
    let c = compile(
        &json!({ "swagger": "2.0", "info": { "title": "Old", "version": "1" }, "host": "old.test", "basePath": "/v2",
            "securityDefinitions": { "b": { "type": "basic" } },
            "definitions": { "Pet": { "type": "object", "properties": { "name": { "type": "string" } } } },
            "paths": { "/pets": {
                "get": { "parameters": [{ "name": "status", "in": "query", "type": "array", "items": { "type": "string" }, "collectionFormat": "pipes" }],
                         "responses": { "200": { "description": "ok", "schema": { "$ref": "#/definitions/Pet" } } } },
                "post": { "parameters": [{ "name": "pet", "in": "body", "required": true, "schema": { "$ref": "#/definitions/Pet" } }], "responses": {} } } } })
        .to_string(),
    )
    .unwrap();
    assert_eq!(c.servers, ["https://old.test/v2"]);
    assert_eq!(c.auth[0].kind, "basic");
    let Binding::Http { params, .. } = &c.tools[0].binding else { panic!() };
    assert_eq!((params[0].style.as_str(), params[0].explode), ("pipeDelimited", false));
    assert!(c.tools[0].output_schema.is_some());
    assert_eq!(c.tools[1].input_schema["properties"]["body"]["properties"]["name"]["type"], "string");
}

#[test]
fn har_is_inferred_without_leaking_values() {
    let entry = |m: &str, url: &str, status: u16, body: Value, req: Option<Value>| {
        json!({ "request": { "method": m, "url": url, "headers": [{ "name": "Authorization", "value": "Bearer LEAK" }],
                  "queryString": url.split_once('?').map(|(_, q)| q.split('&').filter_map(|p| p.split_once('='))
                    .map(|(k, v)| json!({ "name": k, "value": v })).collect::<Vec<_>>()).unwrap_or_default(),
                  "postData": req.map(|r| json!({ "text": r.to_string() })) },
                "response": { "status": status, "content": { "mimeType": "application/json", "text": body.to_string() } } })
    };
    let har = json!({ "log": { "entries": [
        entry("GET", "https://app.test/api/users/41?verbose=true", 200, json!({ "id": 41, "email": "LEAK@x.test", "age": null }), None),
        entry("GET", "https://app.test/api/users/42?verbose=true", 200, json!({ "id": 42, "email": "b@x.test", "age": 9, "vip": true }), None),
        entry("POST", "https://app.test/api/users", 201, json!({ "id": 43 }), Some(json!({ "email": "LEAK", "tags": ["a"] }))),
        { "request": { "method": "GET", "url": "https://cdn.test/app.js" }, "response": { "status": 200, "content": { "mimeType": "text/javascript" } } },
    ] } });
    let c = compile(&har.to_string()).unwrap();
    assert_eq!(c.tools.len(), 2);
    let get = c.tools.iter().find(|t| t.risk == Risk::Read).unwrap();
    let Binding::Http { path, .. } = &get.binding else { panic!() };
    assert_eq!(path, "/api/users/{user_id}");
    assert_eq!(get.input_schema["properties"]["verbose"]["type"], "boolean");
    let out = get.output_schema.as_ref().unwrap();
    assert_eq!(out["properties"]["age"]["type"], json!(["null", "integer"]));
    assert!(!out["required"].as_array().unwrap().contains(&json!("vip")));
    assert!(!serde_json::to_string(&c).unwrap().contains("LEAK"));
}

#[test]
fn diff_flags_breaking_and_security_changes() {
    let v = |desc: &str, req: bool, method: &str| {
        compile(&doc(
            json!({ "/a": { method: { "operationId": "op", "summary": desc, "parameters": [
                { "name": "q", "in": "query", "required": req, "schema": { "type": "string" } }] } } }),
            json!({}),
        ))
        .unwrap()
    };
    let base = v("Search the records", false, "get");
    assert!(diff(&base, &v("Search the records", false, "get")).is_empty());
    let d = diff(&base, &v("Search records", true, "delete"));
    let c = &d.changed[0];
    assert_eq!(c.breaking, ["q is now required"]);
    assert_eq!(c.security.len(), 3, "{:?}", c.security);
    assert_ne!(base.hash(), v("x", false, "get").hash());
}

#[test]
fn garbage_is_an_error_not_a_panic() {
    for s in ["", "[]", "{", "openapi: 4.0.0", "{\"openapi\":\"3.0.0\"}", "\u{0}", "{\"openapi\":\"3.0.0\",\"paths\":{\"/a\":5}}"] {
        assert!(compile(s).is_err(), "{s:?}");
    }
}

#[test]
fn yaml_oddities() {
    let v = toolgantry_compiler::parse("200: ok\ntrue: 1\nbig: 18446744073709552000\nneg: -5\nf: 1.5\nn: ~\nt: !x [1, a]\n").unwrap();
    assert_eq!(
        v,
        serde_json::json!({ "200": "ok", "true": 1, "big": 18446744073709552000.0, "neg": -5, "f": 1.5, "n": null, "t": [1, "a"] })
    );
    assert!(toolgantry_compiler::parse("? [a]\n: 1\n").is_err());
}

/// Large APIs link most of their types to each other. The result must stay bounded and still be a valid schema.
#[test]
fn densely_linked_types_stay_bounded() {
    let n = 400;
    let schemas: serde_json::Map<String, serde_json::Value> = (0..n)
        .map(|i| {
            let props: serde_json::Map<String, serde_json::Value> = (1..=20)
                .map(|k| (format!("p{k}"), serde_json::json!({ "$ref": format!("#/components/schemas/T{}", (i * k + 1) % n) })))
                .collect();
            (format!("T{i}"), serde_json::json!({ "type": "object", "properties": props }))
        })
        .collect();
    let spec = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "servers": [{ "url": "https://x.test" }],
        "components": { "schemas": schemas }, "paths": { "/a": { "post": { "operationId": "a",
            "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/T1" } } } } } } } });
    let c = toolgantry_compiler::compile(&spec.to_string()).unwrap();
    assert!(c.tools[0].est_tokens < 60_000, "{}", c.tools[0].est_tokens);
    jsonschema::validator_for(&c.tools[0].input_schema).unwrap();
}
