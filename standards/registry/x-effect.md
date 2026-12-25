---
owner: itguruhaseeb
issue:
description: What a successful call to the operation does: whether it changes state, whether and how that can be undone, and whether anything leaves the API.
schema:
  oneOf:
    - type: string
      enum: [none, add, change, remove]
    - type: object
      required: [state]
      properties:
        state:
          type: string
          enum: [none, add, change, remove]
        idempotent:
          type: boolean
        undo:
          type: object
          required: [by, operationId]
          properties:
            by:
              type: string
              enum: [restore, compensate]
            operationId:
              type: string
            within:
              type: string
        external:
          type: array
          items:
            type: string
        scope:
          type: string
          enum: [one, many, all]
        preview:
          type: object
          required: [parameter]
          properties:
            parameter:
              type: string
            value: {}
        description:
          type: string
objects: [ "operationObject" ]
layout: default
---

{% capture summary %}
The `x-effect` extension declares what a successful call to an operation does. Tools that call APIs on behalf of people, such as AI agents and the gateways in front of them, use it to decide whether a call can run without asking, and what can be done if it was a mistake.

The value is a string, as shorthand for the `state` alone, or an object.

|Field Name|Type|Description|
|---|:---:|---|
|state|`string`|**REQUIRED**. `none`: nothing changes. `add`: something new is created. `change`: something that existed is altered. `remove`: something that existed is deleted or made unavailable.|
|idempotent|`boolean`|Whether repeating the same call leaves the same result as making it once. Defaults to `true` when nothing changes, and otherwise to what the HTTP method implies.|
|undo|`object`|The operation that takes the effect back: `by` (`restore` or `compensate`), `operationId`, and optionally `within`, an ISO 8601 duration.|
|external|`[string]`|Effects that leave the API: `message`, `payment`, `physical`, `publication`, `access`, `execution`, or a value starting with `x-`.|
|scope|`string`|How much one call can touch: `one` (default), `many` or `all`.|
|preview|`object`|A form of the call that changes nothing: the `parameter` that selects it and its `value` (default `true`).|
|description|`string`|A note for people.|

A declaration is a claim by the author of the description. The specification sets out how a consumer derives an effect class (`read`, `reversible`, `compensable`, `irreversible`) and the Model Context Protocol tool annotations from it, and when a consumer may rely on it.

Specification, JSON Schema, test vectors and two implementations: <https://github.com/itguruhaseeb/toolgantry/tree/main/standards>

Used by: Toolgantry.
{% endcapture %}

{% capture example %}
```yaml
openapi: 3.1.0
info:
  title: Orders
  version: 1.0.0
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      x-effect: none
  /orders/{id}/cancel:
    post:
      operationId: cancelOrder
      x-effect:
        state: change
        undo:
          by: restore
          operationId: reopenOrder
          within: P7D
  /orders/{id}/refund:
    post:
      operationId: refundOrder
      x-effect:
        state: change
        external: [payment]
        preview:
          parameter: dry_run
```
{% endcapture %}

{% include extension-entry.md summary=summary example=example %}
