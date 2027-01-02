# Models

An agent calls a model through the gateway with its own Kronborg key. The provider's key stays in the gateway. Every call is counted against the agent's budget and written to the audit log, and a paused agent is cut off, also in the middle of an answer.

Everything on this page was tested against the mock provider that ships with the gateway. No real provider was called. The request and error formats follow the published documentation of the OpenAI and Anthropic APIs as of January 2027.

## In five minutes

The sample API serves a mock provider that speaks both formats and answers with a fixed text, so this needs no account anywhere.

```bash
kronborg demo-api &                                     # sample API and mock provider on port 9100
KRONBORG_EGRESS_ALLOW=127.0.0.0/8 kronborg serve &      # prints the first administrator's token
```

In the console under **Models**, open **Providers** and add a provider with the address `http://127.0.0.1:9100/mock/openai/v1`, the models `mock-small` and `mock-large`, and the key `mock-provider-key`. Open **Routes**, add a route, tick the provider, and add a rule for an agent. Then, with that agent's key:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8080/models/<route>/v1", api_key="kbk_...")
print(client.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Hello"}]))
```

For the Anthropic format the mock's address is `http://127.0.0.1:9100/mock/anthropic`, its model is `mock-claude`, and the client is `Anthropic(base_url="http://127.0.0.1:8080/models/<route>", api_key="kbk_...")`.

`scripts/models_sdk_check.py` does all of this by itself and then runs both official Python SDKs through a route: plain calls, streamed calls, calls with a tool definition, a model that is not allowed and a budget that is used up.

## Providers

A provider is where calls go. It has:

| Field | Meaning |
|---|---|
| `slug`, `name` | The identifier is in audit records and metrics |
| `format` | `openai` (chat completions) or `anthropic` (messages). The gateway passes a request on as it came and does not translate between the two |
| `base_url` | What you would give that provider's SDK as its base URL: `https://api.openai.com/v1`, `https://api.anthropic.com`. HTTPS, or an address that `KRONBORG_EGRESS_ALLOW` permits |
| `models` | The model names that can be called, as the provider spells them. Nothing else is passed on |
| `prices` | Optional, for each model: `input`, `output` and `cached_input` in US dollars for a million tokens. The gateway ships no price list |
| `usage_in_stream` | `true` by default. See [streaming](#streaming) |

The key is stored with `PUT /api/model-providers/{id}/credential` or in the console. It is sealed with the master key, never shown again, and bound to the scheme, host and port it was stored for. If the address of the provider changes to another host, the key is not sent until an administrator stores it again. The gateway sends it as `Authorization: Bearer` to an `openai` provider and as `x-api-key` to an `anthropic` one.

Providers, routes and budgets are changed by an administrator. Every operator can read them, without the key.

**Where prompts go, under two-person review.** Prompts and answers are the most sensitive thing the gateway carries. With [two-person review](governance.md#reviews) on, for a provider that a route uses, another address, another kind of provider, a first key or no key at all is not one administrator's to put in effect. The request is answered `202` with `"waits": true`, the provider keeps the address and the key it has, and the providers page shows what it holds beside what it would hold. A key stored while another address waits is sealed for that address and waits with it, so a second person decides once. Someone else with the `reviewer` or the `admin` role approves it (`POST /api/model-providers/{id}/approve-credential-change` with the change's `mark`) or turns it down (`.../reject-credential-change`); whoever stored it gets 403 on approving and may take it back. A new key for the same host does not wait: a leaked key is replaced at once. A provider that no route uses carries nobody's prompts and is changed at once. A change that was stored beside an address or key the provider no longer has cannot be approved and is taken away with a record. The records are `model_provider.credential.proposed`, `.approved`, `.rejected` and `.ended`; none holds a key.

**One more provider for a route, under two-person review.** The same holds for a route's list of providers: nobody alone makes a route's prompts go to an address they did not go to before. Where an administrator names one more provider in a route, or one that was taken out and comes back, the route sends only to the providers it already has and that stay in its list, the page shows the address each added provider would get prompts at, and a second person with the `reviewer` or `admin` role approves it or turns it down (`POST /api/model-routes/{id}/approve-providers`, `reject-providers`, with the change's `mark`). Taking a provider out, and another order among the providers the route has, are in effect at once; so is everything else about the route. A new route is added without its providers, which wait the same way, so that a route removed and made again under its name sends nowhere before a second person has looked. If a provider that waits to be added gets another address or key before the decision, the change can no longer be approved and is taken away with a record. The audit log has `model_route.providers.proposed`, `approved`, `rejected` and `ended`. Not covered: the order among providers a route already has, and the list of models of a provider a route already has, decide which of them serves a model, and both are one administrator's. A route sends only to a provider as it was approved for that route: should a provider ever have another address, kind or credential than the route let in (a move in the very moment of the approval, which no check between two stored things can rule out), the route lists it and sends it nothing, its page says so, and storing the route's providers again makes what is there now wait for a second person. A move of a provider that a second person approves is followed by the routes that use it.

## Routes

![The page of model routes: one route with who may call which model, and each agent's usage and budget for today](images/models.png)

A route is what agents call, at `/models/<slug>`. It names one or more providers and says who may use which models:

```json
{ "slug": "support", "name": "Models for support", "providers": ["openai", "anthropic"],
  "access": [{ "subject": "agent:con_...", "models": ["gpt-*", "claude-sonnet-*"] }] }
```

A rule names a caller as [access rules](governance.md#access-rules) do: `agent:<id>`, `user:<name>`, `group:<name>` or `authenticated`. A model route is never public. In a model pattern `*` stands for any run of characters. A route without a rule answers nobody.

| Request | Answer |
|---|---|
| `POST /models/<slug>/v1/chat/completions` | Passed to the route's `openai` provider that has the model |
| `POST /models/<slug>/v1/messages` | Passed to the route's `anthropic` provider that has the model |
| `GET /models/<slug>/v1/models`, `GET .../v1/models/{id}` | The models this caller may use, in the format of the SDK that asks. An Anthropic SDK is known by its `anthropic-version` header, or by sending `x-api-key` and no `Authorization` |

The caller sends its agent key as `Authorization: Bearer` or as `x-api-key`, whichever its SDK does. With sign-in, a token needs the scope `models:use` (`KRONBORG_OIDC_MODEL_SCOPE`) and the gateway's URL or the route's URL as audience. The caller's key or token is never sent to the provider.

What the gateway passes on of a request: the body, and the headers `accept`, `anthropic-version`, `anthropic-beta`, `openai-beta` and `idempotency-key`. What it passes back: the status, the body, and the headers for content type, request id, retry and rate limits. Cookies, redirects and any other header stay in the gateway.

## What a caller is told

Every refusal comes in the format of the API that was called, so an SDK raises its usual error. With the OpenAI format the `code` is the one below. With the Anthropic format the `type` follows the status, as Anthropic's does.

| Status | Code | When |
|---|---|---|
| 401 | `invalid_api_key` | No key, or one that is not valid |
| 403 | `insufficient_scope` | A token without the scope for models |
| 404 | `not_found` | No such route, a route that is turned off, or a caller that no rule of the route names |
| 404 | `model_not_found` | The model is not offered, or this caller may not use it. Both read the same, and the provider is not called |
| 400 | `invalid_json`, `missing_model` | The body is not a JSON object with a `model` |
| 400 | `ambiguous_field` | A field at the top of the body is named twice, also in another case or spelling, or its name is not plain ASCII. The gateway decides by the model and the limits it reads and sends the body on as it came, so two readers must not be able to read it differently |
| 413 | `request_too_large` | The body is larger than `KRONBORG_MODEL_MAX_REQUEST_BYTES` (20 MB) |
| 403 | `agent_paused` | The agent is [paused, or all agent traffic is stopped](governance.md#pause-and-stop) |
| 429 | `insufficient_quota` | The daily budget does not cover the request. `retry-after` holds the seconds until the budget starts again |
| 429 | `rate_limit_exceeded` | The agent already has as many requests running as it may (`KRONBORG_MODEL_MAX_CONCURRENT`, 8) |
| 403 | `budget_unavailable` | The agent has a budget in money and the model has no price |
| 503 | `budget_unavailable` | The budget could not be checked because the database did not answer. The request is refused, not let through |
| 503 | `gateway_not_current` | This replica has not read the database for too long. See [when things fail](deployment.md#when-things-fail) |
| 502 | `provider_misconfigured` | The stored key is for another address, or the address is one the gateway may not call |
| 502 | `provider_refused` | The provider answered 401 or 403 to the gateway's key. What the provider said about the key stays in the gateway |
| 502 | `provider_redirected` | The provider answered with a redirect. The gateway follows none |
| 502 | `provider_unreachable`, `provider_interrupted` | No connection, or the answer broke off |
| 503 | `provider_unavailable` | The provider failed five times in a row and is left alone for ten seconds |
| 504 | `timeout` | Longer than `KRONBORG_MODEL_TIMEOUT` (600 seconds) |

Answers that trying again cannot change carry `x-should-retry: false`, which both official SDKs obey, so an agent over its budget is told at once and does not try three times. Any other error of the provider, such as its own 400 or 429, is passed on as it is.

## Streaming

A streamed answer is passed on event by event as it arrives. Nothing is held back until the end. A stop ends it within two seconds: the client gets one last `error` event that says an operator paused the agent, the stream ends without its usual last event, and the request at the provider is closed. A client that leaves ends the request at the provider as well.

OpenAI reports the tokens of a streamed answer only when the request asks for it (`stream_options.include_usage`). The gateway asks for it when the client did not, and then keeps the extra event to itself, so the client sees exactly the stream it asked for. For a server that speaks the OpenAI format and rejects the option, turn `usage_in_stream` off for that provider. Usage of its streamed answers is then estimated.

An answer that is not streamed is read whole, up to 64 MB, and then passed on.

## Usage, budgets and money

The gateway reads the tokens from the provider's answer: input, output, and input read from the provider's cache. When the answer has no usage, or ends early because the client left or a stop came, it estimates from what passed, the text and the tool calls of the answer at four characters a token, and marks the record `estimated`.

An agent can have a budget for each day in UTC, over all routes together: in tokens (input and output), in US dollars, or both. `PUT /api/agents/{id}/budget` with `{"daily_tokens": 200000, "daily_cost": 2.5}`, or **Set budget…** in the console.

What a budget does: **no new request starts once the budget is used or reserved, and requests that are already running finish.** It is not a ceiling that usage can never pass.

- Before a request goes out, the gateway reserves what it may cost: `R` = the characters of the request / 4, plus 1,600 for every picture or file in it (`KRONBORG_MODEL_MEDIA_TOKENS`), plus the output limit the request sets, or the route's `default_max_output` (4,096) when it sets none.
- The request starts only if `used today + reserved by running requests + R` is within the budget. All replicas share one count in the database.
- When the answer ends, `R` is replaced by what the provider reported. This happens before the client gets the end of the answer, so an agent that asks again at once is not held back by its own last request.
- A request can use more than `R`, mostly because a provider counts more input tokens than four characters each, or more for a file than 1,600. So the budget can be passed by at most the sum, over the requests running at that moment, of `max(0, actual tokens - R)`. No request that starts afterwards adds to it.
- An example. The budget is 10,000 tokens and 9,000 are used. A request with 2,000 characters and `max_tokens` 400 reserves 500 + 400 = 900, and 9,000 + 900 fits, so it starts. A second one at the same moment would make 10,800 and is refused. The provider then reports 1,300 tokens for the first: the day stands at 10,300, which is 300 over, and the 300 is the 400 by which that one request was short of its reservation, less the 100 that were free. Every later request is refused until the day ends.
- An agent with a budget has at most 8 requests running at once (`KRONBORG_MODEL_MAX_CONCURRENT`), counted across all replicas, so at most 8 requests can be short at the same time. Set it to 1 and the budget can be passed by one request's shortfall at most. An agent without a budget has nothing to pass, and its 8 are counted on each replica by itself.
- Usage above the budget is shown as it is, for example "24,000 of 10,000". The record of a request that used more than twice what was reserved for it carries `over_reservation: true`. If you see that for requests with files, raise `KRONBORG_MODEL_MEDIA_TOKENS`.
- If a replica dies, its reservations lapse after the longest time a request may take, plus 30 seconds.
- If the database cannot be asked, the request is refused.

A budget in money works with the prices an administrator enters for a provider's models. Input read from the cache costs `cached_input` when that is set, and the price of input otherwise. An agent with a budget in money cannot call a model that has no price.

`GET /api/model-budgets` and the console show for each agent what it used today, what is reserved, and how many of its requests were estimated.

## What is recorded

Each request is one audit record of the kind `model`: the agent, the route and provider, the model, the outcome, the tokens (`input_tokens`, `output_tokens`, `cached_tokens`), whether they are `estimated`, the cost in millionths of a dollar when the model has a price, the time to the first byte (`ttfb_ms`), the duration, and the provider's status. A client can send `X-Kronborg-Run` (up to 64 letters, digits and dashes) to tie the calls of one run together. Refused requests are recorded too, with the outcome that says why.

The request and the answer are never written anywhere: not to the database, the log, the metrics or the audit log.

Metrics: `kronborg_model_requests_total` (route, provider, outcome), `kronborg_model_tokens_total` (route, provider, kind) and `kronborg_model_first_byte_seconds` (route).

## Failures

A request is sent once more only if no connection to the provider could be made, so nothing has reached either side. It is never repeated after that, because a model call is not safe to repeat. After five failures in a row (no connection, a broken answer, or a status from 500), the provider is left alone for ten seconds and callers get `provider_unavailable`. The gateway does not fall back to another provider.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `KRONBORG_MODEL_MAX_REQUEST_BYTES` | `20971520` | Largest request to a model route |
| `KRONBORG_MODEL_MAX_CONCURRENT` | `8` | Requests to models that one agent may have running at once |
| `KRONBORG_MODEL_MEDIA_TOKENS` | `1600` | Tokens reserved for each picture or file in a request |
| `KRONBORG_MODEL_TIMEOUT` | `600` | Seconds a request to a model may take, streamed or not |
| `KRONBORG_OIDC_MODEL_SCOPE` | `models:use` | Scope a signed-in caller's token must carry. Empty skips the check |

## Limits

- Tested against the mock provider only. No real provider was called, so a difference between the documentation of a provider and its behaviour would not have been found.
- Chat completions and messages only. No Responses API, embeddings, images, audio, batches or files, and no translation between the two formats.
- No fallback to another provider, no caching of answers, and no inspection of what is asked or answered.
- A person who signs in has no budget. Budgets are for agents with a key. Their usage is shown, and they can be paused.
- An agent without a budget is limited to its requests at once on each replica by itself, not across replicas. With a budget the limit holds across replicas.
- A budget stops new requests. It does not cut a running request short, so usage can end above it by what the running requests were short of their reservations. [How much](#usage-budgets-and-money).
- A new budget or route reaches the other replicas within about half a second, as every change does.
- Tokens written to a provider's cache are counted and priced as input.
- The daily quota of an agent counts tool calls, not model calls.
- A replica that still runs 0.1 does not serve model routes. Finish the upgrade before you give agents a route.
