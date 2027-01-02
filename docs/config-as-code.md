# The gateway's setup as files

A gateway's setup can live in a repository: its services, its MCP servers and its agents as files, with a preview of what a change to them would do before anything is changed. Three commands do it. They are clients of the gateway's own API with an operator token, so they can do nothing that the token's holder could not do by hand, and they never touch the database.

```sh
export KRONBORG_URL=https://gateway.example.com
export KRONBORG_TOKEN=kbo_...            # an operator token

kronborg export setup/                   # write what the gateway has
kronborg plan setup/                     # say what the files would change; changes nothing
kronborg apply setup/                    # make those changes
```

This page describes what is built: services, MCP servers, agents with their limits and budgets, model providers and model routes.

## What is in the files, and what never is

`kronborg export` writes one YAML file per object, named by its slug, with the keys in a fixed order. The same setup gives the same bytes, so a second export shows as no change in a repository.

```
setup/
  services/shop.yaml          # name, owner, where its definition comes from, where calls go, how they sign in
  services/books.definition   # a definition that was uploaded, kept beside its file (see below)
  servers/ops.yaml            # its services, who may call and up to which risk, confirmation, undo, limits
  agents/support-copilot.yaml # name, owner, purpose, daily limit of calls, a day's budget for models
  model-providers/openai.yaml # name, kind, address, the models that may be used, their prices
  model-routes/chat.yaml      # its providers in the order they are tried, who may use which models
  rules/ops.yaml              # the rules on arguments of the server ops (see below)
```

A server names its services by slug, a model route its providers, and a rule names an agent as `agent:<slug>`: an id of one gateway means nothing at another.

Never in a file, and never written by export:

- **The value of a secret.** A service's file names where its secret is read from when the files are applied, as `secret: env:SHOP_API_KEY`. A model provider's file names its credential the same way. Export proposes a name; change it to the variable your pipeline sets.
- **An agent's keys and operators' tokens.** An agent that apply adds has no key until somebody issues one.
- **Approvals, and what a reviewer decided about a revision:** the risk they set for a tool, what they accepted, what they declared for a vendor's tool. These are decisions of people at one gateway.
- **Stops and pauses, people's connections, sessions, names kept for display, and the audit log.**

The settings a gateway starts with (`KRONBORG_*`) stay where they are.

### Rules on arguments

A server's [rules on arguments](governance.md#rules-on-arguments) are in `rules/<server>.yaml`: `server:` with the server's slug, and `rules:` as on the server's page. Export writes the set that is in effect, and no file for a server without rules.

The file never puts a rule in effect. Where it differs from the set in effect, plan says `waits for a person`, and apply proposes the file's rules as a set that waits at the gateway, with the token's holder as its author. Until an operator with the `reviewer` or `admin` role approves that set on the server's page, a second person under two-person review, the rules in effect stay as they were and the waiting set only counts what it would have done. This also holds for fewer rules and for none, so such a line is never marked `WIDENS`: the person who approves decides that. The plan counts it apart in its last line ("1 change: 0 let more through at once, 1 waits for a person after apply, 1 of them with rules on arguments that would or may hold less") and as `holds_less` in `--json`, and says it in words, "fewer rules" or "no rules", with each rule that is taken away, would ask where it refuses now, is about fewer tools or has another condition; and the server's page shows the person who decides the same, before the rules themselves. A set that already waits with the same rules is noted and not sent again; another set that waits there is replaced.

Without a file, a server's rules stay, and plan notes them. With `--prune`, apply proposes a set without rules, which waits like any other. A file for a server that neither the files nor the gateway have, or for one that is switched off, stops the run before its first change.

### A definition that was uploaded

Where a service's definition is read from an address, the file names the address (`definition.url`). Where it was uploaded, the gateway keeps what was reviewed of it, the tools, and not the document. Export therefore names a file beside the service's file (`definition.file: books.definition`) and the hash of the tools that were reviewed, and cannot write the document. Put the document there yourself. From then on the files in the repository are the source: plan compares what the document holds with what the gateway has, by the hash of its tools, and apply sends a changed document as a revision for a reviewer. While the document is missing, plan says so and compares nothing.

## What a plan says

`kronborg plan` reads the files and the gateway and prints one line for each difference. It changes nothing and leaves no record.

```
~ servers/ops name: "Ops" becomes "Operations" [at once]
~ servers/ops access: group:everyone may call, up to read [at once]  WIDENS
~ services/shop base_url: calls go to "https://api.example.com/v2" in place of "https://api.example.com". A new revision, for a reviewer [waits for a person]
+ agents/night: a new agent. It has no key until somebody issues one [at once]
- servers/old: the gateway has this server and the files do not. It stays [note]

4 changes, 1 of them let more through.
```

- **When.** `at once` is in effect when apply has run. `waits for a person` is not: a definition, another address for the calls, and under two-person review another credential setting of a live service (how a shared credential is sent, how each caller is seen by the API, a first credential or none at all) become something a person has to approve. A new secret for the same setting does not wait. `note` changes nothing and is there to be read.
- **`WIDENS`** marks a change that lets more through than before: a rule for one more subject, a higher risk or more tools in a rule, a rule that skips confirmation, confirmation from a higher risk on, or no longer by an approver alone, a higher or lifted rate limit or daily limit, fewer kinds of data masked, a server turned on, a service added to a server or more of its tools offered, an agent enabled again, quarantine on drift turned off. For models: another address for a provider, since prompts go there from then on, one more model at a provider, one more provider in a route, one more subject in a route or more models for one, a route turned on, a higher or lifted budget.
- **Secrets.** For each secret the files name, the plan says whether this run sends it: when the service is added, when how its calls sign in changes, or with `--set-secrets`. The gateway does not know where its secret came from, so a new value under the same name is sent only with `--set-secrets`. A model provider's credential is sent when the provider is added or when its address moves to another host, because the gateway keeps a credential for the host it was stored for and sends it nowhere else. No value is ever printed or compared.
- **What already waits** is said and not sent a second time: while a revision of a service waits for a reviewer, plan notes it and apply sends no other. The same holds for a set of rules on arguments that already waits with the rules of the file. Plan then ends with how many such changes wait at the gateway, and exits with 4 where there is nothing else to send: the files and what is in effect differ, and a person there has to decide.
- **The last line** counts what is in effect after apply apart from what a person still decides: "2 changes: 0 let more through at once, 1 waits for a person after apply."
- **Your token.** Where two-person review is on and the token is not an administrator's, the plan says that the gateway will refuse a change of how a live service's calls sign in. Model providers and routes are an administrator's to change, with or without two-person review, and the plan says so to any other token.

For a pipeline: `--json` prints the plan as JSON, and the exit code is 0 when there is nothing to do, 2 for changes, 3 when one of them lets more through, 4 when there is nothing to send while something the files say still waits for a person at the gateway, and 1 on an error. The JSON has `waits` (lines that wait for a person after apply) and `already_waiting`. A file that cannot be read whole, with a key this version does not know or a value that does not exist, is an error that names the file; nothing is guessed.

## What apply does, and what it refuses

`kronborg apply` makes the changes of the plan and only those, by the same API calls a person would make.

- **It never approves.** Rules on arguments become a set that waits for a person at the gateway. A definition, or another address for a service's calls, becomes a revision that waits for a reviewer, with the token's holder as its author. Under two-person review that person cannot approve it.
- **It does nothing at all** where a change lets more through and `--allow-widening` was not given; where it would remove and `--prune` was not given; where a secret it has to send cannot be read from the environment. The changes in question are named.
- **Removing.** What the gateway has and the files do not is listed by plan and stays. `--prune` removes it. A server, an agent, and a service with a live revision are in use, so removing one of those also needs `--allow-remove`.
- **The plan that was shown.** `kronborg plan --out plan.json` saves a plan with a digest of the files and of what the gateway had. `kronborg apply --plan plan.json` does nothing if either is different now: somebody changed the gateway by hand, or the files are not the ones that were read.
- **Roles.** Each change needs the role it needs by hand. A run whose token may not make one of its changes stops at that change with the gateway's refusal, and says what it had done until then.
- **The audit log.** Each change is recorded as the same change made by hand would be, by the token's holder, and its record also names the run: `detail.apply` is the SHA-256 of the files as they were read, and holds nothing of their content. The same digest is printed at the end of the run.

Exit codes: 0 when done, 3 when refused because of widening or removal or a saved plan that no longer fits, 1 on an error.

## A pipeline

```sh
kronborg plan setup/ --out plan.json     # on a pull request: post the output for the reviewer of the change
kronborg apply setup/ --plan plan.json   # after the merge: only if nothing moved in between
```

A change that lets more through then needs a person to add `--allow-widening` to the second line, which is the point of the flag: the pull request says in words what will be let through, and somebody has to say yes to exactly that.

## Limits

- One more provider in a model route is marked. Under two-person review it waits for a second person at the gateway, by apply as by hand, and until then the route sends only to the providers it already has and that stay in its list, which can be none; a new route is added without its providers, which wait. Plan says so.
- Also marked, because they let more through without looking like it: a lower price at a model provider (a budget in money then lets more tokens through), more output reserved for a request without a limit (`default_max_output`), keeping for undo turned off (it takes a safeguard away), and the service's name in front of tool names switched on or off (rules and lists that go by name then fit other tools, or none).
- A new service whose definition file is not beside the files: plan says that apply stops at it.
- Another address for a model provider is marked and needs `--allow-widening`. Under two-person review, for a provider that a route uses, it then waits for a second person like a service's credential setting, and so do another kind of provider, a first credential and none at all; plan says so. Without two-person review it is in effect at once.
- Model providers and routes were applied to a gateway in tests. No prompt was sent to a real provider through a route made this way.
- Plan compares what the files can hold. What a reviewer decided about a revision at one gateway is not carried to another: a service applied to a second gateway waits there for its own review.
- A setting for callers' own identity (`identity`) is written and sent as the API takes it. It has been run with an API key in a header only.
- The run in a record is what the client said it was. It groups the records of one run and leads back to the files; it proves nothing about who ran what. Who made the change is the record's actor, as always.
- Rules on arguments are proposed last. A run that stops earlier has proposed none, and the next run proposes them.
- Two runs at the same time are not kept apart by the gateway. A saved plan protects one run against a change made before it starts, not against one made while it runs.
