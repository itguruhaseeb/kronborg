#!/usr/bin/env python3
"""Measures search mode on GitHub's and Slack's APIs: context saved, and how often search finds the right tool.

    scripts/fetch-definitions.sh /tmp/specs
    benchmarks/search.py --token tgo_... --specs /tmp/specs [--url http://127.0.0.1:8080]

The questions are written the way a person would ask. The GitHub set was used while tuning the
ranking; the Slack set was not. They are small, so read the result as an indication, not a precise score.
"""

import argparse
import glob
import json
import time
import urllib.request

GITHUB = [
    ("open a new bug report in a repository", ["issues/create"]),
    ("leave a comment on an issue", ["issues/create-comment"]),
    ("close an issue", ["issues/update"]),
    ("who is assigned to work on issues in this repo", ["issues/list-assignees"]),
    ("add labels to an issue", ["issues/add-labels"]),
    ("list open pull requests", ["pulls/list"]),
    ("merge a pull request", ["pulls/merge"]),
    ("which files changed in a pull request", ["pulls/list-files"]),
    ("ask someone to review a pull request", ["pulls/request-reviewers"]),
    ("approve a pull request", ["pulls/create-review", "pulls/submit-review"]),
    ("read the contents of a file in a repo", ["repos/get-content"]),
    ("create or update a file", ["repos/create-or-update-file-contents"]),
    ("list branches", ["repos/list-branches"]),
    ("protect the main branch", ["repos/update-branch-protection"]),
    ("compare two commits", ["repos/compare-commits"]),
    ("get the latest release", ["repos/get-latest-release"]),
    ("publish a new release", ["repos/create-release"]),
    ("fork a repository", ["repos/create-fork"]),
    ("delete a repository", ["repos/delete"]),
    ("invite a collaborator to a repository", ["repos/add-collaborator"]),
    ("star a repo for me", ["activity/star-repo-for-authenticated-user"]),
    ("how many people cloned my repo", ["repos/get-clones"]),
    ("trigger a workflow by hand", ["actions/create-workflow-dispatch"]),
    ("download the logs of a workflow run", ["actions/download-workflow-run-logs"]),
    ("rerun the failed jobs of a workflow", ["actions/re-run-workflow-failed-jobs"]),
    ("cancel a running workflow", ["actions/cancel-workflow-run"]),
    ("store a secret for actions in a repository", ["actions/create-or-update-repo-secret"]),
    ("list self hosted runners of an organization", ["actions/list-self-hosted-runners-for-org"]),
    ("search code", ["search/code"]),
    ("find users by name", ["search/users"]),
    ("who am I signed in as", ["users/get-authenticated"]),
    ("list members of an organization", ["orgs/list-members"]),
    ("remove somebody from the organization", ["orgs/remove-member", "orgs/remove-membership-for-user"]),
    ("create a team", ["teams/create"]),
    ("add a person to a team", ["teams/add-or-update-membership-for-user-in-org"]),
    ("list dependabot alerts for a repository", ["dependabot/list-alerts-for-repo"]),
    ("leaked secrets found in this repository", ["secret-scanning/list-alerts-for-repo"]),
    ("create a gist", ["gists/create"]),
    ("mark all notifications as read", ["activity/mark-notifications-as-read"]),
    ("add a webhook to a repository", ["repos/create-webhook"]),
]

# Written before the ranking was tuned, and not used for tuning.
SLACK = [
    ("send a message to a channel", ["chat_postMessage"]),
    ("schedule a message for tomorrow", ["chat_scheduleMessage"]),
    ("edit a message I already sent", ["chat_update"]),
    ("delete a message", ["chat_delete"]),
    ("message only one person can see", ["chat_postEphemeral"]),
    ("read the messages in a channel", ["conversations_history"]),
    ("get the replies in a thread", ["conversations_replies"]),
    ("list all channels", ["conversations_list"]),
    ("create a channel", ["conversations_create"]),
    ("invite people to a channel", ["conversations_invite"]),
    ("who is in this channel", ["conversations_members"]),
    ("archive a channel", ["conversations_archive"]),
    ("set the topic of a channel", ["conversations_setTopic"]),
    ("kick a user out of a channel", ["conversations_kick"]),
    ("find a user by email address", ["users_lookupByEmail"]),
    ("is a user online", ["users_getPresence"]),
    ("list the people in the workspace", ["users_list"]),
    ("upload a file", ["files_upload"]),
    ("add an emoji reaction to a message", ["reactions_add"]),
    ("pin a message", ["pins_add"]),
    ("search messages", ["search_messages"]),
    ("remind me to do something", ["reminders_add"]),
    ("turn on do not disturb", ["dnd_setSnooze"]),
    ("get a link to a message", ["chat_getPermalink"]),
    ("change a user's profile", ["users_profile_set"]),
]
SETS = {"github": ("GitHub", GITHUB), "slack": ("Slack", SLACK)}

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--token", required=True)
p.add_argument("--specs", required=True)
p.add_argument("--url", default="http://127.0.0.1:8080")
args = p.parse_args()


def post(path, body, token, method="POST", headers=()):
    r = urllib.request.Request(args.url + path, None if body is None else json.dumps(body).encode(),
                               {"Content-Type": "application/json", "Authorization": f"Bearer {token}", **dict(headers)}, method=method)
    with urllib.request.urlopen(r) as f:
        return json.load(f)


def rpc(server, method, params):
    version = "2026-07-28"
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {}}
    headers = {"MCP-Protocol-Version": version, "Mcp-Method": method, "Accept": "application/json, text/event-stream"}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    return post(f"/mcp/{server}", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, key, headers=headers)["result"]


def tools(server):
    out, cursor = [], None
    while True:
        r = rpc(server, "tools/list", {"cursor": cursor} if cursor else {})
        out += r["tools"]
        cursor = r.get("nextCursor")
        if not cursor:
            return out


for api, (title, questions) in SETS.items():
    t = time.time()
    svc = post("/api/services", {"slug": api, "name": title, "spec": open(glob.glob(f"{args.specs}/{api}.*")[0]).read()}, args.token)
    rev = post(f"/api/revisions/{svc['revision']}", None, args.token, "GET")
    post(f"/api/revisions/{svc['revision']}/approve", {"content_hash": rev["content_hash"]}, args.token)
    con = post("/api/consumers", {"slug": f"bench-{api}", "name": "Bench"}, args.token)
    key = post(f"/api/consumers/{con['id']}/keys", {"name": "bench"}, args.token)["token"]
    for mode in ("direct", "search"):
        post("/api/servers", {"slug": f"{api}-{mode}", "name": mode, "mode": mode, "members": [{"service_id": svc["id"]}],
                              "access": [{"subject": f"consumer:{con['id']}", "max_risk": "destructive"}]}, args.token)
    print(f"{title}: registered, reviewed and published in {time.time() - t:.1f} s")

    size = lambda x: len(json.dumps(x, separators=(",", ":"), ensure_ascii=False).encode()) // 4
    full, short = tools(f"{api}-direct"), tools(f"{api}-search")
    print(f"full list: {len(full)} tools, about {size(full):,} tokens; search mode: {len(short)} tools, about {size(short):,} tokens")

    ranks, cost, spent = [], [], []
    for q, wanted in questions:
        names = {f"{api}_" + "_".join(w.split("/")).replace("-", "_") for w in wanted}
        t = time.time()
        r = rpc(f"{api}-search", "tools/call", {"name": "search_tools", "arguments": {"query": q, "limit": 10}})
        spent.append((time.time() - t) * 1000)
        found = [x["name"].replace("-", "_").replace("/", "_") for x in r["structuredContent"]["tools"]]
        cost.append(size(r["structuredContent"]))
        rank = next((i + 1 for i, n in enumerate(found) if n in names), None)
        ranks.append(rank)
        if rank is None or rank > 5:
            print(f"  not in the first five: {q!r} wanted {wanted[0]}, got {found[:3]}")
    n = len(ranks)
    for k in (1, 3, 5, 10):
        print(f"right tool in the first {k}: {sum(1 for r in ranks if r and r <= k)} of {n}")
    print(f"a search answer costs about {sorted(cost)[n // 2]:,} tokens and takes {sorted(spent)[n // 2]:.1f} ms (medians, limit 10)")
