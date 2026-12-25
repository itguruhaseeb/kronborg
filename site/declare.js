// A declaration to start from, for an operation that states nothing. No access to the page, so tests can load it.

/** The state a method most often means. The author corrects it where the API differs. */
export function likelyState(method, risk) {
  if (method === "DELETE") return "remove";
  // A POST whose name says it cancels, refunds or revokes changes what is there. It does not add.
  if (risk === "destructive") return "change";
  return method === "POST" ? "add" : "change";
}

export function starter(method, risk) {
  return [
    "x-effect:",
    `  state: ${likelyState(method, risk)}            # none, add, change or remove`,
    '  # Keep "undo" only if another operation takes this back.',
    "  undo:",
    "    by: restore            # or compensate, when a trace remains",
    "    operationId: nameOfThatOperation",
    "    within: P30D           # optional: how long that stays possible",
  ].join("\n");
}
