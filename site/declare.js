// A declaration to start from, for an operation that states nothing. No access to the page, so tests can load it.

/** The state a method most often means. The author corrects it where the API differs. */
export function likelyState(method) {
  return method === "DELETE" ? "remove" : method === "POST" ? "add" : "change";
}

export function starter(method) {
  return [
    "x-effect:",
    `  state: ${likelyState(method)}            # none, add, change or remove`,
    '  # Keep "undo" only if another operation takes this back.',
    "  undo:",
    "    by: restore            # or compensate, when a trace remains",
    "    operationId: nameOfThatOperation",
    "    within: P30D           # optional: how long that stays possible",
  ].join("\n");
}
