/*
 * Line diff (Myers O(ND)) for comparing responses. Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckDiff = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const MAX_LINES = 5000;
  const MAX_EDIT_DISTANCE = 4000;

  function splitLines(text) {
    if (text == null || text === "") return [];
    return String(text).replace(/\r\n?/g, "\n").split("\n");
  }

  // Myers shortest edit script between line arrays a and b (common prefix/suffix
  // already removed by the caller). Stores only the active V slice per step.
  function myers(a, b) {
    const n = a.length;
    const m = b.length;
    const max = n + m;
    if (max === 0) return [];
    const limit = Math.min(max, MAX_EDIT_DISTANCE);
    // trace[d] holds V for k in [-d-1, d+1] as it was before step d.
    const trace = [];
    let found = -1;
    const offset = limit + 1;
    const V = new Int32Array(2 * offset + 1);
    for (let d = 0; d <= limit; d++) {
      const snapshot = V.slice(offset - d - 1, offset + d + 2);
      trace.push(snapshot);
      for (let k = -d; k <= d; k += 2) {
        let x;
        if (k === -d || (k !== d && V[offset + k - 1] < V[offset + k + 1])) x = V[offset + k + 1];
        else x = V[offset + k - 1] + 1;
        let y = x - k;
        while (x < n && y < m && a[x] === b[y]) {
          x++;
          y++;
        }
        V[offset + k] = x;
        if (x >= n && y >= m) {
          found = d;
          break;
        }
      }
      if (found >= 0) break;
    }
    if (found < 0) return null; // too different

    // Backtrack.
    const ops = [];
    let x = n;
    let y = m;
    for (let d = found; d > 0; d--) {
      const snap = trace[d];
      const at = (k) => snap[k - (-d - 1)];
      const k = x - y;
      let prevK;
      if (k === -d || (k !== d && at(k - 1) < at(k + 1))) prevK = k + 1;
      else prevK = k - 1;
      const prevX = at(prevK);
      const prevY = prevX - prevK;
      while (x > prevX && y > prevY) {
        ops.push({ type: "equal", a: a[x - 1], b: b[y - 1] });
        x--;
        y--;
      }
      if (x === prevX) ops.push({ type: "insert", b: b[y - 1] });
      else ops.push({ type: "delete", a: a[x - 1] });
      x = prevX;
      y = prevY;
    }
    while (x > 0 && y > 0) {
      ops.push({ type: "equal", a: a[x - 1], b: b[y - 1] });
      x--;
      y--;
    }
    return ops.reverse();
  }

  /*
   * diffLines(textA, textB) -> { tooLarge: true, linesA, linesB }
   *                          | { ops: [{ type: "equal"|"insert"|"delete", text }], added, removed }
   */
  function diffLines(textA, textB) {
    const a = splitLines(textA);
    const b = splitLines(textB);
    if (a.length > MAX_LINES || b.length > MAX_LINES) return { tooLarge: true, linesA: a.length, linesB: b.length };

    let start = 0;
    while (start < a.length && start < b.length && a[start] === b[start]) start++;
    let endA = a.length;
    let endB = b.length;
    while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
      endA--;
      endB--;
    }

    let middle = myers(a.slice(start, endA), b.slice(start, endB));
    if (middle === null) {
      middle = [
        ...a.slice(start, endA).map((line) => ({ type: "delete", a: line })),
        ...b.slice(start, endB).map((line) => ({ type: "insert", b: line })),
      ];
    }
    const ops = [
      ...a.slice(0, start).map((line) => ({ type: "equal", text: line })),
      ...middle.map((op) => ({ type: op.type, text: op.type === "insert" ? op.b : op.a })),
      ...a.slice(endA).map((line) => ({ type: "equal", text: line })),
    ];
    return {
      ops,
      added: ops.filter((o) => o.type === "insert").length,
      removed: ops.filter((o) => o.type === "delete").length,
    };
  }

  // Collapses unchanged runs longer than 2*context into { type: "skip", count }.
  function collapse(ops, context = 3) {
    const out = [];
    let i = 0;
    while (i < ops.length) {
      if (ops[i].type !== "equal") {
        out.push(ops[i]);
        i++;
        continue;
      }
      let j = i;
      while (j < ops.length && ops[j].type === "equal") j++;
      const run = ops.slice(i, j);
      const atStart = i === 0;
      const atEnd = j === ops.length;
      const keepBefore = atStart ? 0 : context;
      const keepAfter = atEnd ? 0 : context;
      if (run.length > keepBefore + keepAfter + 1) {
        out.push(...run.slice(0, keepBefore));
        out.push({ type: "skip", count: run.length - keepBefore - keepAfter });
        out.push(...run.slice(run.length - keepAfter));
      } else {
        out.push(...run);
      }
      i = j;
    }
    return out;
  }

  return { diffLines, collapse, splitLines, MAX_LINES };
});
