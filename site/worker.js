// Runs the compiler's check off the main thread, so a large definition does not freeze the page.
"use strict";

const ready = (async () => {
  const url = new URL("kronborg.wasm", self.location.href);
  try {
    return (await WebAssembly.instantiateStreaming(fetch(url), {})).instance.exports;
  } catch {
    // A server that does not label the file as WebAssembly.
    const bytes = await (await fetch(url)).arrayBuffer();
    return (await WebAssembly.instantiate(bytes, {})).instance.exports;
  }
})();

self.onmessage = async (event) => {
  try {
    const x = await ready;
    const bytes = new TextEncoder().encode(event.data);
    const at = x.kb_alloc(bytes.length);
    new Uint8Array(x.memory.buffer, at, bytes.length).set(bytes);
    const packed = x.kb_lint(at, bytes.length);
    x.kb_free(at, bytes.length);
    const out = Number(packed >> 32n);
    const length = Number(packed & 0xffffffffn);
    const json = new TextDecoder().decode(new Uint8Array(x.memory.buffer, out, length));
    x.kb_free(out, length);
    self.postMessage({ report: JSON.parse(json) });
  } catch (error) {
    self.postMessage({ failure: String((error && error.message) || error) });
  }
};
