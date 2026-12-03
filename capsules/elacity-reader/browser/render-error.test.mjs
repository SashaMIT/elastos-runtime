import assert from "node:assert/strict";
import test from "node:test";

import { renderImage } from "./render.js";

function node(ownerDocument, tag = "div") {
  return {
    ownerDocument,
    tag,
    childNodes: [],
    listeners: {},
    appendChild(child) {
      this.childNodes.push(child);
      return child;
    },
    removeChild(child) {
      this.childNodes = this.childNodes.filter((value) => value !== child);
    },
    get firstChild() {
      return this.childNodes[0] || null;
    },
    addEventListener(name, handler) {
      this.listeners[name] = handler;
    },
    removeAttribute(name) {
      delete this[name];
    },
  };
}

test("a picture decode error replaces the blank image with recovery text", () => {
  const documentObject = { createElement: (tag) => node(documentObject, tag) };
  const stage = node(documentObject);
  const revoked = [];
  renderImage({
    stage,
    bytes: new Uint8Array([1, 2, 3]),
    contentType: "image/png",
    urlObject: {
      createObjectURL: () => "blob:picture",
      revokeObjectURL: (url) => revoked.push(url),
    },
  });

  const image = stage.childNodes[0].childNodes[0];
  image.listeners.error();

  assert.equal(stage.childNodes[0].className, "view view-empty");
  assert.match(stage.childNodes[0].childNodes.map((child) => child.textContent).join(" "), /open it again/i);
  assert.deepEqual(revoked, ["blob:picture"]);
});
