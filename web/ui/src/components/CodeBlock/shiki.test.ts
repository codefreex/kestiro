import { afterEach, expect, it } from "vitest";
import { highlightWithShiki } from "./shiki";

afterEach(() => delete document.documentElement.dataset.theme);

it("writes comments in a grey that can be read on the dark panels", async () => {
  document.documentElement.dataset.theme = "dark";
  const lines = await highlightWithShiki("run(); // why it runs", "js");
  const comment = lines!.flat().find((t) => t.content.includes("why it runs"));
  expect(comment?.color?.toLowerCase()).toBe("#8b949e");
});
