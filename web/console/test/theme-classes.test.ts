// A class with an unknown name makes no style: a usage bar was invisible because of one.
import { join } from "node:path";
import { expect, it } from "vitest";
import { unknownThemeClasses } from "../../ui/test/themeClasses";

it("uses only colours and text sizes that the theme defines", () => {
  expect(unknownThemeClasses(join(__dirname, "../src"))).toEqual([]);
});
