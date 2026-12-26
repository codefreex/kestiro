import { describe, expect, it } from "vitest";
import { pkLabel, show } from "./RecoveryParts";

describe("the values of a row in a recovery preview", () => {
  it("shows bytes as bytes, not as Kestiro stores them", () => {
    expect(show("kst:blob:0900FF")).toBe("0x0900FF (3 bytes)");
    expect(show("kst:blob:FF")).toBe("0xFF (1 byte)");
    expect(show("kst:blob:")).toBe("0x (0 bytes)");
    expect(show(`kst:blob:${"AB".repeat(500)}`)).toBe(`0x${"AB".repeat(32)}… (500 bytes)`);
  });
  it("shows text that only looks like that as the text it is", () => {
    expect(show("kst:text:kst:blob:FF")).toBe("kst:blob:FF");
    expect(show("paid")).toBe("paid");
    expect(show(null)).toBe("empty");
    expect(show(undefined)).toBe("—");
    expect(pkLabel({ id: "kst:blob:01" })).toBe("id 0x01 (1 byte)");
  });
});
