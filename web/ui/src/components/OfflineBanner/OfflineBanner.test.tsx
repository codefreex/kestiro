import { describe, expect, it } from "vitest";
import { act, render, screen } from "@testing-library/react";
import { OfflineBanner } from "./OfflineBanner";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("OfflineBanner", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <OfflineBanner offline />);
  });

  it("follows the browser's online state", () => {
    const spy = { value: true };
    Object.defineProperty(window.navigator, "onLine", { configurable: true, get: () => spy.value });
    render(<OfflineBanner />);
    expect(screen.queryByText("You are offline")).not.toBeInTheDocument();
    act(() => {
      spy.value = false;
      window.dispatchEvent(new Event("offline"));
    });
    expect(screen.getByText("You are offline")).toBeInTheDocument();
    act(() => {
      spy.value = true;
      window.dispatchEvent(new Event("online"));
    });
    expect(screen.queryByText("You are offline")).not.toBeInTheDocument();
  });
});
