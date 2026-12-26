import { describe, expect, it } from "vitest";
import { configure, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderWithProviders } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { Linkified, ToolsTab, type ToolList } from "./ToolsTab";

configure({ asyncUtilTimeout: 5000 });

const list = (foundRizin = false): ToolList => ({
  checked_at: "2026-12-23T10:00:00Z",
  items: [
    { id: "ghidra", name: "Ghidra (headless)", purpose: "binary_analysis", licence: "Apache-2.0", found: true, version: "11.2.1", path: "/opt/ghidra/support/analyzeHeadless", runs_as: "separate_process", uses: "Decompiles programs." },
    {
      id: "rizin", name: "rizin", purpose: "binary_analysis", licence: "LGPL-3.0-only", found: foundRizin, runs_as: "separate_process", user_installed_only: true,
      install_hint: "Install rizin from your package manager.", version: foundRizin ? "0.7.3" : undefined, path: foundRizin ? "/usr/bin/rizin" : undefined,
    },
    { id: "aflplusplus", name: "AFL++", purpose: "fuzzing", licence: "Apache-2.0", found: true, version: "4.0", too_old: true, min_version: "4.0", runs_as: "separate_process", install_hint: "apt install afl++" },
    { id: "gitleaks", name: "Gitleaks", purpose: "scanning", licence: "MIT", found: false, runs_as: "separate_process", install_hint: "brew install gitleaks" },
  ],
});

describe("Settings: Tools tab", () => {
  it("lists each tool with whether it was found, its version and licence", async () => {
    fakeApi({ "GET tools": list() });
    renderWithProviders(<ToolsTab />);
    expect(await screen.findByText("Ghidra (headless)")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Program analysis" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Extra scans" })).toBeInTheDocument();
    expect(screen.getByText("11.2.1")).toBeInTheDocument();
    expect(screen.getByText("LGPL-3.0-only")).toBeInTheDocument();
    expect(screen.getByText("Runs only as a program you installed")).toBeInTheDocument();
    expect(screen.getByText("Too old")).toBeInTheDocument();
    expect(screen.getAllByText("Not installed")).toHaveLength(2);
    expect(screen.getByText("Install rizin from your package manager.")).toBeInTheDocument();
    expect(screen.getByText(/1 of 4 ready/)).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("looks again when asked", async () => {
    const api = fakeApi({ "GET tools": list(), "POST tools/detect": list(true) });
    renderWithProviders(<ToolsTab />, { theme: "light" });
    await screen.findByText("Ghidra (headless)");
    await userEvent.click(screen.getByRole("button", { name: "Look again" }));
    expect(await screen.findByText("0.7.3")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "tools/detect")).toHaveLength(1);
    expect(api.calls.find((c) => c.method === "POST")?.headers["x-kestiro-request"]).toBe("1");
    const rizin = screen.getByText("rizin").closest("li")!;
    expect(within(rizin).getByText("Found")).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("turns web addresses in install notes into real links", () => {
    renderWithProviders(<Linkified text="Download it from https://ghidra-sre.org/releases. Then unpack it." />);
    expect(screen.getByRole("link", { name: "https://ghidra-sre.org/releases" })).toHaveAttribute("href", "https://ghidra-sre.org/releases");
  });

  it("says when the tools cannot be checked", async () => {
    fakeApi({ "GET tools": { status: 500, body: { title: "Something went wrong", status: 500, code: "internal" } } });
    renderWithProviders(<ToolsTab />);
    expect(await screen.findByText("Could not check the tools")).toBeInTheDocument();
  });
});
