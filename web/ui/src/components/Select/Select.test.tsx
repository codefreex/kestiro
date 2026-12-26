import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Select, type SelectOption } from "./Select";
import { Field } from "../Field/Field";
import { expectAccessibleInBothThemes, expectNoAxeViolations } from "../../../test/a11y";

const envs: SelectOption[] = [
  { value: "lab", label: "Lab" },
  { value: "staging", label: "Staging" },
  { value: "prod", label: "Production", description: "A person approves every change", meta: "Ask first" },
];

const many: SelectOption[] = Array.from({ length: 12 }, (_, i) => ({
  value: `m${i}`,
  label: `Model ${i}`,
  group: i < 6 ? "Provider A" : "Provider B",
}));

describe("Select", () => {
  it("is accessible closed and open, in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <Field label="Environment">
        <Select options={envs} defaultValue="staging" />
      </Field>
    ));
    const user = userEvent.setup();
    render(<Select aria-label="Environment" options={envs} />);
    await user.click(screen.getByRole("combobox", { name: "Environment" }));
    await screen.findByRole("option", { name: /Production/ });
    await expectNoAxeViolations();
  });

  it("selects an option and reports it", async () => {
    const user = userEvent.setup();
    const onValueChange = vi.fn();
    render(<Select aria-label="Environment" options={envs} onValueChange={onValueChange} />);
    await user.click(screen.getByRole("combobox", { name: "Environment" }));
    await user.click(await screen.findByRole("option", { name: /Staging/ }));
    expect(onValueChange).toHaveBeenCalledWith("staging");
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Environment" })).toHaveTextContent("Staging"));
  });

  it("adds a search field over 7 options", async () => {
    const user = userEvent.setup();
    render(<Select aria-label="Model" options={many} />);
    await user.click(screen.getByRole("combobox", { name: "Model" }));
    expect(await screen.findByPlaceholderText("Search")).toBeInTheDocument();
    expect(screen.getByText("Provider A")).toBeInTheDocument();
  });

  it('an option whose value is "" shows its own label, not the placeholder', async () => {
    const user = userEvent.setup();
    const onValueChange = vi.fn();
    const plans: SelectOption[] = [
      { value: "", label: "Any plan" },
      { value: "team", label: "Team" },
    ];
    const r = render(<Select aria-label="Plan" options={plans} value="" placeholder="Choose a plan" onValueChange={onValueChange} />);
    const trigger = screen.getByRole("combobox", { name: "Plan" });
    expect(trigger).toHaveTextContent("Any plan");
    expect(trigger).not.toHaveTextContent("Choose a plan");
    r.unmount();
    // Nothing chosen still shows the placeholder, and choosing "" reports "".
    render(<Select aria-label="Plan" options={plans} placeholder="Choose a plan" onValueChange={onValueChange} />);
    const t2 = screen.getByRole("combobox", { name: "Plan" });
    expect(t2).toHaveTextContent("Choose a plan");
    await user.click(t2);
    await user.click(await screen.findByRole("option", { name: "Any plan" }));
    await waitFor(() => expect(onValueChange).toHaveBeenCalledWith(""));
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Plan" })).toHaveTextContent("Any plan"));
  });
});
