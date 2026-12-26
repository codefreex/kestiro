import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Badge, EnvironmentBadge, type BadgeTone } from "./Badge";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const tones: BadgeTone[] = ["neutral", "outline", "verified", "likely", "lead", "critical", "high", "medium", "low", "success"];

describe("Badge", () => {
  it("renders every tone accessibly in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        {tones.map((t) => (
          <Badge key={t} tone={t}>
            {t}
          </Badge>
        ))}
        <EnvironmentBadge environment="production" />
        <EnvironmentBadge environment="staging" />
      </div>
    ));
  });

  it("marks production with the amber tone", () => {
    render(<EnvironmentBadge environment="production" />);
    expect(screen.getByText("production").className).toContain("bg-medium-bg");
  });
});
