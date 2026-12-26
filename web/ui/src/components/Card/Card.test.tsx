import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Card, CardFooter, CardHeader } from "./Card";
import { Button } from "../Button/Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Card", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <Card as="section" aria-label="Webhook signatures">
        <CardHeader title="Webhook signatures" description="payments-api · main" actions={<Button size="sm">View</Button>} />
        <CardFooter>
          <Button variant="primary">Open fix PR</Button>
        </CardFooter>
      </Card>
    ));
  });

  it("uses the amber border when a person must decide", () => {
    render(<Card attention data-testid="c" />);
    expect(screen.getByTestId("c").className).toContain("border-medium-border");
  });
});
