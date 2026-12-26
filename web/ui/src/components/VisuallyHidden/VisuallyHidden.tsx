import * as React from "react";

/** Text for screen readers only. */
export function VisuallyHidden({ children, ...rest }: React.HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      {...rest}
      style={{
        position: "absolute",
        width: 1,
        height: 1,
        padding: 0,
        margin: -1,
        overflow: "hidden",
        clip: "rect(0 0 0 0)",
        whiteSpace: "nowrap",
        border: 0,
        ...rest.style,
      }}
    >
      {children}
    </span>
  );
}
