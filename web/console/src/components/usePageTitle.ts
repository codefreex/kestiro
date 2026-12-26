import * as React from "react";

/** Sets document.title to "<page> · Kestiro". */
export function usePageTitle(title: string) {
  React.useEffect(() => {
    const prev = document.title;
    document.title = title ? `${title} · Kestiro` : "Kestiro";
    return () => {
      document.title = prev;
    };
  }, [title]);
}
