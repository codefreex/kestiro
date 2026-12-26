import * as React from "react";
import { Route, Routes } from "react-router";
import { LoadingState } from "@kestiro/ui";
import FindingDetail from "./FindingDetail";
import TriageView from "./triage/TriageView";

/** The code map (features/codemap) loads its own code, and three.js only when the 3D view shows. */
const CodeMapPage = React.lazy(() => import("../codemap/CodeMapPage"));

/** Route module for /findings/*: the triage view (list and split detail), the map, and one finding at /findings/:id. */
export default function FindingsPage() {
  return (
    <Routes>
      <Route index element={<TriageView />} />
      <Route
        path="map"
        element={
          <React.Suspense fallback={<LoadingState loading label="Loading the code map" variant="skeleton" />}>
            <CodeMapPage />
          </React.Suspense>
        }
      />
      <Route path=":id" element={<FindingDetail />} />
    </Routes>
  );
}
