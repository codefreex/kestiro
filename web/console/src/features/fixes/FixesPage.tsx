import { Route, Routes } from "react-router";
import FixDetail from "./FixDetail";
import FixesList from "./FixesList";

/** Route module for /fixes/*: the list, and one fix at /fixes/:id with its candidates. */
export default function FixesPage() {
  return (
    <Routes>
      <Route index element={<FixesList />} />
      <Route path=":id" element={<FixDetail />} />
    </Routes>
  );
}
