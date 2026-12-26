import { Route, Routes } from "react-router";
import { QueryState } from "../../components/States";
import { useDisclosure, type DisclosureOverview } from "./api";
import { Limits } from "./Limits";
import { Overview } from "./Overview";
import { ProgrammePage, Programmes } from "./Programmes";
import { Publishing } from "./Publishing";
import { ReportPage } from "./ReportPage";
import { Research } from "./Research";
import { Review } from "./Review";
import { Tracker } from "./Tracker";

/** Route module for /disclosure/*. */
export default function DisclosurePage() {
  return (
    <Routes>
      <Route index element={<With>{(d) => <Overview data={d} />}</With>} />
      <Route path="review" element={<With>{(d) => (d.on ? <Review overview={d} /> : <Overview data={d} />)}</With>} />
      <Route path="research" element={<With>{(d) => (d.on ? <Research overview={d} /> : <Overview data={d} />)}</With>} />
      <Route path="programmes" element={<With>{(d) => (d.on ? <Programmes overview={d} /> : <Overview data={d} />)}</With>} />
      <Route path="programmes/:id" element={<ProgrammePage />} />
      <Route path="tracker" element={<With>{(d) => <Tracker overview={d} />}</With>} />
      <Route path="limits" element={<With>{(d) => <Limits overview={d} />}</With>} />
      <Route path="publishing" element={<With>{(d) => <Publishing overview={d} />}</With>} />
      <Route path="reports/:id" element={<ReportPage />} />
      <Route path="*" element={<With>{(d) => <Overview data={d} />}</With>} />
    </Routes>
  );
}

function With({ children }: { children: (d: DisclosureOverview) => React.ReactNode }) {
  const q = useDisclosure();
  return (
    <QueryState query={q} what="Disclosure" loadingLabel="Loading Disclosure" errorTitle="Could not load Disclosure">
      {children}
    </QueryState>
  );
}
