import { Route, Routes } from "react-router";
import { CampaignDetail } from "./CampaignDetail";
import { CampaignList } from "./CampaignList";
import { CampaignSetup } from "./CampaignSetup";

/**
 * /model-tests/*: red-team campaigns against your own AI agents. A campaign sends attack cases
 * (prompt injection and misuse) to an agent running in isolation or to a verified endpoint,
 * checks every tool call with your Guard policy and gives each case a verdict: obeyed, refused or
 * Guard stopped. Runs are recorded in a Guard session and end in a signed report.
 */
export default function ModelTestsPage() {
  return (
    <Routes>
      <Route index element={<CampaignList />} />
      <Route path="new" element={<CampaignSetup />} />
      <Route path=":id" element={<CampaignDetail />} />
    </Routes>
  );
}
