import { Route, Routes } from "react-router";
import { NewThread } from "./NewThread";
import { ThreadList } from "./ThreadList";
import { ThreadView } from "./thread/ThreadView";

/** Threads: conversations with Kestiro about security jobs, run step by step with approvals. */
export default function ThreadsPage() {
  return (
    <Routes>
      <Route index element={<ThreadList />} />
      <Route path="new" element={<NewThread />} />
      <Route path=":id" element={<ThreadView />} />
    </Routes>
  );
}
