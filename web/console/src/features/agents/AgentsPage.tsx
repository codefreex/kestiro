import { NavLink, Route, Routes } from "react-router";
import { PageHeader, cn } from "@kestiro/ui";
import { routeById } from "../../app/routeMeta";
import { usePageTitle } from "../../components/usePageTitle";
import { AgentDetail } from "./AgentDetail";
import { AgentList } from "./AgentList";
import { PolicyEditor, PolicyList } from "./Policies";
import { SessionDetail, SessionList } from "./Sessions";

/**
 * /agents/*: the agents Guard watches (inventory, mode, per-agent stop), their sessions with every
 * recorded call, and the policies (YAML editor, lint, sign).
 */
export default function AgentsPage() {
  return (
    <Routes>
      <Route index element={<Section tab="agents" />} />
      <Route path="sessions" element={<Section tab="sessions" />} />
      <Route path="sessions/:id" element={<SessionDetail />} />
      <Route path="policies" element={<Section tab="policies" />} />
      <Route path="policies/:id" element={<PolicyEditor />} />
      <Route path=":id" element={<AgentDetail />} />
    </Routes>
  );
}

const sections = [
  { id: "agents", label: "Agents", to: "/agents" },
  { id: "sessions", label: "Sessions", to: "/agents/sessions" },
  { id: "policies", label: "Policies", to: "/agents/policies" },
] as const;

type SectionId = (typeof sections)[number]["id"];

/** Links between the three lists. Real links (not tabs), so each list has its own URL. */
export function SectionNav({ current }: { current: SectionId }) {
  return (
    <nav aria-label="Agents sections" className="border-b border-border-1">
      <ul className="-mb-px flex gap-1 overflow-x-auto">
        {sections.map((s) => (
          <li key={s.id}>
            <NavLink
              to={s.to}
              end
              aria-current={s.id === current ? "page" : undefined}
              className={cn(
                "inline-flex h-9 items-center border-b-2 px-3 text-body-sm font-medium whitespace-nowrap no-underline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus",
                s.id === current ? "border-primary text-text" : "border-transparent text-text-2 hover:text-text",
              )}
            >
              {s.label}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

function Section({ tab }: { tab: SectionId }) {
  const meta = routeById("agents");
  usePageTitle(tab === "agents" ? meta.title : tab === "sessions" ? "Agent sessions" : "Guard policies");
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={meta.title} description={meta.description}>
        <SectionNav current={tab} />
      </PageHeader>
      {tab === "agents" ? <AgentList /> : tab === "sessions" ? <SessionList /> : <PolicyList />}
    </div>
  );
}
