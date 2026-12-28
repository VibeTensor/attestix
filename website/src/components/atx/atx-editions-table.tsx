import { Check, X } from "lucide-react";

// The one editions comparison on the site. /pricing renders it and /platform
// links to it, so status words and rows stay in a single place.
type Cell = boolean | string;

const EDITIONS = ["Open source", "Attestix Pro", "Attestix Cloud"] as const;

const COMPARE: { row: string; cells: [Cell, Cell, Cell] }[] = [
  { row: "Status", cells: ["Available, pre-1.0", "Early access, by invitation", "In development, not on sale"] },
  { row: "License", cells: ["Apache 2.0", "Commercial", "Commercial"] },
  { row: "Agent identity, credentials, delegation", cells: [true, true, "Built in source"] },
  { row: "Hash-chained, signed audit trail", cells: [true, true, "Built in source"] },
  { row: "EU AI Act evidence records and export bundle", cells: [true, true, "Built in source"] },
  { row: "Framework integrations, MCP server, CLI, Python API", cells: [true, true, "Planned"] },
  { row: "Verify evidence offline", cells: [true, true, true] },
  { row: "Instrumented coding-agent capture", cells: [false, true, "Planned"] },
  { row: "Policy enforcement that blocks and records", cells: [false, true, "Planned"] },
  { row: "Setup help and support", cells: [false, true, "Planned"] },
  { row: "Hosted dashboard, workspaces and roles", cells: [false, false, "Built in source"] },
  { row: "Hosted storage and per-tenant signing keys in a KMS", cells: [false, false, "Planned"] },
  { row: "Independent witnessing (RFC 3161, transparency log)", cells: [false, false, "Planned"] },
  { row: "Retention options", cells: [false, false, "Planned"] },
];

function CellMark({ v }: { v: Cell }) {
  if (v === true)
    return (
      <>
        <Check aria-hidden className="mx-auto h-4 w-4 text-atx-ok" />
        <span className="sr-only">Yes</span>
      </>
    );
  if (v === false)
    return (
      <>
        <X aria-hidden className="mx-auto h-4 w-4 text-atx-ink-dim" />
        <span className="sr-only">No</span>
      </>
    );
  return <span className="text-[13px] text-atx-ink-mid">{v}</span>;
}

export function AtxEditionsTable() {
  return (
    <div className="relative overflow-x-auto rounded-2xl border border-atx-line">
      <table className="w-full min-w-[640px] border-collapse text-left text-[14px]">
        <caption className="sr-only">What each Attestix edition includes</caption>
        <thead>
          <tr className="bg-atx-panel/60">
            <th scope="col" className="px-5 py-4 font-medium text-atx-ink-mid">
              Feature
            </th>
            {EDITIONS.map((e) => (
              <th key={e} scope="col" className="px-5 py-4 text-center font-semibold text-atx-ink">
                {e}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {COMPARE.map((r) => (
            <tr key={r.row} className="border-t border-atx-line-soft">
              <th scope="row" className="px-5 py-3.5 font-normal text-atx-ink-mid">
                {r.row}
              </th>
              {r.cells.map((c, i) => (
                <td key={`${r.row}-${i}`} className="px-5 py-3.5 text-center">
                  <CellMark v={c} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
