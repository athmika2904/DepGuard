
import React, { useContext, useMemo, useState } from "react";
import { Search, ShieldAlert, Filter, FileText, AlertTriangle, ShieldCheck, GitBranch } from "lucide-react";
import { ScanResultContext } from "../App";
import type { Vulnerability, RiskLevel } from "../types";
import EmptyState from "../components/EmptyState";

interface Finding extends Vulnerability {
  installation_path: string;
}

const riskColor: Record<RiskLevel, string> = {
  critical: "border-rose-400/20 bg-rose-400/10 text-rose-300",
  high: "border-orange-400/20 bg-orange-400/10 text-orange-300",
  medium: "border-amber-400/20 bg-amber-400/10 text-amber-300",
  low: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",
  unknown: "border-slate-400/20 bg-slate-400/10 text-slate-300",
};

// These are advisory text indicators, not proof of exploitability.
const impactRules: { label: string; pattern: RegExp; consequence: string }[] = [
  { label: "Code execution", pattern: /remote code execution|arbitrary code execution|execute arbitrary (?:code|commands?)|command injection/i, consequence: "May allow attacker-controlled code or commands to run with the affected process permissions." },
  { label: "Cross-site scripting (XSS)", pattern: /cross.site scripting|\bXSS\b/i, consequence: "May allow malicious scripts to execute in a user's browser, potentially exposing accessible data or enabling unauthorized actions." },
  { label: "Denial of service", pattern: /denial.of.service|\bReDoS\b|regular expression denial|resource exhaustion/i, consequence: "May consume excessive resources or interrupt availability of the affected application." },
  { label: "Prototype pollution", pattern: /prototype pollution/i, consequence: "May modify inherited JavaScript object properties and alter application behavior; downstream effects depend on the application." },
  { label: "Path traversal", pattern: /(?:path|directory) traversal|arbitrary file (?:read|write)/i, consequence: "May permit unintended access to or modification of files, depending on the affected operation and process permissions." },
  { label: "Information disclosure", pattern: /information disclosure|information leak|sensitive (?:information|data) (?:disclosure|exposure|leak)|credential leak/i, consequence: "May expose information that should remain private, subject to the affected code and configuration." },
  { label: "Authentication or authorization bypass", pattern: /(?:authentication|authorization|access control) bypass|privilege escalation|improper access control/i, consequence: "May enable access or actions beyond intended permissions." },
  { label: "Server-side request forgery (SSRF)", pattern: /server.side request forgery|\bSSRF\b/i, consequence: "May cause a server to make unintended requests, potentially reaching internal services." },
  { label: "SQL injection", pattern: /SQL injection/i, consequence: "May allow unintended database queries, with effects depending on database permissions." },
  { label: "Cross-site request forgery (CSRF)", pattern: /cross.site request forgery|\bCSRF\b/i, consequence: "May cause a user's browser to perform unintended authenticated actions." },
];

function advisoryImpacts(item: Vulnerability) {
  const text = [item.summary, item.details].filter(Boolean).join(" ");
  return impactRules.filter(rule => rule.pattern.test(text));
}

const Vulnerabilities: React.FC = () => {
  const { result } = useContext(ScanResultContext);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");

  const findings = useMemo<Finding[]>(() => {
    if (!result) return [];
    return Object.entries(result.vulnerabilities).flatMap(([path, items]) =>
      items.map((item) => ({ ...item, installation_path: path }))
    );
  }, [result]);

  const filtered = findings.filter((item) => {
    const text = [
      item.id, item.package_name, item.installed_version,
      item.summary, item.details, item.lockfile_path, item.installation_path,
      ...advisoryImpacts(item).map(impact => impact.label), ...(item.aliases ?? []),
    ].filter(Boolean).join(" ").toLowerCase();

    return text.includes(search.toLowerCase()) &&
      (filter === "all" || (item.risk_level ?? "unknown") === filter);
  });

  if (!result) {
    return (
      <EmptyState
        title="No scan results"
        description="Run a dependency scan before viewing vulnerabilities."
      />
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <p className="eyebrow">Security findings</p>
        <h1 className="page-title mt-2">Vulnerabilities</h1>
        <p className="page-subtitle">
          {findings.length} finding(s) returned by the latest scan.
        </p>
      </div>

      <div className="panel flex flex-col gap-3 p-4 md:flex-row">
        <div className="relative flex-1">
          <Search size={17} className="absolute left-3 top-3.5 text-slate-500" />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search package, advisory, security impact or path..."
            className="input-dark pl-10"
          />
        </div>

        <div className="relative md:w-52">
          <Filter size={15} className="pointer-events-none absolute left-3 top-3.5 text-slate-500" />
          <select
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            className="input-dark appearance-none pl-9"
          >
            <option value="all">All risk levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="unknown">Unknown</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {(["critical", "high", "medium", "low", "unknown"] as RiskLevel[]).map((level) => (
          <button
            key={level}
            onClick={() => setFilter(filter === level ? "all" : level)}
            className={`rounded-xl border p-3 text-left transition ${
              filter === level ? riskColor[level] : "border-white/[0.07] bg-[#111a2c] text-slate-400"
            }`}
          >
            <p className="text-xs capitalize">{level}</p>
            <p className="mt-1 text-xl font-bold text-white">
              {result.risk_summary[level] ?? 0}
            </p>
          </button>
        ))}
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No matching vulnerabilities"
          description="Try a different search term or risk-level filter."
        />
      ) : (
        <div className="space-y-3">
          {filtered.map((item, index) => {
            const level = item.risk_level ?? "unknown";
            const impacts = advisoryImpacts(item);
            const scopes = item.dependency_scopes ?? [];
            const contextReasons = item.contextual_risk_reasons?.length ? item.contextual_risk_reasons : item.context_reasons ?? [];

            return (
              <article
                key={`${item.id}-${item.installation_path}-${index}`}
                className="panel panel-hover p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-violet-300">{item.id}</span>
                      <span className={`rounded-full border px-3 py-1 text-[11px] font-bold capitalize ${riskColor[level]}`}>
                        {level}
                      </span>
                    </div>
                    <h2 className="mt-3 text-lg font-bold text-white">
                      {item.package_name}
                      <span className="ml-2 text-sm font-normal text-slate-500">
                        @{item.installed_version}
                      </span>
                    </h2>
                    <p className="mt-2 text-sm leading-6 text-slate-400">
                      {item.summary || "No advisory summary supplied."}
                    </p>
                  </div>
                  <ShieldAlert className="shrink-0 text-slate-500" size={21} />
                </div>

                {item.lockfile_path && (
                  <p className="mt-3 break-all rounded-lg bg-cyan-400/[0.06] px-3 py-2 text-xs text-cyan-300">
                    Source project: {item.lockfile_path}
                  </p>
                )}

                <div className="mt-5 grid gap-3 lg:grid-cols-2">
                  <section className="min-w-0 rounded-xl border border-violet-400/20 bg-violet-400/[0.04] p-4">
                    <h3 className="flex items-center gap-2 font-semibold text-violet-300">
                      <FileText size={18} /> Why is it vulnerable?
                    </h3>
                    <p className="mt-2 text-xs text-slate-400">Source: OSV security advisory · {item.id}</p>
                    <div className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words text-sm leading-6 text-slate-200">
                      {item.details || item.summary || "The advisory does not provide a technical description. Consult its official references for the cause."}
                    </div>
                  </section>
                  <section className="min-w-0 rounded-xl border border-rose-400/20 bg-rose-400/[0.04] p-4">
                    <h3 className="flex items-center gap-2 font-semibold text-rose-300">
                      <AlertTriangle size={18} /> What risk could it cause?
                    </h3>
                    {impacts.length ? (
                      <div className="mt-3 space-y-3">
                        {impacts.map(impact => (
                          <div key={impact.label} className="rounded-lg bg-slate-950/40 p-3">
                            <p className="text-sm font-semibold text-rose-200">{impact.label}</p>
                            <p className="mt-1 text-sm leading-6 text-slate-300">{impact.consequence}</p>
                          </div>
                        ))}
                        <p className="text-xs leading-5 text-slate-400">Potential impact categories inferred from advisory wording, not independently confirmed. Read the advisory for exceptions, affected configurations and prerequisites.</p>
                      </div>
                    ) : (
                      <p className="mt-3 text-sm leading-6 text-slate-300">No supported impact category could be identified automatically. Read the advisory description and references to determine the specific consequences. Severity alone does not establish the type of impact.</p>
                    )}
                    <p className="mt-3 border-t border-white/10 pt-3 text-xs leading-5 text-slate-400">A vulnerable installed version does not prove that the affected code is reachable or exploitable in your application.</p>
                  </section>
                </div>

                <section className="mt-3 rounded-xl border border-cyan-400/15 bg-cyan-400/[0.035] p-4">
                  <h3 className="flex items-center gap-2 font-semibold text-cyan-300"><GitBranch size={18} /> Risk in your project</h3>
                  <div className="mt-3 flex flex-wrap gap-2 text-xs text-slate-200">
                    <span className="rounded-lg bg-slate-950/50 px-3 py-2">{item.direct === true ? "Direct dependency" : item.direct === false ? "Transitive dependency" : "Dependency type unknown"}</span>
                    <span className="rounded-lg bg-slate-950/50 px-3 py-2">Scope: {scopes.join(", ") || "Unknown"}</span>
                    <span className="rounded-lg bg-slate-950/50 px-3 py-2">Depth: {item.dependency_depth ?? "Unknown"}</span>
                    <span className="rounded-lg bg-slate-950/50 px-3 py-2">Contextual priority: {item.contextual_risk_level ?? "Unknown"}{item.contextual_risk_score != null ? ` (${item.contextual_risk_score}/100)` : ""}</span>
                  </div>
                  {contextReasons.length > 0 && <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">{contextReasons.map((reason, i) => <li key={i}>{reason}</li>)}</ul>}
                </section>

                <div className="mt-5 grid gap-3 border-t border-white/[0.06] pt-4 sm:grid-cols-3">
                  <div>
                    <p className="eyebrow">CVSS</p>
                    <p className="mt-1 text-sm font-semibold text-white">
                      {item.cvss_score != null ? `${item.cvss_score.toFixed(1)} / 10` : "Unavailable"}
                    </p>
                  </div>
                  <div>
                    <p className="eyebrow">DepGuard risk score</p>
                    <p className="mt-1 text-sm font-semibold text-white">
                      {item.risk_score != null ? `${item.risk_score}/100` : "Unknown"}
                    </p>
                  </div>
                  <div>
                    <p className="eyebrow">Recommended fix</p>
                    <p className="mt-1 text-sm font-semibold text-emerald-300">
                      {item.recommended_fixed_versions?.join(", ") || "Not available"}
                    </p>
                  </div>
                </div>

                <section className="mt-4 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.04] p-4">
                  <h3 className="flex items-center gap-2 font-semibold text-emerald-300"><ShieldCheck size={18} /> How to fix it</h3>
                  <p className="mt-2 text-sm leading-6 text-slate-300">{item.direct === true ? "Review a compatible upgrade of this direct dependency." : item.direct === false ? "Review the direct dependencies that introduce this package; upgrade the parent or evaluate a compatible override." : "Identify the introducing dependency before choosing an upgrade."} {item.recommended_fixed_versions?.length ? `Candidate fixed versions: ${item.recommended_fixed_versions.join(", ")}.` : "No recommended fixed version is supplied; check the advisory for patches or mitigations."} Validate compatibility, run tests and rescan the project before deploying.</p>
                </section>

                <details className="mt-4 rounded-xl border border-violet-400/20 bg-violet-400/[0.04] p-4">
                  <summary className="cursor-pointer font-semibold text-violet-300">View full advisory & dependency paths</summary>
                  <div className="mt-4 space-y-3 text-sm text-slate-300">
                    <p>Aliases: {item.aliases?.join(", ") || "None supplied"}</p>
                    <p>CVSS severity: {item.cvss_severity ?? "Unknown"} · Contextual priority: {item.contextual_risk_level ?? "Unknown"}</p>
                    <p>Reported fixed versions: {item.fixed_versions?.join(", ") || "None supplied"}</p>
                    <p>Recommended action: {item.direct ? "Review direct dependency upgrade and test compatibility." : "Review the introducing direct dependencies and test a parent upgrade or validated override."}</p>
                    <p>Observed paths: {item.dependency_path_count ?? item.dependency_paths?.length ?? 0}{item.dependency_paths_truncated ? "+ (truncated)" : ""}</p>
                    <div className="max-h-64 overflow-auto space-y-2">{item.dependency_paths?.map((path,i) => <p key={i} className="break-all rounded bg-slate-950/50 p-2 font-mono text-xs">{path.join(" → ")}</p>)}</div>
                    {item.references?.filter(url => /^https?:\/\//i.test(url)).map(url => <a key={url} href={url} target="_blank" rel="noreferrer" className="block break-all text-cyan-300 underline">{url}</a>)}
                  </div>
                </details>
                <div className="mt-4 rounded-xl bg-white/[0.035] p-3">
                  <p className="eyebrow">Dependency path</p>
                  <p className="mt-2 break-words text-xs leading-5 text-slate-400">
                    {item.dependency_paths?.[0]?.join(" → ") ?? item.installation_path}
                  </p>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {result.status === "partial" && (
        <p className="rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4 text-sm text-amber-200">
          This scan is partial. Some OSV lookups failed, so findings may be incomplete.
        </p>
      )}
    </div>
  );
};

export default Vulnerabilities;








