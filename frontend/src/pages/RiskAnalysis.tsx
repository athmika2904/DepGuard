import React, { useContext } from "react";

import {
  ShieldAlert,
  Info,
  GitBranch,
  Layers3,
  Route,
  TrendingUp,
  Download,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Network,
  AlertTriangle,
} from "lucide-react";

import { ScanResultContext } from "../App";

import EmptyState from "../components/EmptyState";

import type {
  RiskLevel,
  Vulnerability,
} from "../types";


const riskColors: Record<RiskLevel, string> = {
  critical:
    "border-rose-400/20 bg-rose-400/10 text-rose-300",

  high:
    "border-orange-400/20 bg-orange-400/10 text-orange-300",

  medium:
    "border-amber-400/20 bg-amber-400/10 text-amber-300",

  low:
    "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",

  unknown:
    "border-slate-400/20 bg-slate-400/10 text-slate-300",
};


const formatScore = (
  score: number | null | undefined,
) =>
  score == null
    ? "N/A"
    : `${score.toFixed(1)}/100`;


const formatScope = (
  scopes?: string[],
) =>
  scopes?.length
    ? scopes.join(", ")
    : "Unknown";


const rankMap = (
  findings: Array<{
    key: string;
    item: Vulnerability;
  }>,

  score: (
    item: Vulnerability,
  ) => number | null | undefined,
) => {

  const sorted = [...findings].sort(
    (a, b) => {

      const left = score(a.item);
      const right = score(b.item);

      if (left == null && right == null) {
        return 0;
      }

      if (left == null) {
        return 1;
      }

      if (right == null) {
        return -1;
      }

      return right - left;
    },
  );

  return new Map(
    sorted.map(
      (entry, index) =>
        [entry.key, index + 1] as const,
    ),
  );
};


const downloadCsv = (
  rows: string[][],
) => {

  const csv = rows
    .map((row) =>
      row
        .map(
          (cell) =>
            `"${String(cell ?? "").replace(/"/g, '""')}"`,
        )
        .join(","),
    )
    .join("\r\n");

  const blob = new Blob(
    [csv],
    {
      type: "text/csv;charset=utf-8;",
    },
  );

  const url = URL.createObjectURL(blob);

  const anchor = document.createElement("a");

  anchor.href = url;

  anchor.download = "depguard-risk-comparison.csv";

  document.body.appendChild(anchor);

  anchor.click();

  anchor.remove();

  URL.revokeObjectURL(url);
};


const MetricCard = ({
  label,
  value,
  helper,
  icon,
}: {
  label: string;
  value: string | number;
  helper: string;
  icon: React.ReactNode;
}) => (

  <div className="panel p-4">

    <div className="flex items-center justify-between">

      <p className="text-xs font-medium text-slate-400">
        {label}
      </p>

      <span className="rounded-lg border border-white/[0.07] bg-white/[0.04] p-2 text-violet-300">
        {icon}
      </span>

    </div>

    <p className="mt-4 text-2xl font-bold tracking-tight text-white">
      {value}
    </p>

    <p className="mt-1 text-xs text-slate-500">
      {helper}
    </p>

  </div>
);


const WeightBar = ({
  label,
  weight,
  color,
}: {
  label: string;
  weight: number;
  color: string;
}) => (

  <div>

    <div className="mb-2 flex justify-between gap-3 text-sm">

      <span className="text-slate-300">
        {label}
      </span>

      <span className="font-semibold tabular-nums text-white">
        {weight}%
      </span>

    </div>

    <div className="h-2 overflow-hidden rounded-full bg-white/[0.06]">

      <div
        className="h-full rounded-full"
        style={{
          width: `${weight}%`,
          backgroundColor: color,
        }}
      />

    </div>

  </div>
);


const RiskAnalysis: React.FC = () => {

  const { result } = useContext(
    ScanResultContext,
  );


  // -------------------------------------------------------
  // No scan available
  // -------------------------------------------------------

  if (!result) {

    return (
      <EmptyState
        title="No risk analysis available"
        description="Run a fresh dependency scan to calculate baseline and contextual risk scores."
      />
    );
  }


  // -------------------------------------------------------
  // Prepare findings
  // -------------------------------------------------------

  const findings: Vulnerability[] =
    Object.values(result.vulnerabilities).flat();


  const keyedFindings = findings.map(
    (item, index) => ({
      key: `${item.id}-${item.package_name}-${item.installed_version}-${index}`,
      item,
    }),
  );


  // -------------------------------------------------------
  // Calculate ranks
  // -------------------------------------------------------

  const baselineRanks = rankMap(
    keyedFindings,
    (item) => item.risk_score,
  );


  const contextualRanks = rankMap(
    keyedFindings,
    (item) => item.contextual_risk_score,
  );


  const cvssRanks = rankMap(
    keyedFindings,
    (item) =>
      item.cvss_score == null
        ? null
        : item.cvss_score * 10,
  );


  const contextualSorted = [...keyedFindings].sort(
    (a, b) => {

      const left = a.item.contextual_risk_score;
      const right = b.item.contextual_risk_score;

      if (left == null && right == null) {
        return 0;
      }

      if (left == null) {
        return 1;
      }

      if (right == null) {
        return -1;
      }

      return right - left;
    },
  );


  // -------------------------------------------------------
  // Calculate contextual metrics
  // -------------------------------------------------------

  const contextualCoverage = findings.filter(
    (item) =>
      item.contextual_risk_score != null,
  ).length;


  const productionFindings = findings.filter(
    (item) =>
      item.dependency_scopes?.includes("prod"),
  ).length;


  const multiPathFindings = findings.filter(
    (item) =>
      (item.dependency_path_count ?? 0) > 1,
  ).length;


  // -------------------------------------------------------
  // Top-five ranking overlap
  // -------------------------------------------------------

  const baselineTopFive = new Set(
    [...keyedFindings]
      .sort(
        (a, b) =>
          (b.item.risk_score ?? -1)
          - (a.item.risk_score ?? -1),
      )
      .slice(0, 5)
      .map((entry) => entry.key),
  );


  const contextualTopFive =
    contextualSorted.slice(0, 5);


  const topFiveOverlap =
    contextualTopFive.filter(
      (entry) =>
        baselineTopFive.has(entry.key),
    ).length;


  // -------------------------------------------------------
  // Remediation leverage data from API
  // -------------------------------------------------------

  const leverage =
    result.remediation_leverage;


  const candidates =
    leverage?.candidates ?? [];


  // -------------------------------------------------------
  // Export CSV
  // -------------------------------------------------------

  const exportComparison = () => {

    const rows = [

      [
        "Advisory",
        "Package",
        "Installed version",
        "CVSS / 10",
        "Baseline score / 100",
        "Baseline rank",
        "Contextual score / 100",
        "Contextual rank",
        "Rank movement",
        "Scope",
        "Direct dependency",
        "Depth",
        "Observed paths",
      ],

      ...keyedFindings.map(
        ({ key, item }) => {

          const oldRank =
            baselineRanks.get(key);

          const newRank =
            contextualRanks.get(key);

          const movement =
            oldRank != null && newRank != null
              ? oldRank - newRank
              : "";

          return [

            item.id,

            item.package_name,

            item.installed_version,

            item.cvss_score ?? "",

            item.risk_score ?? "",

            oldRank ?? "",

            item.contextual_risk_score ?? "",

            newRank ?? "",

            movement,

            formatScope(
              item.dependency_scopes,
            ),

            item.direct == null
              ? "Unknown"
              : item.direct
                ? "Direct"
                : "Transitive",

            item.dependency_depth ?? "",

            item.dependency_path_count ?? "",

          ].map(String);
        },
      ),
    ];

    downloadCsv(rows);
  };


  // -------------------------------------------------------
  // UI
  // -------------------------------------------------------

  return (

    <div className="space-y-7">

      {/* PAGE HEADER */}

      <header className="flex flex-wrap items-end justify-between gap-4">

        <div>

          <p className="eyebrow">
            Explainable security scoring
          </p>

          <h1 className="page-title mt-2">
            Risk intelligence
          </h1>

          <p className="page-subtitle">
            Compare the existing baseline with DepGuard's
            experimental dependency-context model.
          </p>

        </div>


        <button
          type="button"
          onClick={exportComparison}
          disabled={findings.length === 0}
          className="button-secondary disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Download size={16} />
          Export comparison CSV
        </button>

      </header>


      {/* METRIC CARDS */}

      <section className="grid grid-cols-2 gap-3 xl:grid-cols-4">

        <MetricCard
          label="Vulnerability findings"
          value={findings.length}
          helper="Advisory records in this scan"
          icon={<ShieldAlert size={17} />}
        />

        <MetricCard
          label="Production exposure"
          value={productionFindings}
          helper="Findings with a production path"
          icon={<Layers3 size={17} />}
        />

        <MetricCard
          label="Multiple dependency paths"
          value={multiPathFindings}
          helper="Findings reachable through 2+ paths"
          icon={<GitBranch size={17} />}
        />

        <MetricCard
          label="Context score coverage"
          value={`${contextualCoverage}/${findings.length}`}
          helper="Findings with a contextual score"
          icon={<TrendingUp size={17} />}
        />

      </section>


      {/* SCORING MODELS */}

      <section className="panel p-5 md:p-6">

        <div className="flex items-center gap-3">

          <div className="rounded-xl border border-violet-400/15 bg-violet-400/10 p-3 text-violet-300">
            <ShieldAlert size={21} />
          </div>

          <div>

            <p className="eyebrow">
              Two-model evaluation
            </p>

            <h2 className="mt-1 text-lg font-bold text-white">
              How DepGuard prioritizes risk
            </h2>

          </div>

        </div>


        <div className="mt-6 grid gap-6 lg:grid-cols-2">

          {/* BASELINE MODEL */}

          <div className="rounded-xl border border-white/[0.07] bg-white/[0.025] p-5">

            <div className="flex items-center justify-between gap-3">

              <h3 className="font-semibold text-white">
                Existing baseline
              </h3>

              <span className="rounded-full border border-slate-500/20 bg-slate-500/10 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-300">
                Current model
              </span>

            </div>

            <p className="mt-2 text-xs leading-6 text-slate-400">
              Uses advisory severity, whether the dependency
              is direct, and whether a fix is available.
            </p>

            <div className="mt-5 space-y-4">

              <WeightBar
                label="CVSS severity"
                weight={70}
                color="#8b7cff"
              />

              <WeightBar
                label="Dependency directness"
                weight={20}
                color="#38bdf8"
              />

              <WeightBar
                label="Remediation availability"
                weight={10}
                color="#34d399"
              />

            </div>

          </div>


          {/* CONTEXTUAL MODEL */}

          <div className="rounded-xl border border-violet-400/15 bg-violet-400/[0.035] p-5">

            <div className="flex items-center justify-between gap-3">

              <h3 className="font-semibold text-white">
                Context-aware proposal
              </h3>

              <span className="rounded-full border border-violet-400/20 bg-violet-400/10 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-violet-300">
                Experimental
              </span>

            </div>

            <p className="mt-2 text-xs leading-6 text-slate-400">
              Retains CVSS and remediation information while
              adding installation scope, dependency depth
              and path multiplicity.
            </p>

            <div className="mt-5 space-y-4">

              <WeightBar
                label="CVSS severity"
                weight={60}
                color="#8b7cff"
              />

              <WeightBar
                label="Dependency context"
                weight={30}
                color="#38bdf8"
              />

              <WeightBar
                label="Remediation availability"
                weight={10}
                color="#34d399"
              />

            </div>


            <div className="mt-5 rounded-lg border border-white/[0.07] bg-black/10 p-3">

              <p className="text-xs font-semibold text-slate-300">
                Dependency context breakdown
              </p>

              <div className="mt-3 grid grid-cols-2 gap-2 text-xs">

                {[
                  ["Installation scope", "35%"],
                  ["Directness", "20%"],
                  ["Shortest depth", "20%"],
                  ["Path multiplicity", "25%"],
                ].map(([label, weight]) => (

                  <div
                    key={label}
                    className="flex justify-between gap-2 rounded-md bg-white/[0.035] px-2.5 py-2"
                  >

                    <span className="text-slate-400">
                      {label}
                    </span>

                    <span className="font-semibold text-white">
                      {weight}
                    </span>

                  </div>

                ))}

              </div>

            </div>

          </div>

        </div>


        <div className="mt-5 flex gap-3 rounded-xl border border-sky-400/15 bg-sky-400/[0.05] p-4">

          <Info
            size={18}
            className="mt-0.5 shrink-0 text-sky-300"
          />

          <p className="text-xs leading-6 text-slate-400">
            Both formulas are DepGuard project heuristics,
            not official industry-standard risk formulas.
            Missing factors are omitted and remaining weights
            are normalized. A finding without a supported CVSS
            score remains unknown in the contextual model.
            The proposed weights require empirical evaluation;
            they should not be treated as validated security
            probabilities.
          </p>

        </div>

      </section>


      {/* RANKING COMPARISON */}

      <section className="panel p-5 md:p-6">

        <div className="flex flex-wrap items-start justify-between gap-3">

          <div>

            <p className="eyebrow">
              Ranking evaluation
            </p>

            <h2 className="mt-1 text-lg font-bold text-white">
              How the prioritization changes
            </h2>

            <p className="mt-1 text-xs leading-6 text-slate-400">
              Ranks are calculated within this scan.
              Rank 1 is the highest score in that model.
            </p>

          </div>

          <div className="rounded-lg border border-white/[0.07] bg-white/[0.03] px-3 py-2 text-xs text-slate-300">
            Top-five overlap:{" "}
            <strong className="text-white">
              {Math.min(topFiveOverlap, 5)}/5
            </strong>
          </div>

        </div>


        {findings.length === 0 ? (

          <p className="mt-5 text-sm text-slate-500">
            No findings are available for ranking comparison.
          </p>

        ) : (

          <div className="mt-5 overflow-x-auto">

            <table className="w-full min-w-[760px] text-left text-sm">

              <thead>

                <tr className="border-b border-white/[0.07] text-xs text-slate-500">

                  <th className="px-3 py-3 font-medium">
                    Finding
                  </th>

                  <th className="px-3 py-3 font-medium">
                    CVSS rank
                  </th>

                  <th className="px-3 py-3 font-medium">
                    Baseline
                  </th>

                  <th className="px-3 py-3 font-medium">
                    Contextual
                  </th>

                  <th className="px-3 py-3 font-medium">
                    Rank movement
                  </th>

                </tr>

              </thead>


              <tbody>

                {contextualSorted.map(
                  ({ key, item }) => {

                    const oldRank =
                      baselineRanks.get(key);

                    const newRank =
                      contextualRanks.get(key);

                    const cvssRank =
                      cvssRanks.get(key);

                    const movement =
                      oldRank != null && newRank != null
                        ? oldRank - newRank
                        : 0;

                    return (

                      <tr
                        key={key}
                        className="border-b border-white/[0.045] last:border-0"
                      >

                        <td className="px-3 py-3">

                          <p className="font-semibold text-white">
                            {item.package_name}@{item.installed_version}
                          </p>

                          <p className="mt-1 text-xs text-slate-500">
                            {item.id}
                          </p>

                        </td>

                        <td className="px-3 py-3 tabular-nums text-slate-300">
                          {cvssRank ?? "—"}
                        </td>

                        <td className="px-3 py-3">

                          <p className="font-semibold tabular-nums text-slate-200">
                            {formatScore(item.risk_score)}
                          </p>

                          <p className="text-xs text-slate-500">
                            Rank {oldRank ?? "—"}
                          </p>

                        </td>

                        <td className="px-3 py-3">

                          <p className="font-semibold tabular-nums text-violet-200">
                            {formatScore(item.contextual_risk_score)}
                          </p>

                          <p className="text-xs text-slate-500">
                            Rank {newRank ?? "—"}
                          </p>

                        </td>

                        <td className="px-3 py-3">

                          <span className="inline-flex items-center gap-1 rounded-md bg-white/[0.04] px-2 py-1 text-xs font-semibold text-slate-300">

                            {movement > 0 ? (
                              <ArrowUpRight
                                size={14}
                                className="text-emerald-300"
                              />
                            ) : movement < 0 ? (
                              <ArrowDownRight
                                size={14}
                                className="text-rose-300"
                              />
                            ) : (
                              <Minus
                                size={14}
                                className="text-slate-500"
                              />
                            )}

                            {movement > 0
                              ? `Up ${movement}`
                              : movement < 0
                                ? `Down ${Math.abs(movement)}`
                                : "No change"}

                          </span>

                        </td>

                      </tr>

                    );
                  },
                )}

              </tbody>

            </table>

          </div>

        )}

      </section>


      {/* REMEDIATION LEVERAGE */}

      <section className="panel p-5 md:p-6">

        <div className="flex items-start gap-3">

          <div className="rounded-xl border border-cyan-400/15 bg-cyan-400/10 p-3 text-cyan-300">
            <Network size={20} />
          </div>

          <div>

            <p className="eyebrow">
              Dependency-graph research extension
            </p>

            <h2 className="mt-1 text-lg font-bold text-white">
              Remediation leverage candidates
            </h2>

            <p className="mt-1 max-w-3xl text-xs leading-6 text-slate-400">
              These are direct dependencies immediately below
              the project root on observed paths to vulnerable
              installations. They help identify where a developer
              could investigate dependency updates first.
            </p>

          </div>

        </div>


        {/* LEVERAGE SUMMARY */}

        <div className="mt-5 grid grid-cols-2 gap-3 lg:grid-cols-3">

          <div className="rounded-xl bg-white/[0.035] p-4">

            <p className="text-xs text-slate-500">
              Vulnerable installations
            </p>

            <p className="mt-2 text-2xl font-bold text-white">
              {leverage?.total_vulnerable_installations ?? 0}
            </p>

          </div>


          <div className="rounded-xl bg-white/[0.035] p-4">

            <p className="text-xs text-slate-500">
              Distinct advisories
            </p>

            <p className="mt-2 text-2xl font-bold text-white">
              {leverage?.total_advisories ?? 0}
            </p>

          </div>


          <div className="col-span-2 rounded-xl bg-white/[0.035] p-4 lg:col-span-1">

            <p className="text-xs text-slate-500">
              Observed vulnerable paths
            </p>

            <p className="mt-2 text-2xl font-bold text-white">
              {leverage?.total_observed_vulnerable_paths ?? 0}
            </p>

          </div>

        </div>


        {/* PATH LIMIT WARNING */}

        {leverage?.path_counts_are_lower_bounds && (

          <div className="mt-4 flex gap-2 rounded-lg border border-amber-400/15 bg-amber-400/[0.05] p-3 text-xs leading-5 text-amber-200">

            <AlertTriangle
              size={16}
              className="mt-0.5 shrink-0"
            />

            Some path enumerations reached the configured
            safety limit. Counts shown are lower bounds,
            not necessarily the complete number of paths.

          </div>

        )}


        {/* CANDIDATES */}

        {candidates.length === 0 ? (

          <div className="mt-5 rounded-xl border border-dashed border-white/10 p-5 text-center">

            <p className="text-sm font-medium text-slate-300">
              No leverage candidates available
            </p>

            <p className="mt-1 text-xs text-slate-500">
              A fresh scan with vulnerability paths is required
              to calculate these candidates.
            </p>

          </div>

        ) : (

          <div className="mt-5 space-y-3">

            {candidates.map(
              (candidate, index) => (

                <article
                  key={candidate.node_id}
                  className="rounded-xl border border-white/[0.07] bg-white/[0.025] p-4"
                >

                  <div className="flex flex-wrap items-start justify-between gap-3">

                    <div className="flex min-w-0 items-start gap-3">

                      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-cyan-400/10 text-xs font-bold text-cyan-200">
                        {index + 1}
                      </span>

                      <div className="min-w-0">

                        <p className="break-all font-semibold text-white">
                          {candidate.package_name}@{candidate.installed_version}
                        </p>

                        <p className="mt-1 text-xs text-slate-500">
                          Root dependency entry point ·{" "}
                          {formatScope(candidate.scopes)}
                        </p>

                      </div>

                    </div>


                    <div className="text-right">

                      <p className="text-lg font-bold tabular-nums text-cyan-200">
                        {candidate.coverage_percent}%
                      </p>

                      <p className="text-[10px] uppercase tracking-wider text-slate-500">
                        Observed coverage
                      </p>

                    </div>

                  </div>


                  {/* CANDIDATE METRICS */}

                  <div className="mt-4 grid grid-cols-3 gap-2">

                    <div className="rounded-lg bg-black/10 p-3">

                      <p className="text-[10px] text-slate-500">
                        Vulnerable installs
                      </p>

                      <p className="mt-1 text-lg font-bold text-white">
                        {candidate.affected_vulnerable_installations}
                      </p>

                    </div>


                    <div className="rounded-lg bg-black/10 p-3">

                      <p className="text-[10px] text-slate-500">
                        Advisories
                      </p>

                      <p className="mt-1 text-lg font-bold text-white">
                        {candidate.affected_advisories}
                      </p>

                    </div>


                    <div className="rounded-lg bg-black/10 p-3">

                      <p className="text-[10px] text-slate-500">
                        Observed paths
                      </p>

                      <p className="mt-1 text-lg font-bold text-white">
                        {candidate.affected_dependency_paths}
                        {candidate.path_count_truncated ? "+" : ""}
                      </p>

                    </div>

                  </div>


                  {/* AFFECTED PACKAGES */}

                  {candidate.vulnerable_packages.length > 0 && (

                    <p className="mt-3 text-xs leading-5 text-slate-400">

                      Vulnerable installations reached:{" "}

                      {candidate.vulnerable_packages.join(", ")}

                    </p>

                  )}

                </article>

              ),
            )}

          </div>

        )}


        {/* IMPORTANT NOTE */}

        <div className="mt-4 flex gap-2 rounded-lg border border-amber-400/15 bg-amber-400/[0.045] p-3 text-xs leading-5 text-slate-400">

          <Info
            size={16}
            className="mt-0.5 shrink-0 text-amber-300"
          />

          <span>
            Important: a candidate is a structural investigation
            point, not an automatic remediation recommendation.
            Updating it may not remove every vulnerable path;
            verify the resolved lockfile and rescan after any change.
          </span>

        </div>

      </section>


      {/* FINDING-LEVEL EXPLANATIONS */}

      <section className="space-y-4">

        <div>

          <p className="eyebrow">
            Finding-level explanations
          </p>

          <h2 className="mt-1 text-lg font-bold text-white">
            Why each finding received its scores
          </h2>

          <p className="mt-1 text-xs text-slate-500">
            Baseline and contextual explanations are shown separately.
          </p>

        </div>


        {findings.length === 0 ? (

          <EmptyState
            title="No vulnerability findings"
            description="No vulnerability findings were returned by this scan."
          />

        ) : (

          contextualSorted.map(
            ({ key, item }) => {

              const baselineLevel =
                item.risk_level ?? "unknown";

              const contextualLevel =
                item.contextual_risk_level ?? "unknown";

              const movement =
                (baselineRanks.get(key) ?? 0)
                - (contextualRanks.get(key) ?? 0);


              return (

                <article
                  key={key}
                  className="panel p-5"
                >

                  {/* FINDING HEADER */}

                  <div className="flex flex-wrap items-start justify-between gap-3">

                    <div className="min-w-0">

                      <h3 className="break-all font-bold text-white">
                        {item.package_name}@{item.installed_version}
                      </h3>

                      <p className="mt-1 text-xs text-slate-500">
                        {item.id}
                      </p>

                      <p className="mt-2 text-sm leading-6 text-slate-400">
                        {item.summary || "No summary supplied"}
                      </p>

                    </div>


                    <div className="flex flex-wrap gap-2">

                      <span className={`rounded-full border px-3 py-1 text-xs font-bold capitalize ${riskColors[baselineLevel]}`}>
                        Baseline: {baselineLevel}
                      </span>

                      <span className={`rounded-full border px-3 py-1 text-xs font-bold capitalize ${riskColors[contextualLevel]}`}>
                        Context: {contextualLevel}
                      </span>

                    </div>

                  </div>


                  {/* SCORE CARDS */}

                  <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">

                    <div className="rounded-xl bg-white/[0.035] p-3">

                      <p className="eyebrow">
                        Baseline score
                      </p>

                      <p className="mt-1 text-xl font-bold text-white">
                        {formatScore(item.risk_score)}
                      </p>

                      <p className="mt-1 text-[10px] text-slate-500">
                        Rank {baselineRanks.get(key) ?? "—"}
                      </p>

                    </div>


                    <div className="rounded-xl bg-violet-400/[0.07] p-3">

                      <p className="eyebrow">
                        Contextual score
                      </p>

                      <p className="mt-1 text-xl font-bold text-violet-200">
                        {formatScore(item.contextual_risk_score)}
                      </p>

                      <p className="mt-1 text-[10px] text-slate-500">
                        Rank {contextualRanks.get(key) ?? "—"}
                      </p>

                    </div>


                    <div className="rounded-xl bg-white/[0.035] p-3">

                      <p className="eyebrow">
                        CVSS
                      </p>

                      <p className="mt-1 text-xl font-bold text-white">
                        {item.cvss_score != null
                          ? `${item.cvss_score}/10`
                          : "N/A"}
                      </p>

                    </div>


                    <div className="rounded-xl bg-white/[0.035] p-3">

                      <p className="eyebrow">
                        Rank movement
                      </p>

                      <p className="mt-1 text-xl font-bold text-white">
                        {movement > 0
                          ? `↑ ${movement}`
                          : movement < 0
                            ? `↓ ${Math.abs(movement)}`
                            : "—"}
                      </p>

                    </div>

                  </div>


                  {/* DEPENDENCY CONTEXT */}

                  <div className="mt-4 grid gap-3 sm:grid-cols-4">

                    <div className="rounded-lg border border-white/[0.06] p-3">

                      <p className="text-[10px] uppercase tracking-wider text-slate-500">
                        Dependency scope
                      </p>

                      <p className="mt-1 text-sm font-semibold capitalize text-slate-200">
                        {formatScope(item.dependency_scopes)}
                      </p>

                    </div>


                    <div className="rounded-lg border border-white/[0.06] p-3">

                      <p className="text-[10px] uppercase tracking-wider text-slate-500">
                        Dependency type
                      </p>

                      <p className="mt-1 text-sm font-semibold text-slate-200">
                        {item.direct == null
                          ? "Unknown"
                          : item.direct
                            ? "Direct"
                            : "Transitive"}
                      </p>

                    </div>


                    <div className="rounded-lg border border-white/[0.06] p-3">

                      <p className="text-[10px] uppercase tracking-wider text-slate-500">
                        Shortest depth
                      </p>

                      <p className="mt-1 text-sm font-semibold text-slate-200">
                        {item.dependency_depth != null
                          && item.dependency_depth >= 0
                          ? item.dependency_depth
                          : "Unknown"}
                      </p>

                    </div>


                    <div className="rounded-lg border border-white/[0.06] p-3">

                      <p className="text-[10px] uppercase tracking-wider text-slate-500">
                        Observed paths
                      </p>

                      <p className="mt-1 text-sm font-semibold text-slate-200">
                        {item.dependency_path_count ?? "Unknown"}

                        {item.dependency_paths_truncated
                          ? "+ (limited)"
                          : ""}
                      </p>

                    </div>

                  </div>


                  {/* EXPLANATIONS */}

                  <div className="mt-5 grid gap-4 lg:grid-cols-2">

                    <div>

                      <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                        Baseline explanation
                      </h4>

                      {item.risk_reasons?.length ? (

                        <ul className="mt-3 space-y-2">

                          {item.risk_reasons.map(
                            (reason, index) => (

                              <li
                                key={index}
                                className="flex gap-2 text-xs leading-5 text-slate-400"
                              >

                                <span className="text-violet-300">
                                  •
                                </span>

                                {reason}

                              </li>

                            ),
                          )}

                        </ul>

                      ) : (

                        <p className="mt-2 text-xs text-slate-500">
                          No baseline explanation supplied.
                        </p>

                      )}

                    </div>


                    <div>

                      <h4 className="text-xs font-bold uppercase tracking-wider text-violet-300">
                        Contextual explanation
                      </h4>

                      {item.contextual_risk_reasons?.length ? (

                        <ul className="mt-3 space-y-2">

                          {item.contextual_risk_reasons.map(
                            (reason, index) => (

                              <li
                                key={index}
                                className="flex gap-2 text-xs leading-5 text-slate-400"
                              >

                                <span className="text-cyan-300">
                                  •
                                </span>

                                {reason}

                              </li>

                            ),
                          )}

                        </ul>

                      ) : (

                        <p className="mt-2 text-xs text-slate-500">
                          Contextual explanation is not available
                          for this finding.
                        </p>

                      )}

                    </div>

                  </div>


                  {/* EXPANDABLE DEPENDENCY PATHS */}

                  {item.dependency_paths?.length ? (

                    <details className="mt-5 rounded-lg border border-white/[0.07] bg-white/[0.02] p-3">

                      <summary className="flex cursor-pointer list-none items-center gap-2 text-xs font-semibold text-slate-300">

                        <Route
                          size={15}
                          className="text-cyan-300"
                        />

                        View observed dependency paths (
                        {item.dependency_paths.length}
                        )

                      </summary>


                      <div className="mt-3 space-y-2">

                        {item.dependency_paths
                          .slice(0, 8)
                          .map(
                            (path, pathIndex) => (

                              <p
                                key={pathIndex}
                                className="break-all rounded-md bg-black/10 p-2 text-[11px] leading-5 text-slate-400"
                              >
                                {path.join("  →  ")}
                              </p>

                            ),
                          )}


                        {item.dependency_paths_truncated && (

                          <p className="text-[11px] text-amber-300">
                            Additional paths may exist;
                            enumeration reached its safety limit.
                          </p>

                        )}

                      </div>

                    </details>

                  ) : null}

                </article>

              );

            },
          )

        )}

      </section>


      {/* FOOTNOTE */}

      <p className="text-center text-[11px] leading-5 text-slate-600">
        Dependency paths are derived from the uploaded npm lockfile.
        They describe package installation relationships, not proof
        of runtime use or exploitability.
      </p>

    </div>

  );
};


export default RiskAnalysis;

