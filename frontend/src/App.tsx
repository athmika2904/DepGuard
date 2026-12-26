
import React, { createContext, useState } from "react";
import { Routes, Route, Navigate, useLocation } from "react-router-dom";
import Sidebar from "./components/Sidebar";

import Dashboard from "./pages/Dashboard";
import ScanPage from "./pages/Scan";
import Vulnerabilities from "./pages/Vulnerabilities";
import DependencyGraph from "./pages/DependencyGraph";
import RiskAnalysis from "./pages/RiskAnalysis";
import ResearchLab from "./pages/ResearchLab";
import Remediation from "./pages/Remediation";
import History from "./pages/History";
import GitHubPage from "./pages/Github.tsx";
import type { ScanResult, ScanHistoryEntry } from "./types";
import AuthGate, { authRequest, type Account } from "./components/AuthGate.tsx";
import { Bell, ShieldCheck } from "lucide-react";

interface ScanContextType {
  accountId: string;
  result: ScanResult | null;
  setResult: React.Dispatch<React.SetStateAction<ScanResult | null>>;
  history: ScanHistoryEntry[];
  addHistory: (entry: ScanHistoryEntry) => void;
  recordSavedHistory: (entry: ScanHistoryEntry) => void;
  clearHistory: () => void;
  renameHistory: (id: string, project: string) => void;
}

export const ScanResultContext = createContext<ScanContextType>({
  accountId: "",
  result: null,
  setResult: () => {},
  history: [],
  addHistory: () => {},
  recordSavedHistory: () => {},
  clearHistory: () => {},
  renameHistory: () => {},
});

const pageNames: Record<string, string> = {
  "/dashboard": "Overview",
  "/scan": "New Scan",
  "/vulnerabilities": "Vulnerabilities",
  "/graph": "Dependency Graph",
  "/risk": "Risk Intelligence",
  "/research": "Research Lab",
  "/remediation": "Remediation",
  "/history": "Scan History",
  "/github": "GitHub Repositories",
};

const Workspace: React.FC<{user:Account; initialHistory:ScanHistoryEntry[]; initialResult:ScanResult|null; logout:()=>Promise<void>}> = ({user, initialHistory, initialResult, logout}) => {
  const location = useLocation();

  const [scanResult, setScanResult] = useState<ScanResult | null>(initialResult);

  const [history, setHistory] = useState<ScanHistoryEntry[]>(initialHistory);
  const [saveError, setSaveError] = useState("");
  const [logoutError, setLogoutError] = useState("");
  const pending = React.useRef<Promise<unknown>>(Promise.resolve());
  const latest = React.useRef(initialHistory);
  const persist = (next:ScanHistoryEntry[]) => {
    latest.current=next; setHistory(next);
    pending.current=pending.current.catch(()=>{}).then(()=>authRequest("history",{account_id:user.id,entries:next})).then(()=>setSaveError("")).catch(e=>setSaveError(e.message || "History save failed"));
  };

  const addHistory = (entry: ScanHistoryEntry) => {
    persist([entry, ...latest.current.filter(item => item.id !== entry.id)].sort((a,b) => b.scanned_at.localeCompare(a.scanned_at)).slice(0, 20));
  };

  const recordSavedHistory = (entry: ScanHistoryEntry) => {
    const next = [entry, ...latest.current.filter(h => h.id !== entry.id)].slice(0, 20);
    latest.current = next; setHistory(next);
  };

  const clearHistory = () => persist([]);
  const renameHistory = (id: string, project: string) => persist(latest.current.map(h => h.id === id ? {...h, project: project.trim()} : h));

  return (
    <ScanResultContext.Provider
      value={{
        accountId: user.id,
        result: scanResult,
        setResult: setScanResult,
        history,
        addHistory,
        recordSavedHistory,
        clearHistory,
        renameHistory,
      }}
    >
      <div className="flex min-h-screen flex-col md:flex-row">
        <Sidebar />

        <main className="min-w-0 flex-1">
          <header className="sticky top-0 z-20 flex items-center justify-between border-b border-white/[0.06] bg-[#090e1b]/85 px-5 py-4 backdrop-blur-xl md:px-8">
            <div>
              <p className="eyebrow">DepGuard / Workspace</p>
              <h2 className="mt-1 text-sm font-semibold text-white">
                {pageNames[location.pathname] ?? "Security Workspace"}
              </h2>
            </div>

            <div className="flex items-center gap-3">
              <div className="hidden items-center gap-2 rounded-full border border-emerald-400/15 bg-emerald-400/[0.06] px-3 py-2 sm:flex">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                <span className="text-xs font-medium text-emerald-300">
                  {user.name}
                </span>
              </div>

              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04]">
                <Bell size={16} className="text-slate-400" />
              </div>

              <button className="rounded-xl border border-white/10 px-3 py-2 text-xs text-slate-200 hover:bg-white/10" onClick={async()=>{try{await pending.current;await logout();}catch(e){setLogoutError(e instanceof Error?e.message:"Logout failed");}}}>Sign out</button>
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-violet-500/15 text-violet-300">
                <ShieldCheck size={18} />
              </div>
            </div>
          </header>

          <div className="mx-auto w-full max-w-[1600px] p-5 md:p-8">
            {(saveError || logoutError) && <p role="alert" className="mb-4 rounded-xl bg-rose-500/10 p-3 text-rose-300">{saveError || logoutError}{saveError && <button className="ml-3 underline" onClick={()=>persist(latest.current)}>Retry saving</button>}</p>}
            <Routes>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/scan" element={<ScanPage />} />
              <Route path="/vulnerabilities" element={<Vulnerabilities />} />
              <Route path="/graph" element={<DependencyGraph />} />
              <Route path="/risk" element={<RiskAnalysis />} />
              <Route path="/research" element={<ResearchLab />} />
              <Route path="/remediation" element={<Remediation />} />
              <Route path="/history" element={<History />} />
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
              <Route path="/github" element={<GitHubPage />} />
            </Routes>

            <footer className="mt-12 border-t border-white/[0.06] py-5 text-center text-xs text-slate-600">
              DepGuard · Explainable Software Dependency Risk Analysis
            </footer>
          </div>
        </main>
      </div>
    </ScanResultContext.Provider>
  );
};

const App: React.FC = () => <AuthGate>{(user,history,result,logout)=><Workspace key={user.id} user={user} initialHistory={history} initialResult={result} logout={logout}/>}</AuthGate>;

export default App;





























