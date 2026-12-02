import type { ScanResult, ScanHistoryEntry } from "../types";
export function snapshot(result: ScanResult, id: string, name: string, project: string, date = new Date().toISOString()): ScanHistoryEntry {
  const rows = Object.entries(result.vulnerabilities).flatMap(([path, items]) => items.map(v => ({path, v})));
  const scores = rows.map(({v}) => v.contextual_risk_score).filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  return {id, file_name:name, project, scanned_at:date, status:result.status, risk_summary:result.risk_summary,
    findings:[...new Set(rows.map(({path,v}) => JSON.stringify([path,v.package_name,v.id])))],
    average_risk:scores.length ? scores.reduce((a,b)=>a+b,0)/scores.length : null, scan_duration_ms:result.scan_duration_ms};
}
