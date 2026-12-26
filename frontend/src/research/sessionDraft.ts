import { useEffect, useState } from "react";
const PREFIX = "depguard:research:";

// Only derived experiment data and controls are kept in this tab. No uploaded
// source-code bytes, passwords, tokens, or raw File objects are persisted.
export function useDraftState<T>(scope: string, field: string, initial: T) {
  const key = scope ? PREFIX + scope + ":" + field : "";
  const [value, setValue] = useState<T>(() => {
    if (!key) return initial;
    try {
      const saved = sessionStorage.getItem(key);
      return saved === null ? initial : JSON.parse(saved) as T;
    } catch { return initial; }
  });
  useEffect(() => {
    if (!key) return;
    try { sessionStorage.setItem(key, JSON.stringify(value)); }
    catch { /* Private browsing/quota may disallow a draft; scan stays in MongoDB. */ }
  }, [key, value]);
  return [value, setValue] as const;
}

export function clearResearchDrafts() {
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const key = sessionStorage.key(i);
      if (key?.startsWith(PREFIX)) sessionStorage.removeItem(key);
    }
  } catch { /* storage unavailable */ }
}
