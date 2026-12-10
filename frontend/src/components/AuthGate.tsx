import React, { useEffect, useState } from 'react';
import { ShieldCheck, LockKeyhole } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import type { ScanHistoryEntry } from '../types';

export interface Account { id: string; name: string; email: string }
export async function authRequest<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch('/api/auth/' + path, {
    credentials: 'same-origin', cache: 'no-store',
    ...(body === undefined ? {} : {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)})
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw Object.assign(new Error(typeof data.detail === 'string' ? data.detail : 'Check the entered details and try again.'), {status:response.status});
  }
  return response.json();
}
interface Props { children: (user:Account, history:ScanHistoryEntry[], logout:()=>Promise<void>)=>React.ReactNode }
export default function AuthGate({children}:Props) {
  const navigate=useNavigate();
  const [user,setUser]=useState<Account|null>(null);
  const [history,setHistory]=useState<ScanHistoryEntry[]>([]);
  const [loading,setLoading]=useState(true);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [register,setRegister]=useState(false);
  const [name,setName]=useState('');
  const [email,setEmail]=useState('');
  const [password,setPassword]=useState('');
  async function load(account:Account) {
    const entries=await authRequest<ScanHistoryEntry[]>('history?account_id='+encodeURIComponent(account.id));
    setHistory(entries); setUser(account);
  }
  useEffect(()=>{
    let active=true;
    (async()=>{
      try {
        const account=await authRequest<Account>('me');
        const entries=await authRequest<ScanHistoryEntry[]>('history?account_id='+encodeURIComponent(account.id));
        if(active){setHistory(entries);setUser(account);}
      } catch(e){if(active && (e as {status?:number}).status!==401)setError('Unable to load your account. Check that the backend is running.');}
      finally{if(active)setLoading(false);}
    })();
    return ()=>{active=false;};
  },[]);
  useEffect(()=>{
    if(!user)return;
    let active=true;
    const verify=async()=>{
      try{const current=await authRequest<Account>('me');if(active && current.id!==user.id){setUser(null);setHistory([]);setError('Account changed. Sign in again.');}}
      catch(e){if(active && (e as {status?:number}).status===401){setUser(null);setHistory([]);setError('Session expired. Sign in again.');}}
    };
    const timer=window.setInterval(verify,30000);
    window.addEventListener('focus',verify);
    return()=>{active=false;window.clearInterval(timer);window.removeEventListener('focus',verify);};
  },[user]);
  async function submit(e:React.FormEvent){
    e.preventDefault();setBusy(true);setError('');
    try{const account=await authRequest<Account>(register?'register':'login',register?{name,email,password}:{email,password});await load(account);setPassword('');navigate('/dashboard',{replace:true});}
    catch(e){setError(e instanceof Error?e.message:'Unable to sign in');}
    finally{setBusy(false);}
  }
  async function logout(){
    try{await authRequest('logout',{});}catch(e){if((e as {status?:number}).status!==401)throw e;}
    setUser(null);setHistory([]);setPassword('');setError('');navigate('/login',{replace:true});
  }
  if(loading)return <div className="min-h-screen grid place-items-center bg-[#090e1b] text-slate-300">Checking secure session…</div>;
  if(user)return <>{children(user,history,logout)}</>;
  return <div className="min-h-screen flex items-center justify-center bg-[#090e1b] px-5 py-10 text-white" style={{backgroundImage:'radial-gradient(ellipse at 20% 10%,#312e8155,transparent 55%),radial-gradient(ellipse at 90% 80%,#0891b233,transparent 50%)'}}>
    <div className="w-full max-w-md rounded-3xl border border-white/10 bg-[#101827]/90 p-8 shadow-2xl">
      <div className="mb-8"><div className="mb-5 inline-flex rounded-2xl bg-gradient-to-br from-violet-500 to-cyan-500 p-4"><ShieldCheck size={30}/></div><p className="text-xs tracking-[.22em] text-cyan-300">SOFTWARE SUPPLY CHAIN SECURITY</p><h1 className="mt-3 text-3xl font-bold">DepGuard<span className="text-violet-400">.</span></h1><p className="mt-2 text-slate-400">{register?'Create your security workspace':'Sign in to your security workspace'}</p></div>
      <form onSubmit={submit} className="space-y-4">
        {register&&<label className="block text-sm text-slate-300">Name<input required maxLength={80} autoComplete="name" value={name} onChange={e=>setName(e.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>}
        <label className="block text-sm text-slate-300">Email<input type="email" required maxLength={254} autoComplete="email" value={email} onChange={e=>setEmail(e.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>
        <label className="block text-sm text-slate-300">Password<input type="password" required minLength={register?12:1} maxLength={128} autoComplete={register?'new-password':'current-password'} value={password} onChange={e=>setPassword(e.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>
        {register&&<p className="text-xs text-slate-400">Use at least 12 characters.</p>}
        {error&&<p role="alert" className="rounded-xl border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</p>}
        <button disabled={busy} className="w-full rounded-xl bg-gradient-to-r from-violet-600 to-cyan-600 p-3 font-semibold disabled:opacity-50">{busy?'Please wait…':register?'Create account':'Sign in'}</button>
      </form>
      <button type="button" disabled={busy} onClick={()=>{setRegister(!register);setError('');setPassword('');}} className="mt-5 w-full text-sm text-violet-300">{register?'Already registered? Sign in':'New to DepGuard? Create an account'}</button>
      <div className="mt-7 flex items-center gap-2 border-t border-white/10 pt-5 text-xs text-slate-400"><LockKeyhole size={15}/> GitHub connection is available after sign-in.</div>
    </div>
  </div>;
}
