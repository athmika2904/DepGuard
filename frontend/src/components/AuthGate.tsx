import React, { useEffect, useState } from 'react';
import { ShieldCheck, LockKeyhole, Eye, EyeOff } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { clearResearchDrafts } from '../research/sessionDraft.ts';
import type { ScanHistoryEntry, ScanResult } from '../types';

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
interface Props { children: (user:Account, history:ScanHistoryEntry[], result:ScanResult|null, logout:()=>Promise<void>)=>React.ReactNode }
export default function AuthGate({children}:Props) {
  const navigate=useNavigate();
  const [user,setUser]=useState<Account|null>(null);
  const [history,setHistory]=useState<ScanHistoryEntry[]>([]);
  const [result,setResult]=useState<ScanResult|null>(null);
  const [loading,setLoading]=useState(true);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [mode,setMode]=useState<'login'|'signup'|'verify'|'reset'>('login');
  const [showPassword,setShowPassword]=useState(false);
  const [confirm,setConfirm]=useState('');
  const [code,setCode]=useState('');
  const [sent,setSent]=useState(false);
  const [message,setMessage]=useState('');
  const register=mode==='signup';
  const recovery=mode==='reset';
  const verification=mode==='verify';
  const needsCode=mode!=='login';
  function switchMode(next:typeof mode){
    setMode(next);setError('');setMessage('');setPassword('');setConfirm('');setCode('');setSent(false);setShowPassword(false);
  }
  async function sendCode(){
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())){setError('Enter a valid email address first.');return;}
    setBusy(true);setError('');setMessage('');
    try{const r=await authRequest<{message:string}>('send-code',{email,purpose:mode});setSent(true);setCode('');setMessage(r.message);}
    catch(e){setError(e instanceof Error?e.message:'Unable to send code.');}
    finally{setBusy(false);}
  }
  const [name,setName]=useState('');
  const [email,setEmail]=useState('');
  const [password,setPassword]=useState('');
  async function load(account:Account) {
    const [entries, saved]=await Promise.all([authRequest<ScanHistoryEntry[]>('history?account_id='+encodeURIComponent(account.id)),authRequest<ScanResult|null>('workspace')]);
    setHistory(entries); setResult(saved); setUser(account);
  }
  useEffect(()=>{
    let active=true;
    (async()=>{
      try {
        const account=await authRequest<Account>('me');
        const [entries,saved]=await Promise.all([authRequest<ScanHistoryEntry[]>('history?account_id='+encodeURIComponent(account.id)),authRequest<ScanResult|null>('workspace')]);
        if(active){setHistory(entries);setResult(saved);setUser(account);}
      } catch(e){if(active){if((e as {status?:number}).status===401)clearResearchDrafts();else setError('Unable to load your account. Check that the backend is running.');}}
      finally{if(active)setLoading(false);}
    })();
    return ()=>{active=false;};
  },[]);
  useEffect(()=>{
    if(!user)return;
    let active=true;
    const verify=async()=>{
      try{const current=await authRequest<Account>('me');if(active && current.id!==user.id){clearResearchDrafts();setUser(null);setHistory([]);setResult(null);setError('Account changed. Sign in again.');}}
      catch(e){if(active && (e as {status?:number}).status===401){clearResearchDrafts();setUser(null);setHistory([]);setResult(null);setError('Session expired. Sign in again.');}}
    };
    const timer=window.setInterval(verify,30000);
    window.addEventListener('focus',verify);
    return()=>{active=false;window.clearInterval(timer);window.removeEventListener('focus',verify);};
  },[user]);
  async function submit(e:React.FormEvent){
    e.preventDefault();setError('');setMessage('');
    if((register||recovery)&&password!==confirm){setError('Passwords do not match.');return;}
    if(needsCode&&!sent){setError('Request an email code first.');return;}
    setBusy(true);
    try{
      if(recovery){
        const result=await authRequest<{message:string}>('reset-password',{email,password,code});
        switchMode('login');setMessage(result.message);return;
      }
      const endpoint=register?'register':verification?'verify-existing':'login';
      const body=register?{name,email,password,code}:verification?{email,password,code}:{email,password};
      const account=await authRequest<Account>(endpoint,body);
      await load(account);setPassword('');setConfirm('');setCode('');setShowPassword(false);
      navigate('/dashboard',{replace:true});
    }catch(e){
      if(e instanceof Error&&e.message==='EMAIL_VERIFICATION_REQUIRED'){
        setMode('verify');setSent(false);setCode('');setMessage('Verify your existing account. Request a code and enter it with your current password.');
      }else setError(e instanceof Error?e.message:'Unable to complete request.');
    }finally{setBusy(false);}
  }
  async function logout(){
    try{await authRequest('logout',{});}catch(e){if((e as {status?:number}).status!==401)throw e;}
    clearResearchDrafts();setUser(null);setHistory([]);setResult(null);setPassword('');setError('');navigate('/login',{replace:true});
  }
  if(loading)return <div className="min-h-screen grid place-items-center bg-[#090e1b] text-slate-300">Checking secure session…</div>;
  if(user)return <>{children(user,history,result,logout)}</>;
  return <div className="min-h-screen flex items-center justify-center bg-[#090e1b] px-5 py-10 text-white" style={{backgroundImage:'radial-gradient(ellipse at 20% 10%,#312e8155,transparent 55%),radial-gradient(ellipse at 90% 80%,#0891b233,transparent 50%)'}}>
    <div className="w-full max-w-md rounded-3xl border border-white/10 bg-[#101827]/90 p-8 shadow-2xl">
      <div className="mb-8"><div className="mb-5 inline-flex rounded-2xl bg-gradient-to-br from-violet-500 to-cyan-500 p-4"><ShieldCheck size={30}/></div><p className="text-xs tracking-[.22em] text-cyan-300">SOFTWARE SUPPLY CHAIN SECURITY</p><h1 className="mt-3 text-3xl font-bold">DepGuard<span className="text-violet-400">.</span></h1><p className="mt-2 text-slate-400">{register?'Create and verify your security workspace':recovery?'Recover your account':verification?'Verify your existing email':'Sign in to your security workspace'}</p></div>
      <form onSubmit={submit} className="space-y-4">
        {register&&<label className="block text-sm text-slate-300">Name<input required maxLength={80} autoComplete="name" value={name} onChange={e=>setName(e.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>}
        <label className="block text-sm text-slate-300">Email<input type="email" required maxLength={254} autoComplete="email" value={email} onChange={e=>{setEmail(e.target.value);setSent(false);setCode('');setMessage('');}} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>
        {needsCode&&<div className="space-y-2">
          <button type="button" disabled={busy} onClick={sendCode} className="w-full rounded-xl border border-cyan-400/30 bg-cyan-500/10 p-3 text-sm text-cyan-200 disabled:opacity-50">{sent?'Resend email code':'Send email verification / recovery code'}</button>
          <label className="block text-sm text-slate-300">Email code<input required autoComplete="one-time-code" maxLength={100} value={code} onChange={e=>setCode(e.target.value)} placeholder="Paste the code from your email" className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label>
          <p className="text-xs text-slate-400">The code expires after 15 minutes. Only the latest code is valid.</p>
        </div>}
        <label className="block text-sm text-slate-300">{recovery?'New password':'Password'}</label>
        <div className="relative">
          <input aria-label={recovery?'New password':'Password'} type={showPassword?'text':'password'} required minLength={register||recovery?12:1} maxLength={128} autoComplete={register||recovery?'new-password':'current-password'} value={password} onChange={e=>setPassword(e.target.value)} className="w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 pr-12 text-white"/>
          <button type="button" aria-label={showPassword?'Hide password':'Show password'} aria-pressed={showPassword} onClick={()=>setShowPassword(!showPassword)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white">{showPassword?<EyeOff size={20}/>:<Eye size={20}/>}</button>
        </div>
        {(register||recovery)&&<><label className="block text-sm text-slate-300">Confirm password<input type={showPassword?'text':'password'} required minLength={12} maxLength={128} autoComplete="new-password" value={confirm} onChange={e=>setConfirm(e.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-slate-950/60 p-3 text-white"/></label><p className="text-xs text-slate-400">Use at least 12 characters.</p></>}
        {mode==='login'&&<button type="button" disabled={busy} onClick={()=>switchMode('reset')} className="block ml-auto text-sm text-violet-300 hover:underline">Forgot password?</button>}
        {message&&<p role="status" className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 p-3 text-sm text-cyan-200">{message}</p>}
        {error&&<p role="alert" className="rounded-xl border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</p>}
        <button disabled={busy} className="w-full rounded-xl bg-gradient-to-r from-violet-600 to-cyan-600 p-3 font-semibold disabled:opacity-50">{busy?'Please wait…':register?'Verify and create account':recovery?'Reset password':verification?'Verify and sign in':'Sign in'}</button>
      </form>
      <button type="button" disabled={busy} onClick={()=>switchMode(mode==='login'?'signup':'login')} className="mt-5 w-full text-sm text-violet-300">{mode==='login'?'New to DepGuard? Create an account':'Back to sign in'}</button>
      <div className="mt-7 flex items-center gap-2 border-t border-white/10 pt-5 text-xs text-slate-400"><LockKeyhole size={15}/> GitHub connection is available after sign-in.</div>
    </div>
  </div>;
}

