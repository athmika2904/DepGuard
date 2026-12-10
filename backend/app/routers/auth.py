"""Authentication routes and API access control."""
import json
import re
from pymongo.errors import DuplicateKeyError
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from ..config import settings
from ..services import account_service as accounts, storage

router = APIRouter(prefix='/api/auth', tags=['accounts'])
PUBLIC = {'/api/auth/login', '/api/auth/register', '/api/github/webhook'}

def account(request):
    return getattr(request.state, 'account', None)

async def protect_api(request, call_next):
    path = request.url.path.rstrip('/')
    if not path.startswith('/api/') or request.method == 'OPTIONS':
        return await call_next(request)
    if request.method not in ('GET','HEAD') and path != '/api/github/webhook':
        allowed = {settings.frontend_url.rstrip('/')}
        # Only enable local development origins for non-secure development cookies.
        if not settings.session_cookie_secure:
            allowed.update({'http://localhost:5173','http://127.0.0.1:5173'})
        if request.headers.get('origin') not in allowed:
            return JSONResponse({'detail':'Request origin not allowed'}, status_code=403)
    # Avoid database I/O blocking the event loop during account lookup.
    from starlette.concurrency import run_in_threadpool
    request.state.account = await run_in_threadpool(accounts.get_account, request.cookies.get(accounts.COOKIE))
    if path not in PUBLIC and not account(request):
        return JSONResponse({'detail':'Sign in to DepGuard first'},status_code=401)
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    return response

class Login(BaseModel):
    email: str = Field(min_length=3,max_length=254)
    password: str = Field(min_length=1,max_length=128)

class Registration(Login):
    name: str = Field(min_length=1,max_length=80)
    password: str = Field(min_length=12,max_length=128)

def limit(request, email):
    ip = request.client.host if request.client else 'unknown'
    if not accounts.allow_attempt('ip:'+ip, 40) or not accounts.allow_attempt('email:'+email, 10):
        raise HTTPException(429,'Too many attempts. Try again in five minutes.')

def end_session(request, response):
    accounts.revoke(request.cookies.get(accounts.COOKIE))
    github = request.cookies.get('depguard_session')
    if github: storage.delete_session(github)
    for cookie in (accounts.COOKIE,'depguard_session','depguard_oauth_state'):
        response.delete_cookie(cookie, httponly=True, secure=settings.session_cookie_secure, samesite='lax')

def start_session(request, user):
    response = JSONResponse(user)
    end_session(request, response)
    token = accounts.create_session(user['id'])
    response.set_cookie(accounts.COOKIE, token, max_age=accounts.TTL, httponly=True,
                        secure=settings.session_cookie_secure, samesite='lax')
    return response

@router.post('/register',status_code=201)
def register(data: Registration, request: Request):
    email = data.email.strip().lower()
    name = data.name.strip()
    if not name or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):
        raise HTTPException(400,'Enter a name and valid email address.')
    limit(request,email)
    try:
        user = accounts.register(name,email,data.password)
    except DuplicateKeyError:
        raise HTTPException(409,'Unable to create account with this email.')
    response = start_session(request,user)
    response.status_code = 201
    return response

@router.post('/login')
def login(data: Login,request: Request):
    email=data.email.strip().lower()
    limit(request,email)
    user=accounts.authenticate(email,data.password)
    if not user: raise HTTPException(401,'Invalid email or password.')
    return start_session(request,user)

@router.get('/me')
def me(request: Request):
    return account(request)

@router.post('/logout')
def logout(request: Request):
    response=JSONResponse({'ok':True})
    end_session(request,response)
    return response

class HistoryUpdate(BaseModel):
    account_id: str
    entries: list[dict] = Field(max_length=20)

@router.get('/history')
def history(request: Request, account_id: str):
    if account_id != account(request)['id']:
        raise HTTPException(409,'Account changed. Reload the workspace.')
    return accounts.get_history(account_id)

@router.post('/history')
def update_history(data: HistoryUpdate,request: Request):
    if data.account_id != account(request)['id']:
        raise HTTPException(409,'Account changed. Reload the workspace.')
    if len(json.dumps(data.entries).encode())>2*1024*1024:
        raise HTTPException(413,'History exceeds the 2 MiB limit.')
    # Basic shape validation so malformed entries cannot break the history UI.
    for entry in data.entries:
        if not all(isinstance(entry.get(k),str) for k in ('id','file_name','scanned_at')) or not isinstance(entry.get('risk_summary'),dict) or entry.get('status') not in ('complete','partial'):
            raise HTTPException(422,'Invalid history entry.')
    accounts.save_history(data.account_id,data.entries)
    return {'ok':True}

