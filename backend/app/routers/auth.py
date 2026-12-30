"""Authentication routes and API access control."""
import json
import re
import logging
from typing import Literal
from pymongo.errors import DuplicateKeyError
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from ..config import settings
from ..services import account_service as accounts, storage, mail_service, workspace

router = APIRouter(prefix='/api/auth', tags=['accounts'])
PUBLIC = {'/api/auth/login', '/api/auth/register', '/api/auth/send-code', '/api/auth/verify-existing', '/api/auth/reset-password', '/api/github/webhook'}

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
    code: str = Field(min_length=20,max_length=100)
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
    response = JSONResponse({k:user[k] for k in ('id','name','email')})
    end_session(request, response)
    token = accounts.create_session(user['id'], user.get('session_version', 0))
    response.set_cookie(accounts.COOKIE, token, max_age=accounts.TTL, httponly=True,
                        secure=settings.session_cookie_secure, samesite='lax')
    return response

class SendCode(BaseModel):
    email: str = Field(min_length=3,max_length=254)
    purpose: Literal['signup','verify','reset']

class VerifyExisting(Login):
    code: str = Field(min_length=20,max_length=100)

class ResetPassword(BaseModel):
    email: str = Field(min_length=3,max_length=254)
    code: str = Field(min_length=20,max_length=100)
    password: str = Field(min_length=12,max_length=128)


def normalize_email(value):
    email = value.strip().lower()
    if not re.fullmatch(r'[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+', email):
        raise HTTPException(400, 'Enter a valid email address.')
    return email


@router.post('/send-code')
def send_code(data: SendCode, request: Request):
    email = normalize_email(data.email)
    ip = request.client.host if request.client else 'unknown'
    if not accounts.allow_attempt('mail-ip:'+ip, 20, 900) or not accounts.allow_attempt('mail-email:'+email, 4, 900):
        raise HTTPException(429, 'Too many code requests. Try again in 15 minutes.')
    if not mail_service.configured():
        raise HTTPException(503, 'Email delivery has not been configured. Contact the administrator.')
    row = accounts.find_email(email)
    eligible = ((data.purpose == 'signup' and not row) or
                (data.purpose == 'verify' and row and row.get('email_verified') is not True) or
                (data.purpose == 'reset' and row and row.get('email_verified') is True))
    if eligible:
        code = accounts.issue_code(data.purpose, email)
        try:
            mail_service.send_code(email, code, data.purpose)
        except Exception as exc:
            accounts.discard_code(data.purpose, email, code)

            logging.warning(
                'DepGuard email delivery failed: %s',
                mail_service.failure_reason(exc)
            )

            raise HTTPException(
                status_code=503,
                detail="Email service unavailable. Please try again later."
            )
            # Same public response for eligible and ineligible addresses.
    return {'message':'If the address is eligible, a code will arrive by email. Check spam or try again later.'}


@router.post('/register',status_code=201)
def register(data: Registration, request: Request):
    email = normalize_email(data.email)
    name = data.name.strip()
    if not name:
        raise HTTPException(400,'Enter your name.')
    limit(request,email)
    if not accounts.consume_code('signup', email, data.code.strip()):
        raise HTTPException(400,'Invalid or expired verification code. Request a new code.')
    try:
        user = accounts.register(name,email,data.password)
    except DuplicateKeyError:
        raise HTTPException(409,'Unable to create account with this email. Try signing in.')
    response = start_session(request,user)
    response.status_code = 201
    return response

@router.post('/login')
def login(data: Login,request: Request):
    email=normalize_email(data.email)
    limit(request,email)
    user=accounts.authenticate(email,data.password)
    if not user: raise HTTPException(401,'Invalid email or password.')
    if not user['email_verified']:
        raise HTTPException(403,'EMAIL_VERIFICATION_REQUIRED')
    return start_session(request,user)

@router.post('/verify-existing')
def verify_existing(data: VerifyExisting, request: Request):
    email = normalize_email(data.email)
    limit(request,email)
    user = accounts.authenticate(email,data.password)
    if not user or user['email_verified']:
        raise HTTPException(400,'Unable to verify account. Check your email and password.')
    if not accounts.consume_code('verify', email, data.code.strip()):
        raise HTTPException(400,'Invalid or expired verification code.')
    verified = accounts.verify_legacy(user)
    if not verified:
        raise HTTPException(409,'Account changed. Try signing in again.')
    return start_session(request,verified)

@router.post('/reset-password')
def reset_password(data: ResetPassword, request: Request):
    email = normalize_email(data.email)
    limit(request,email)
    row = accounts.find_email(email)
    if not row or row.get('email_verified') is not True or not accounts.consume_code('reset', email, data.code.strip()):
        raise HTTPException(400,'Invalid or expired recovery code.')
    if not accounts.reset_password(email,data.password,row['password_hash']):
        raise HTTPException(409,'Account changed. Request a new recovery code.')
    response = JSONResponse({'message':'Password changed. Sign in with your new password.'})
    end_session(request,response)
    return response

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



@router.get('/workspace')
def restore_workspace(request: Request):
    return JSONResponse(workspace.restore(account(request)['id']))


