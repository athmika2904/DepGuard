"""Research endpoints, separate from the existing scan pipeline."""
import asyncio
import time
import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from ..services.research_engine import analyze, compare, cves
router=APIRouter(prefix='/api/research',tags=['research'])
_cache=None
_lock=asyncio.Lock()
class AnalysisRequest(BaseModel):
    scan: dict
    budget: int=Field(default=2,ge=1,le=3)
class ComparisonRequest(BaseModel):
    before: dict
    after: dict
async def intelligence(ids):
    global _cache
    epss={}; kev=None; warnings=[]
    async with httpx.AsyncClient(timeout=12) as client:
        async def get_kev():
            global _cache
            async with _lock:
                if _cache and time.monotonic()-_cache[0]<3600: return _cache[1]
                r=await client.get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'); r.raise_for_status()
                data={x['cveID'] for x in r.json()['vulnerabilities']}; _cache=(time.monotonic(),data); return data
        async def get_epss(chunk):
            r=await client.get('https://api.first.org/data/v1/epss',params={'cve':','.join(chunk),'limit':len(chunk)}); r.raise_for_status(); return {x['cve']:float(x['epss']) for x in r.json()['data']}
        try: kev=await get_kev()
        except (httpx.HTTPError,ValueError,KeyError,TypeError): warnings.append('KEV unavailable; missing evidence is treated as unknown.')
        for start in range(0,min(len(ids),500),50):
            try: epss.update(await get_epss(ids[start:start+50]))
            except (httpx.HTTPError,ValueError,KeyError,TypeError): warnings.append('An EPSS batch failed; its evidence remains unknown.')
    if len(ids)>500: warnings.append('EPSS lookup limited to 500 CVEs per analysis.')
    return epss,kev,warnings
@router.post('/analyze')
async def analysis(req: AnalysisRequest):
    ids=sorted({c for fs in req.scan.get('vulnerabilities',{}).values() for f in fs for c in cves(f)})
    epss,kev,warnings=await intelligence(ids)
    try: result=await asyncio.to_thread(analyze,req.scan,epss,kev,req.budget)
    except ValueError as e: raise HTTPException(400,str(e)) from e
    return {**result,'warnings':warnings,'epss_count':len(epss),'kev_available':kev is not None}
@router.post('/compare')
def comparison(req: ComparisonRequest):
    return compare(req.before,req.after)
