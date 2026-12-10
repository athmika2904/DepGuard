"""Serve React BrowserRouter pages without disguising missing API/assets."""
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException


class SPAStaticFiles(StaticFiles):
    # These are the routes declared by frontend/src/App.tsx.
    routes = frozenset({'', 'dashboard', 'scan', 'vulnerabilities', 'graph', 'risk',
                        'research', 'remediation', 'history', 'github'})

    async def get_response(self, path, scope):
        try:
            response = await super().get_response(path, scope)
            if response.status_code != 404:
                return response
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            response = None
        if scope['method'] in ('GET', 'HEAD') and path.strip('/') in self.routes:
            return await super().get_response('index.html', scope)
        if response is not None:
            return response
        raise HTTPException(404)
