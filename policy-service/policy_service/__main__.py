import uvicorn

from .app import create_app
from .config import Settings

settings = Settings()
uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
