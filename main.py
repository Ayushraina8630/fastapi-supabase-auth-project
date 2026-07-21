from fastapi import FastAPI

from routers.auth_routes import router as auth_router

app = FastAPI(title="Auth-JWT API")

app.include_router(auth_router)


@app.get("/")
def root():
    return {"message": "Auth API running"}

