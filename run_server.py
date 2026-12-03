import os
import uvicorn

if __name__ == "__main__":
    host = os.environ.get("IDS_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("IDS_PORT", "8769"))
    uvicorn.run("demo_app.server:app", host=host, port=port, reload=False, log_level="info")
