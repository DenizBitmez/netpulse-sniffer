import uvicorn
import os

if __name__ == "__main__":
    # Ensure database exists (handled by startup event, but good to be safe)
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
