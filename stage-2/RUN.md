# Exposure Stage 2

The service uses Python 3.12 and only its standard library. SQLite stores the complete service state in `/data/exposure.sqlite3`; mount a named Docker volume there to retain state across container restarts.

Build and run:

```powershell
docker build -t exposure-stage-2 .
docker volume create exposure-stage-2-data
docker run --name exposure-stage-2 -e PORT=8080 -p 8080:8080 -v exposure-stage-2-data:/data exposure-stage-2
```

Check readiness with `Invoke-RestMethod http://localhost:8080/health`. The operations dashboard is served at `http://localhost:8080/dashboard`. Stop the container with Ctrl+C. To restart it without losing state, run `docker start exposure-stage-2`.

For direct local execution, use Python 3.12 and run `python app.py`; set `PORT` to change the listening port. The SQLite database is created under `data` by default.
