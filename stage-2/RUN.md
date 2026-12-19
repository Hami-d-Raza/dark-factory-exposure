# Exposure stage 1

The service uses Python 3.12 and only its standard library. SQLite stores the complete service state in `/data/exposure.sqlite3`; mount a named Docker volume there to retain state across container restarts.

Build and run:

```powershell
docker build -t exposure-stage-1 .
docker volume create exposure-data
docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-1
```

Check readiness with `Invoke-RestMethod http://localhost:8080/health`. Stop the container with Ctrl+C. To restart it without losing data, run `docker start exposure-stage-1`.

For direct local execution, use Python 3.12 and run `python app.py`; set `PORT` to change the listening port. The SQLite database is created under `data` by default.
