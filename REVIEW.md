# RepoSentinel AI · Review a scan

RepoSentinel queues source reviews, stores the findings and lets a reviewer compare results. The hosted workspace requires owner authentication. These examples are public and require no access token.

[Sample SARIF report](docs/evidence/sample.sarif) · [Test record](docs/TESTING.md) · [API contract](docs/API_REFERENCE.md) · [CI run](https://github.com/sumant30s/reposentinel-ai/actions/runs/41595665902)

## Where a request goes

```mermaid
sequenceDiagram
  participant UI as React
  participant API as FastAPI
  participant DB as Database
  participant W as Worker
  UI->>API: POST /api/v1/scans (demo)
  API->>DB: Queue job
  API-->>UI: 202 with scan ID
  W->>DB: Claim job
  W->>DB: Store findings and status
  UI->>API: GET /api/v1/scans/{id}/summary
  API->>DB: Read summary
  API-->>UI: Coverage and warnings
```

Read [routes](backend/app/api/routes.py), [job handling](backend/app/workers/jobs.py) and [models](backend/app/models/database.py) together. A repository has many scans. Each scan has findings and dependencies. Suppressions belong to the repository so the reviewer can carry decisions across runs.

## Run an isolated demo

From the project root with Python 3.12 and Docker Desktop using Linux containers, run the commands below. Review the generated local environment settings against [.env.example](.env.example). Keep the token on your own machine.

```powershell
py -3.12 scripts/bootstrap.py
docker compose up --build -d
docker compose ps
Invoke-RestMethod http://localhost:8000/health
```

Once healthy, open localhost on port 8000. Sign in locally and choose **Run demo scan**. Use the bundled sample only. Do not install or run the sample project's source. Inspect the coverage and engine status before interpreting results. Stop the stack with `docker compose down`.

Run the [documented checks](README.md#verification) in Linux or WSL after installing the development dependencies. The [deployment guide](docs/DEPLOYMENT.md) covers the service setup. Keep a single instance with shared private staging for the API and worker. Review [limitations](docs/PROJECT_LIMITATIONS.md) before hosting.

This is an AI-assisted educational project. A report contains candidates for human review. External model output is optional.
