.PHONY: test dev-api serve

PY := .venv/bin

test:
	cd backend && ../$(PY)/pytest -q

dev-api:
	cd backend && ../$(PY)/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

serve:
	cd backend && ../$(PY)/uvicorn app.main:app --host 127.0.0.1 --port 8080
