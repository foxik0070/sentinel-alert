# Sentinel-Alert — Tests

## Running

```bash
# from the project root
python -m pytest tests/ -v

# a single file
python -m pytest tests/test_services.py -v

# quick, without output
python -m pytest tests/ -q
```

## Dependencies

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

## Files

Each `test_*.py` covers one area and says which in its docstring. `conftest.py` holds the shared configuration:

- **`suppress_lifespan`** replaces the FastAPI lifespan with a no-op, so background tasks (scanner, service checker,
  heartbeat loop) do not start.
- **`tmp_data_dir`** redirects all data paths to a temporary directory, so each test gets a clean state.
- Async tests automatically get `@pytest.mark.asyncio`.

`test_ui_browser.py` needs a headless browser and is skipped without one.
