# SOC Alert Triage Manager

A Streamlit-based SOC alert triage and incident case management application.

## Run locally (Windows)

1. Extract the project ZIP from this repository.
2. Open Command Prompt inside the extracted project folder.
3. Install the dependencies:

   ```cmd
   install_dependencies.bat
   ```

4. Launch the application:

   ```cmd
   run_app.bat
   ```

5. Open http://localhost:8501 in your browser.

The dependency installation is required only once. To start the application again later, run `run_app.bat`.

## Manual setup

```cmd
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m streamlit run app.py
```

## Project package

Download `soc_alert_triage_manager_cleaned_fixed.zip` from the repository root and extract it before running the commands above.

## Notes

- Python 3.10 or newer is recommended.
- The application uses a local SQLite database and synthetic demonstration data.
- Review the project documentation included in the ZIP for details about the application and its workflows.
