# Setting Up on New Machine 

- python3 -m venv .venv
    - source .venv/bin/activate  (MacOs)
    - .venv\Scripts\activate (PowerShell)

## Launch the dashboard

Install the project dependencies:

```bash
python -m pip install -r requirements.txt
```

Start the Streamlit dashboard:

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit in your browser. Scans run from the machine hosting the dashboard; only scan endpoints you are authorized to assess.
