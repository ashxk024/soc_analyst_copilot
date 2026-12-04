# SOC Analyst Copilot

An AI-powered Security Operations Center (SOC) platform designed to assist security analysts with log monitoring, threat detection, alert investigation, and incident analysis.

The project combines rule-based detection with local AI to simplify security investigations and provide context-aware recommendations.

## Dashboard Preview

![SOC Analyst Dashboard](docs/screenshots/overview.png)

## Key Features

- **Log Ingestion:** Import and process Windows and Linux security logs.
- **Threat Detection:** Identify suspicious activities such as brute-force attacks, suspicious PowerShell execution, credential dumping, and malicious IP addresses.
- **Alert Management:** Generate, prioritize, search, and investigate security alerts.
- **Incident Correlation:** Group related alerts into incidents and generate investigation timelines.
- **AI-Powered Investigation:** Use a local LLM through Ollama to analyze alerts, investigate incidents, and recommend response actions.
- **RAG Knowledge Base:** Retrieve relevant cybersecurity knowledge to support AI investigations.
- **MITRE ATT&CK Mapping:** Associate detected activities with relevant MITRE ATT&CK techniques.
- **Incident Reporting:** Generate investigation reports in TXT and PDF formats.

## Technologies Used

- Python
- FastAPI
- Streamlit
- Ollama (Qwen 2.5 1.5B)
- ChromaDB
- Nomic Embed Text
- SQLite
- RAG (Retrieval-Augmented Generation)

## Installation and Setup

### Prerequisites

- Python 3.11 or newer
- Ollama

### 1. Clone the Repository

```bash
git clone https://github.com/ashxk024/soc_analyst_copilot.git
cd soc_analyst-main
```

### 2. Install Ollama and Models

Download Ollama from https://ollama.com/download

Pull the required models:

```bash
ollama pull qwen2.5:1.5b
ollama pull nomic-embed-text
```

### 3. Create Python Environment

```bash
python -m venv .venv
```

Activate the environment on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure Environment

```powershell
Copy-Item .env.example .env
```

### 6. Process Sample Logs

```bash
python -m soc_copilot pipeline data/samples
```

Index the cybersecurity knowledge base:

```bash
python -m soc_copilot kb-ingest
```

Check system health:

```bash
python -m soc_copilot health
```

### 7. Start the Application

Start the FastAPI backend:

```bash
uvicorn soc_copilot.api.app:app --port 8000
```

In a separate terminal, start the Streamlit dashboard:

```bash
streamlit run dashboard/app.py
```

Open the dashboard:

**http://localhost:8501**

API documentation: http://localhost:8000/docs

## Future Development – Phase 2

Planned enhancements include advanced detection capabilities, real-time log monitoring, improved AI investigations, and additional SOC automation features.