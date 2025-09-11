# AI-Driven Cyber Threat Detection System

A real-time cybersecurity monitoring system that uses machine learning to detect anomalies in system logs and metrics.

## Features

- **Real-time Data Ingestion**: Monitors system logs, metrics, and network activity
- **ML-Powered Analysis**: Uses Isolation Forest for anomaly detection
- **Risk Assessment**: Converts anomaly scores to actionable risk levels
- **Interactive Dashboard**: Streamlit-based visualization with live updates
- **Modular Architecture**: Easy to extend and customize

## Quick Start

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Run the dashboard:
```bash
streamlit run dashboard/app.py
```

3. For command-line monitoring:
```bash
python main.py
```

## Project Structure

```
AI_Threat_Detector/
├── ingestion/          # Data collection modules
├── preprocessing/      # Data normalization and feature extraction
├── ml_models/         # Machine learning inference
├── alerting/          # Risk scoring and alert processing
├── dashboard/         # Streamlit visualization
├── utils/             # Utility functions and threat feeds
└── main.py           # Main orchestrator
```

## Configuration

The system works out-of-the-box with default settings. For production use, consider:
- Adjusting risk thresholds in `alerting/risk_scoring.py`
- Customizing log parsing patterns in `preprocessing/normalize.py`
- Adding external threat feed APIs in `utils/threat_feeds.py`
