
# AI-Driven Cyber Threat Detection System

A real-time cybersecurity monitoring system that uses machine learning to detect anomalies in system logs and metrics.

## 👥 Team Details
**Team Name: AI SQUAD** 

**Members**:  
- Member 1 – Dhruva Vaghela [GSFC University] 
- Member 2 – Krishna Patel [GSFC University] 
- Member 3 – Nisarg Priyadarshi [GSFC University]  
- Member 4 – Laksh Mehra [ITM SLS Baroda University] 

## 🎯 Objective
The objective of this project is to design and implement an **AI-Driven Cyber Threat Detection System** that can:  

- Continuously monitor system logs, processes, and network activity in real time.  
- Apply machine learning models (Isolation Forest, Autoencoders,MLPRegressor) to detect anomalies and unusual behavior.  
- Assign risk scores based on severity thresholds to prioritize alerts effectively.  
- Integrate external threat intelligence sources (e.g., VirusTotal, AbuseIPDB) for enhanced detection.  
- Provide an interactive Streamlit dashboard for live visualization and incident monitoring.  
- Reduce false positives while ensuring faster and more accurate threat detection.  


## Features

- **Real-time Data Ingestion**: Monitors system logs, metrics, and network activity
- **ML-Powered Analysis**: Uses Isolation Forest for anomaly detection
- **Risk Assessment**: Converts anomaly scores to actionable risk levels
- **Interactive Dashboard**: Streamlit-based visualization with live updates
- **Modular Architecture**: Easy to extend and customize

## 🛠️ Tech Stack

- **Language**: Python  
- **Frontend/Dashboard**: Streamlit  
- **Machine Learning**: scikit-learn (Isolation Forest, Autoencoder, MLPRegressor)  
- **Data Processing**: Pandas, NumPy  
- **Visualization**: Plotly  
- **System Monitoring**: psutil, watchdog  
- **Text Processing**: TF-IDF Vectorization (scikit-learn)  
- **External APIs**: requests (VirusTotal, AbuseIPDB integration)  
- **Model Persistence**: joblib  
- **Configuration**: JSON-based config management  
- **Logging**: Python logging with custom formatters  
- **Concurrency**: Threading (multi-threaded real-time processing)  
- **Date/Time**: python-dateutil, pytz  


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
Ai_Threat_Detector/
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
