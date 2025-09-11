# AI-Driven Cyber Threat Detection System - Usage Guide

## Quick Start

### 1. Install Dependencies
```bash
cd AI_Threat_Detector
pip install -r requirements.txt
```

### 2. Run the Dashboard (Recommended)
```bash
streamlit run dashboard/app.py
```
Access the dashboard at: http://localhost:8501

### 3. Command Line Monitoring
```bash
# Start real-time monitoring
python main.py --mode monitor

# Train the ML model
python main.py --mode train

# Run system test
python main.py --mode test

# Monitor for specific duration (60 seconds)
python main.py --mode monitor --duration 60 --verbose
```

## System Components

### 📊 **Data Ingestion**
- **Log Collection**: Monitors system logs (Linux syslog, Windows Event logs)
- **Metrics Collection**: Tracks CPU, memory, disk, network usage
- **Network Monitoring**: Optional packet capture and analysis

### 🔧 **Preprocessing**
- **Log Parsing**: Extracts threat indicators from log messages
- **Text Vectorization**: TF-IDF with 500 features max
- **Metrics Normalization**: StandardScaler for numeric features

### 🤖 **ML Analysis**
- **Isolation Forest**: Primary anomaly detection model
- **Autoencoder**: Secondary neural network model
- **Ensemble**: Combines multiple models for better accuracy

### ⚠️ **Risk Assessment**
- **Risk Scoring**: 0-100 scale with threat categorization
- **Alert Processing**: Deduplication and prioritization
- **Threat Intelligence**: Integration with external feeds

### 📈 **Visualization**
- **Real-time Dashboard**: Live metrics and alerts
- **Interactive Charts**: Plotly-based visualizations
- **Alert Management**: Acknowledge, investigate, resolve

## Configuration

Edit `config.json` to customize:

```json
{
  "min_risk_threshold": 70.0,
  "processing_interval": 30,
  "enable_threat_feeds": true,
  "log_level": "INFO"
}
```

## API Integration

### Threat Intelligence APIs
To enable real threat intelligence feeds, add API keys to `config.json`:

```json
{
  "threat_intelligence": {
    "virustotal_api_key": "your_vt_api_key",
    "abuseipdb_api_key": "your_abuseipdb_key"
  }
}
```

## Example Usage Scenarios

### 1. Security Operations Center (SOC)
```bash
# Start monitoring with dashboard
streamlit run dashboard/app.py &
python main.py --mode monitor
```

### 2. Incident Response
```bash
# High sensitivity monitoring
python main.py --mode monitor --verbose
# Check recent events in dashboard
```

### 3. Threat Hunting
```bash
# Test specific log patterns
python main.py --mode test
# Analyze results in dashboard
```

### 4. Model Training
```bash
# Retrain with new data
python main.py --mode train
```

## Understanding Alerts

### Risk Levels
- **Critical (90-100)**: Immediate action required
- **High (70-89)**: Investigate within 1 hour
- **Medium (40-69)**: Review within 4 hours
- **Low (0-39)**: Monitor for patterns

### Threat Categories
- **Authentication**: Failed logins, brute force
- **Network Intrusion**: SQL injection, XSS, port scans
- **Malware**: Virus signatures, suspicious files
- **Data Exfiltration**: Unusual data transfers
- **Privilege Escalation**: Admin access attempts
- **System Anomaly**: Resource usage spikes

## Troubleshooting

### Common Issues

1. **Permission Errors**
   ```bash
   # Run with appropriate permissions for log access
   sudo python main.py --mode monitor
   ```

2. **Model Training Fails**
   ```bash
   # Clear cache and retrain
   rm -rf models/
   python main.py --mode train
   ```

3. **Dashboard Not Loading**
   ```bash
   # Check Streamlit installation
   pip install --upgrade streamlit
   streamlit run dashboard/app.py --server.port 8502
   ```

4. **High Memory Usage**
   - Reduce `buffer_size` in config.json
   - Lower `tfidf_max_features`
   - Increase `processing_interval`

### Log Files
- Main log: `logs/threat_detector.log`
- Dashboard logs: Check Streamlit console output

## Performance Tuning

### For High-Volume Environments
```json
{
  "buffer_size": 5000,
  "processing_interval": 10,
  "tfidf_max_features": 1000,
  "min_risk_threshold": 80.0
}
```

### For Resource-Constrained Systems
```json
{
  "buffer_size": 100,
  "processing_interval": 60,
  "tfidf_max_features": 100,
  "enable_threat_feeds": false
}
```

## Integration Examples

### SIEM Integration
```python
from alerting.alert_processor import AlertProcessor

processor = AlertProcessor()
alerts = processor.get_active_alerts()

# Send to SIEM
for alert in alerts:
    send_to_siem(alert.to_dict())
```

### Custom Threat Feeds
```python
from utils.threat_feeds import ThreatIntelligence

class CustomThreatFeed(ThreatIntelligence):
    def lookup_ip(self, ip):
        # Your custom logic
        return {"malicious": False}
```

## Security Considerations

1. **API Keys**: Store securely, never commit to version control
2. **Log Access**: Ensure appropriate file permissions
3. **Network Monitoring**: Requires elevated privileges
4. **Data Retention**: Configure based on compliance requirements

## Support

For issues or questions:
1. Check logs in `logs/threat_detector.log`
2. Run with `--verbose` flag for detailed output
3. Test individual components with `--mode test`
4. Review configuration in `config.json`
