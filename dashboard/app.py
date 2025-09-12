"""
Streamlit dashboard for real-time cyber threat detection visualization.
Provides interactive charts, alerts, and system monitoring.
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import time
from datetime import datetime, timedelta
import json
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ingestion.log_collector import collect_sample_logs, real_time_log_stream
from ingestion.metrics_collector import collect_all_metrics, detect_anomalous_metrics
from preprocessing.normalize import LogParser, MetricsNormalizer, TextVectorizer, create_combined_features
from ml_models.predict import IsolationForestDetector, EnsembleDetector
from alerting.risk_scoring import RiskScorer, batch_risk_assessment, generate_risk_summary
from alerting.alert_processor import AlertProcessor


# Page configuration
st.set_page_config(
    page_title="AI Cyber Threat Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .alert-high {
        background-color: #ffebee;
        border-left: 4px solid #f44336;
        padding: 1rem;
        border-radius: 0.5rem;
        margin: 0.5rem 0;
    }
    .alert-medium {
        background-color: #fff3e0;
        border-left: 4px solid #ff9800;
        padding: 1rem;
        border-radius: 0.5rem;
        margin: 0.5rem 0;
    }
    .alert-low {
        background-color: #e8f5e8;
        border-left: 4px solid #4caf50;
        padding: 1rem;
        border-radius: 0.5rem;
        margin: 0.5rem 0;
    }
</style>
""", unsafe_allow_html=True)


@st.cache_data(ttl=30)  # Cache for 30 seconds
def load_sample_data():
    """Load sample data for demonstration."""
    # Generate sample logs
    logs = collect_sample_logs()
    
    # Generate sample metrics
    metrics = collect_all_metrics()
    
    return logs, metrics


@st.cache_resource
def initialize_models():
    """Initialize ML models and preprocessors."""
    try:
        # Initialize preprocessors
        log_parser = LogParser()
        metrics_normalizer = MetricsNormalizer()
        text_vectorizer = TextVectorizer(max_features=100)
        
        # Initialize ML model
        ml_model = IsolationForestDetector(contamination=0.1)
        
        # Initialize risk scorer and alert processor with lower threshold
        risk_scorer = RiskScorer()
        alert_processor = AlertProcessor(min_risk_threshold=30.0)
        
        # Create sample training data and fit models
        sample_logs = collect_sample_logs() * 20  # Multiply for more training data
        sample_metrics = [collect_all_metrics() for _ in range(20)]
        
        # Extract features
        log_features = []
        metric_features = []
        log_messages = []
        
        for log in sample_logs:
            features = log_parser.extract_features_from_log(log)
            log_features.append(features)
            log_messages.append(log.get('message', ''))
        
        for metrics in sample_metrics:
            features = metrics_normalizer.extract_features_from_metrics(metrics)
            metric_features.append(features)
        
        # Convert to DataFrames
        log_df = pd.DataFrame(log_features)
        metrics_df = pd.DataFrame(metric_features)
        
        # Fit text vectorizer
        tfidf_matrix, feature_names = text_vectorizer.fit_transform_logs(log_messages)
        
        # Create combined features
        combined_features = create_combined_features(log_df, metrics_df, tfidf_matrix, feature_names)
        
        # Fit ML model
        ml_model.fit(combined_features.select_dtypes(include=[np.number]).fillna(0))
        
        # Fit metrics normalizer
        metrics_normalizer.fit_scalers(metrics_df.select_dtypes(include=[np.number]))
        
        return {
            'log_parser': log_parser,
            'metrics_normalizer': metrics_normalizer,
            'text_vectorizer': text_vectorizer,
            'ml_model': ml_model,
            'risk_scorer': risk_scorer,
            'alert_processor': alert_processor
        }
    
    except Exception as e:
        st.error(f"Error initializing models: {e}")
        return None


def process_real_time_data(models):
    """Process real-time data and generate alerts."""
    try:
        # Get current data - generate multiple samples for better detection
        logs = collect_sample_logs()[:10]  # More samples for demo
        metrics_list = [collect_all_metrics() for _ in range(10)]  # Multiple metric snapshots
        
        # Extract features
        log_features = []
        metric_features = []
        log_messages = []
        
        for log in logs:
            features = models['log_parser'].extract_features_from_log(log)
            log_features.append(features)
            log_messages.append(log.get('message', ''))
        
        for metrics in metrics_list:
            features = models['metrics_normalizer'].extract_features_from_metrics(metrics)
            metric_features.append(features)
        
        # Ensure we have the same number of samples
        min_samples = min(len(log_features), len(metric_features))
        log_features = log_features[:min_samples]
        metric_features = metric_features[:min_samples]
        log_messages = log_messages[:min_samples]
        
        if min_samples == 0:
            return [], [], []
        
        # Convert to DataFrames
        log_df = pd.DataFrame(log_features)
        metrics_df = pd.DataFrame(metric_features)
        
        # Vectorize text
        tfidf_matrix = models['text_vectorizer'].transform_logs(log_messages)
        feature_names = models['text_vectorizer'].vectorizer.get_feature_names_out()
        
        # Create combined features
        combined_features = create_combined_features(log_df, metrics_df, tfidf_matrix, feature_names.tolist())
        
        # Get anomaly scores
        numeric_features = combined_features.select_dtypes(include=[np.number]).fillna(0)
        anomaly_scores = models['ml_model'].predict_anomaly_scores(numeric_features)
        
        # Create assessment data
        assessments = []
        for i in range(len(anomaly_scores)):
            assessment = {
                'anomaly_score': anomaly_scores[i],
                'log_features': log_features[i] if i < len(log_features) else {},
                'metric_features': metric_features[i] if i < len(metric_features) else {},
                'context': {'processing_time': datetime.now()}
            }
            assessments.append(assessment)
        
        # Calculate risk scores
        risk_assessments = batch_risk_assessment(assessments, models['risk_scorer'])
        
        # Process alerts
        alerts = models['alert_processor'].process_risk_assessments(risk_assessments)
        
        return risk_assessments, alerts, metrics
    
    except Exception as e:
        st.error(f"Error processing real-time data: {e}")
        return [], [], []


def create_metrics_dashboard(metrics, key_prefix=""):
    """Create system metrics dashboard."""
    if not metrics:
        st.warning("No metrics data available")
        return
    
    # Create metrics overview
    col1, col2, col3, col4 = st.columns(4)
    
    # Find CPU metrics
    cpu_metric = next((m for m in metrics if m.get('metric_type') == 'cpu'), {})
    memory_metric = next((m for m in metrics if m.get('metric_type') == 'memory'), {})
    disk_metric = next((m for m in metrics if m.get('metric_type') == 'disk'), {})
    network_metric = next((m for m in metrics if m.get('metric_type') == 'network'), {})
    
    with col1:
        cpu_percent = cpu_metric.get('cpu_percent_total', 0)
        st.metric("CPU Usage", f"{cpu_percent:.1f}%", 
                 delta=f"{cpu_percent - 50:.1f}%" if cpu_percent > 50 else None)
    
    with col2:
        memory_percent = memory_metric.get('memory_percent', 0)
        st.metric("Memory Usage", f"{memory_percent:.1f}%",
                 delta=f"{memory_percent - 60:.1f}%" if memory_percent > 60 else None)
    
    with col3:
        disk_partitions = disk_metric.get('disk_partitions', [])
        max_disk = max([p.get('percent', 0) for p in disk_partitions]) if disk_partitions else 0
        st.metric("Disk Usage", f"{max_disk:.1f}%",
                 delta=f"{max_disk - 70:.1f}%" if max_disk > 70 else None)
    
    with col4:
        connections = network_metric.get('active_connections', 0)
        st.metric("Active Connections", f"{connections}",
                 delta=f"{connections - 100}" if connections > 100 else None)
    
    # Create detailed charts
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("System Performance")
        
        # Create performance gauge chart
        fig = go.Figure()
        
        fig.add_trace(go.Indicator(
            mode = "gauge+number+delta",
            value = cpu_percent,
            domain = {'x': [0, 1], 'y': [0, 1]},
            title = {'text': "CPU Usage (%)"},
            delta = {'reference': 50},
            gauge = {
                'axis': {'range': [None, 100]},
                'bar': {'color': "darkblue"},
                'steps': [
                    {'range': [0, 50], 'color': "lightgray"},
                    {'range': [50, 80], 'color': "yellow"},
                    {'range': [80, 100], 'color': "red"}
                ],
                'threshold': {
                    'line': {'color': "red", 'width': 4},
                    'thickness': 0.75,
                    'value': 90
                }
            }
        ))
        
        fig.update_layout(height=300)
        st.plotly_chart(fig, use_container_width=True, key=f"{key_prefix}cpu_gauge_chart")
    
    with col2:
        st.subheader("Memory & Disk Usage")
        
        # Create memory and disk chart
        categories = ['Memory', 'Disk']
        values = [memory_percent, max_disk]
        
        fig = px.bar(
            x=categories,
            y=values,
            title="Resource Usage (%)",
            color=values,
            color_continuous_scale="RdYlBu_r"
        )
        fig.update_layout(height=300, showlegend=False)
        st.plotly_chart(fig, use_container_width=True, key=f"{key_prefix}memory_disk_bar_chart")


def create_alerts_dashboard(alerts, risk_assessments):
    """Create alerts and risk assessment dashboard."""
    st.subheader("🚨 Security Alerts")
    
    if not alerts:
        st.info("No active alerts at this time")
        return
    
    # Alert summary
    col1, col2, col3 = st.columns(3)
    
    with col1:
        critical_alerts = len([a for a in alerts if a.risk_level == 'critical'])
        st.metric("Critical Alerts", critical_alerts, delta=critical_alerts if critical_alerts > 0 else None)
    
    with col2:
        high_alerts = len([a for a in alerts if a.risk_level == 'high'])
        st.metric("High Risk Alerts", high_alerts, delta=high_alerts if high_alerts > 0 else None)
    
    with col3:
        avg_risk = np.mean([a.risk_score for a in alerts]) if alerts else 0
        st.metric("Average Risk Score", f"{avg_risk:.1f}", delta=f"{avg_risk - 50:.1f}" if avg_risk > 50 else None)
    
    # Display individual alerts
    st.subheader("Active Alerts")
    
    for alert in sorted(alerts, key=lambda x: x.risk_score, reverse=True)[:10]:
        risk_class = f"alert-{alert.risk_level}" if alert.risk_level in ['high', 'medium', 'low'] else "alert-high"
        
        st.markdown(f"""
        <div class="{risk_class}">
            <h4>{alert.title}</h4>
            <p><strong>Risk Score:</strong> {alert.risk_score}/100 | 
               <strong>Category:</strong> {alert.threat_category} | 
               <strong>Time:</strong> {alert.timestamp.strftime('%H:%M:%S')}</p>
            <p>{alert.description[:200]}...</p>
        </div>
        """, unsafe_allow_html=True)
    
    # Risk assessment summary
    if risk_assessments:
        st.subheader("Risk Assessment Summary")
        summary = generate_risk_summary(risk_assessments)
        
        col1, col2 = st.columns(2)
        
        with col1:
            # Risk level distribution
            risk_dist = summary.get('risk_distribution', {})
            if risk_dist:
                fig = px.pie(
                    values=list(risk_dist.values()),
                    names=list(risk_dist.keys()),
                    title="Risk Level Distribution"
                )
                st.plotly_chart(fig, use_container_width=True, key="risk_level_pie_chart")
        
        with col2:
            # Threat category distribution
            threat_dist = summary.get('threat_categories', {})
            if threat_dist:
                fig = px.bar(
                    x=list(threat_dist.keys()),
                    y=list(threat_dist.values()),
                    title="Threat Categories"
                )
                fig.update_xaxes(tickangle=45)
                st.plotly_chart(fig, use_container_width=True, key="threat_categories_bar_chart")


def create_logs_dashboard(logs):
    """Create logs monitoring dashboard."""
    st.subheader("📋 System Logs")
    
    if not logs:
        st.info("No recent logs available")
        return
    
    # Logs summary
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Total Logs", len(logs))
    
    with col2:
        error_logs = len([log for log in logs if log.get('priority', '6') in ['0', '1', '2', '3']])
        st.metric("Error/Warning Logs", error_logs)
    
    with col3:
        unique_hosts = len(set(log.get('hostname', 'unknown') for log in logs))
        st.metric("Unique Hosts", unique_hosts)
    
    # Recent logs table
    st.subheader("Recent Log Entries")
    
    # Convert logs to DataFrame for display
    log_data = []
    for log in logs[-20:]:  # Show last 20 logs
        log_data.append({
            'Timestamp': log.get('timestamp', datetime.now()).strftime('%H:%M:%S'),
            'Host': log.get('hostname', 'unknown'),
            'Service': log.get('service', 'unknown'),
            'Message': log.get('message', '')[:100] + '...' if len(log.get('message', '')) > 100 else log.get('message', ''),
            'Priority': log.get('priority', '6')
        })
    
    if log_data:
        df = pd.DataFrame(log_data)
        st.dataframe(df, use_container_width=True)
    
    # Log analysis
    st.subheader("Log Analysis")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Logs by service
        services = [log.get('service', 'unknown') for log in logs]
        service_counts = pd.Series(services).value_counts()
        
        fig = px.bar(
            x=service_counts.index,
            y=service_counts.values,
            title="Logs by Service"
        )
        st.plotly_chart(fig, use_container_width=True, key="logs_by_service_chart")
    
    with col2:
        # Logs by priority
        priorities = [log.get('priority', '6') for log in logs]
        priority_counts = pd.Series(priorities).value_counts()
        
        priority_labels = {
            '0': 'Emergency', '1': 'Alert', '2': 'Critical', '3': 'Error',
            '4': 'Warning', '5': 'Notice', '6': 'Info', '7': 'Debug'
        }
        
        labeled_counts = {priority_labels.get(k, k): v for k, v in priority_counts.items()}
        
        fig = px.pie(
            values=list(labeled_counts.values()),
            names=list(labeled_counts.keys()),
            title="Logs by Priority Level"
        )
        st.plotly_chart(fig, use_container_width=True, key="logs_by_priority_pie_chart")


def main():
    """Main dashboard application."""
    st.title("🛡️ AI-Driven Cyber Threat Detection Dashboard")
    st.markdown("Real-time monitoring and analysis of system security events")
    
    # Sidebar controls
    st.sidebar.title("Dashboard Controls")
    
    # Auto-refresh toggle
    auto_refresh = st.sidebar.checkbox("Auto Refresh (30s)", value=True)
    
    # Refresh button
    if st.sidebar.button("🔄 Refresh Now"):
        st.cache_data.clear()
        st.cache_resource.clear()
    
    # Risk threshold slider
    risk_threshold = st.sidebar.slider("Alert Risk Threshold", 0, 100, 30)
    
    # Initialize models
    with st.spinner("Initializing AI models..."):
        models = initialize_models()
    
    if not models:
        st.error("Failed to initialize models. Please check the logs.")
        return
    
    # Update alert processor threshold
    models['alert_processor'].min_risk_threshold = risk_threshold
    
    # Main dashboard tabs
    tab1,tab2, tab3 = st.tabs(["🏠 Overview", "🚨 Alerts", "📋 Logs"])
    
    # Process real-time data
    with st.spinner("Processing real-time data..."):
        risk_assessments, alerts, metrics = process_real_time_data(models)
    
    # Load sample logs for display
    logs, _ = load_sample_data()
    
    with tab1:
        st.header("System Overview")
        
        # Key metrics row
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric("System Status", "🟢 Online", delta="Monitoring Active")
        
        with col2:
            alert_count = len(alerts)
            st.metric("Active Alerts", alert_count, delta=f"+{alert_count}" if alert_count > 0 else None)
        
        with col3:
            avg_risk = np.mean([ra['risk_assessment']['risk_score'] for ra in risk_assessments]) if risk_assessments else 0
            st.metric("Average Risk", f"{avg_risk:.1f}", delta=f"{avg_risk - 30:.1f}" if avg_risk > 30 else None)
        
        with col4:
            anomaly_count = len([ra for ra in risk_assessments if ra['anomaly_score'] > 0.5])
            st.metric("Anomalies Detected", anomaly_count, delta=f"+{anomaly_count}" if anomaly_count > 0 else None)
        
        # Recent activity
        st.subheader("Recent Activity")
        
        if risk_assessments:
            # Create timeline chart
            timeline_data = []
            for ra in risk_assessments[-10:]:  # Last 10 events
                timeline_data.append({
                    'Time': ra['risk_assessment']['timestamp'],
                    'Risk Score': ra['risk_assessment']['risk_score'],
                    'Category': ra['risk_assessment']['threat_category']
                })
            
            if timeline_data:
                df = pd.DataFrame(timeline_data)
                fig = px.line(
                    df, 
                    x='Time', 
                    y='Risk Score',
                    color='Category',
                    title="Risk Score Timeline",
                    markers=True
                )
                fig.update_traces(line=dict(width=3), marker=dict(size=8))
                st.plotly_chart(fig, use_container_width=True, key="risk_timeline_chart")
        
        # System health indicators
        st.subheader("System Health")
        create_metrics_dashboard(metrics, key_prefix="overview_")
    
    # with tab2:
    #     st.header("System Metrics")
    #     create_metrics_dashboard(metrics, key_prefix="metrics_")
        
    #     # Additional metrics details
    #     if metrics:
    #         st.subheader("Detailed Metrics")
            
    #         # Create expandable sections for each metric type
    #         for metric in metrics:
    #             metric_type = metric.get('metric_type', 'unknown')
                
    #             with st.expander(f"{metric_type.title()} Metrics"):
    #                 # Display metric data as JSON
    #                 display_data = {k: v for k, v in metric.items() if k != 'timestamp'}
    #                 st.json(display_data)
    
    with tab2:
        st.header("Security Alerts")
        create_alerts_dashboard(alerts, risk_assessments)
        
        # Alert management section
        if alerts:
            st.subheader("Alert Management")
            
            selected_alert = st.selectbox(
                "Select Alert to Manage",
                options=[f"{alert.alert_id}: {alert.title}" for alert in alerts],
                index=0
            )
            
            if selected_alert:
                alert_id = selected_alert.split(':')[0]
                alert = next((a for a in alerts if a.alert_id == alert_id), None)
                
                # if alert:
                #     col1, col2, col3 = st.columns(3)
                    
                #     with col1:
                #         if st.button("✅ Acknowledge"):
                #             alert.acknowledge("dashboard_user", "Acknowledged via dashboard")
                #             st.success("Alert acknowledged!")
                    
                #     with col2:
                #         if st.button("🔍 Investigate"):
                #             alert.start_investigation("dashboard_user")
                #             st.success("Investigation started!")
                    
                #     with col3:
                #         if st.button("✅ Resolve"):
                #             alert.resolve("dashboard_user", "Resolved via dashboard")
                #             st.success("Alert resolved!")
    
    with tab3:
        st.header("System Logs")
        create_logs_dashboard(logs)
    
    # Auto-refresh functionality
    if auto_refresh:
        time.sleep(30)
        st.rerun()


if __name__ == "__main__":
    main()
