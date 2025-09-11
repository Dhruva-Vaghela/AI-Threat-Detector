"""
Main orchestrator for the AI-Driven Cyber Threat Detection system.
Coordinates all components for real-time threat monitoring and analysis.
"""

import sys
import os
import time
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import argparse
import signal

# Add project root to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from ingestion.log_collector import real_time_log_stream, collect_sample_logs
from ingestion.metrics_collector import real_time_metrics_stream, collect_all_metrics
from preprocessing.normalize import LogParser, MetricsNormalizer, TextVectorizer, create_combined_features
from ml_models.predict import IsolationForestDetector, EnsembleDetector, save_model, load_model
from alerting.risk_scoring import RiskScorer, batch_risk_assessment, generate_risk_summary
from alerting.alert_processor import AlertProcessor
from utils.helpers import setup_logging, load_config, save_config, ensure_directory
from utils.threat_feeds import ThreatFeedAggregator
import pandas as pd
import numpy as np


class ThreatDetectionOrchestrator:
    """Main orchestrator for the threat detection system."""
    
    def __init__(self, config_path: str = "config.json"):
        """
        Initialize the threat detection orchestrator.
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = config_path
        self.config = self._load_or_create_config()
        
        # Setup logging
        self.logger = setup_logging(
            log_level=self.config.get('log_level', 'INFO'),
            log_file=self.config.get('log_file', 'logs/threat_detector.log')
        )
        
        # Initialize components
        self.log_parser = LogParser()
        self.metrics_normalizer = MetricsNormalizer()
        self.text_vectorizer = TextVectorizer(max_features=self.config.get('tfidf_max_features', 500))
        self.ml_model = None
        self.risk_scorer = RiskScorer()
        self.alert_processor = AlertProcessor(
            min_risk_threshold=self.config.get('min_risk_threshold', 70.0)
        )
        self.threat_aggregator = ThreatFeedAggregator()
        
        # Runtime state
        self.running = False
        self.threads = []
        self.data_buffer = {
            'logs': [],
            'metrics': [],
            'processed_events': []
        }
        self.buffer_lock = threading.Lock()
        
        # Statistics
        self.stats = {
            'start_time': None,
            'logs_processed': 0,
            'metrics_processed': 0,
            'alerts_generated': 0,
            'threats_detected': 0
        }
        
        self.logger.info("Threat Detection Orchestrator initialized")
    
    def _load_or_create_config(self) -> Dict:
        """Load configuration or create default."""
        default_config = {
            'log_level': 'INFO',
            'log_file': 'logs/threat_detector.log',
            'model_path': 'models/threat_model.pkl',
            'min_risk_threshold': 70.0,
            'tfidf_max_features': 500,
            'processing_interval': 30,
            'buffer_size': 1000,
            'auto_train': True,
            'training_interval_hours': 24,
            'data_retention_days': 30,
            'enable_threat_feeds': True,
            'dashboard_port': 8501
        }
        
        if os.path.exists(self.config_path):
            try:
                config = load_config(self.config_path)
                # Merge with defaults for missing keys
                for key, value in default_config.items():
                    if key not in config:
                        config[key] = value
                return config
            except Exception as e:
                print(f"Error loading config, using defaults: {e}")
        
        # Save default config
        save_config(default_config, self.config_path)
        return default_config
    
    def initialize_ml_model(self, force_retrain: bool = False):
        """Initialize or load the ML model."""
        model_path = self.config['model_path']
        
        if os.path.exists(model_path) and not force_retrain:
            try:
                self.ml_model = load_model(model_path)
                
                # Try to load preprocessors
                preprocessor_path = model_path.replace('.pkl', '_preprocessors.pkl')
                if os.path.exists(preprocessor_path):
                    from preprocessing.normalize import load_preprocessors
                    self.log_parser, self.metrics_normalizer, self.text_vectorizer = load_preprocessors(preprocessor_path)
                    self.logger.info(f"Loaded model and preprocessors from {model_path}")
                else:
                    self.logger.warning("Preprocessors not found, will retrain")
                    self._train_model()
                return
            except Exception as e:
                self.logger.warning(f"Failed to load model: {e}, will train new model")
        
        # Train new model
        self.logger.info("Training new ML model...")
        self._train_model()
    
    def _train_model(self):
        """Train the ML model with sample data."""
        try:
            # Generate training data
            training_logs = collect_sample_logs() * 50  # More training data
            training_metrics = [collect_all_metrics() for _ in range(50)]
            
            # Extract features
            log_features = []
            metric_features = []
            log_messages = []
            
            for log in training_logs:
                features = self.log_parser.extract_features_from_log(log)
                log_features.append(features)
                log_messages.append(log.get('message', ''))
            
            for metrics in training_metrics:
                features = self.metrics_normalizer.extract_features_from_metrics(metrics)
                metric_features.append(features)
            
            # Convert to DataFrames
            log_df = pd.DataFrame(log_features)
            metrics_df = pd.DataFrame(metric_features)
            
            # Fit text vectorizer
            tfidf_matrix, feature_names = self.text_vectorizer.fit_transform_logs(log_messages)
            
            # Create combined features
            combined_features = create_combined_features(log_df, metrics_df, tfidf_matrix, feature_names)
            
            # Initialize and train ML model
            self.ml_model = EnsembleDetector()
            numeric_features = combined_features.select_dtypes(include=[np.number]).fillna(0)
            self.ml_model.fit(numeric_features)
            
            # Fit metrics normalizer
            self.metrics_normalizer.fit_scalers(metrics_df.select_dtypes(include=[np.number]))
            
            # Save model and preprocessors
            ensure_directory(os.path.dirname(self.config['model_path']))
            save_model(self.ml_model, self.config['model_path'])
            
            # Save preprocessors separately
            preprocessor_path = self.config['model_path'].replace('.pkl', '_preprocessors.pkl')
            from preprocessing.normalize import save_preprocessors
            save_preprocessors(self.log_parser, self.metrics_normalizer, self.text_vectorizer, preprocessor_path)
            
            self.logger.info("ML model training completed successfully")
            
        except Exception as e:
            self.logger.error(f"Error training ML model: {e}")
            # Fallback to simple model
            self.ml_model = IsolationForestDetector()
            self.logger.warning("Using fallback Isolation Forest model")
    
    def start_monitoring(self):
        """Start real-time monitoring."""
        if self.running:
            self.logger.warning("Monitoring already running")
            return
        
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        # Initialize ML model if not already done
        if self.ml_model is None:
            self.initialize_ml_model()
        
        self.logger.info("Starting real-time threat monitoring...")
        
        # Start data collection threads
        log_thread = threading.Thread(target=self._log_collection_worker, daemon=True)
        metrics_thread = threading.Thread(target=self._metrics_collection_worker, daemon=True)
        processing_thread = threading.Thread(target=self._processing_worker, daemon=True)
        
        self.threads.extend([log_thread, metrics_thread, processing_thread])
        
        for thread in self.threads:
            thread.start()
        
        self.logger.info("All monitoring threads started")
    
    def stop_monitoring(self):
        """Stop real-time monitoring."""
        if not self.running:
            return
        
        self.logger.info("Stopping threat monitoring...")
        self.running = False
        
        # Wait for threads to finish
        for thread in self.threads:
            thread.join(timeout=5)
        
        self.threads.clear()
        self.logger.info("Threat monitoring stopped")
    
    def _log_collection_worker(self):
        """Worker thread for log collection."""
        self.logger.info("Log collection worker started")
        
        try:
            for logs in real_time_log_stream():
                if not self.running:
                    break
                
                with self.buffer_lock:
                    self.data_buffer['logs'].extend(logs)
                    # Keep buffer size manageable
                    if len(self.data_buffer['logs']) > self.config['buffer_size']:
                        self.data_buffer['logs'] = self.data_buffer['logs'][-self.config['buffer_size']:]
                
                self.stats['logs_processed'] += len(logs)
                
        except Exception as e:
            self.logger.error(f"Error in log collection worker: {e}")
    
    def _metrics_collection_worker(self):
        """Worker thread for metrics collection."""
        self.logger.info("Metrics collection worker started")
        
        try:
            for metrics in real_time_metrics_stream(interval=self.config['processing_interval']):
                if not self.running:
                    break
                
                with self.buffer_lock:
                    self.data_buffer['metrics'].append(metrics)
                    # Keep buffer size manageable
                    if len(self.data_buffer['metrics']) > self.config['buffer_size'] // 10:
                        self.data_buffer['metrics'] = self.data_buffer['metrics'][-(self.config['buffer_size'] // 10):]
                
                self.stats['metrics_processed'] += 1
                
        except Exception as e:
            self.logger.error(f"Error in metrics collection worker: {e}")
    
    def _processing_worker(self):
        """Worker thread for data processing and threat detection."""
        self.logger.info("Processing worker started")
        
        while self.running:
            try:
                time.sleep(self.config['processing_interval'])
                
                # Get current data
                with self.buffer_lock:
                    current_logs = self.data_buffer['logs'][-50:]  # Process last 50 logs
                    current_metrics = self.data_buffer['metrics'][-5:]  # Process last 5 metric sets
                
                if not current_logs or not current_metrics:
                    continue
                
                # Process data
                events = self._process_current_data(current_logs, current_metrics)
                
                if events:
                    with self.buffer_lock:
                        self.data_buffer['processed_events'].extend(events)
                    
                    self.logger.info(f"Processed {len(events)} events, generated {len([e for e in events if e.get('alert_created', False)])} alerts")
                
            except Exception as e:
                self.logger.error(f"Error in processing worker: {e}")
    
    def _process_current_data(self, logs: List[Dict], metrics: List[List[Dict]]) -> List[Dict]:
        """Process current data and generate alerts."""
        try:
            if not logs or not metrics or self.ml_model is None:
                return []
            
            # Extract features
            log_features = []
            log_messages = []
            
            for log in logs:
                features = self.log_parser.extract_features_from_log(log)
                log_features.append(features)
                log_messages.append(log.get('message', ''))
            
            # Use the most recent metrics
            latest_metrics = metrics[-1] if metrics else []
            metric_features = []
            
            if latest_metrics:
                features = self.metrics_normalizer.extract_features_from_metrics(latest_metrics)
                metric_features = [features] * len(log_features)  # Replicate for each log
            else:
                metric_features = [{}] * len(log_features)
            
            # Ensure we have the same number of samples
            min_samples = min(len(log_features), len(metric_features))
            if min_samples == 0:
                return []
            
            log_features = log_features[:min_samples]
            metric_features = metric_features[:min_samples]
            log_messages = log_messages[:min_samples]
            
            # Convert to DataFrames
            log_df = pd.DataFrame(log_features)
            metrics_df = pd.DataFrame(metric_features)
            
            # Vectorize text
            tfidf_matrix = self.text_vectorizer.transform_logs(log_messages)
            feature_names = self.text_vectorizer.vectorizer.get_feature_names_out()
            
            # Create combined features
            combined_features = create_combined_features(log_df, metrics_df, tfidf_matrix, feature_names.tolist())
            
            # Get anomaly scores - ensure consistent feature count
            numeric_features = combined_features.select_dtypes(include=[np.number]).fillna(0)
            
            # Handle feature dimension mismatch
            expected_features = getattr(self.ml_model, 'n_features_', None)
            if hasattr(self.ml_model, 'models') and len(self.ml_model.models) > 0:
                # For ensemble models, get from first model
                first_model = self.ml_model.models[0]
                if hasattr(first_model, 'model') and hasattr(first_model.model, 'n_features_in_'):
                    expected_features = first_model.model.n_features_in_
            
            if expected_features and numeric_features.shape[1] != expected_features:
                # Pad or truncate features to match expected dimensions
                if numeric_features.shape[1] < expected_features:
                    # Pad with zeros
                    padding = np.zeros((numeric_features.shape[0], expected_features - numeric_features.shape[1]))
                    numeric_features = np.hstack([numeric_features.values, padding])
                else:
                    # Truncate
                    numeric_features = numeric_features.iloc[:, :expected_features]
            
            anomaly_scores = self.ml_model.predict_anomaly_scores(numeric_features)
            
            # Create assessment data
            assessments = []
            for i in range(len(anomaly_scores)):
                assessment = {
                    'anomaly_score': anomaly_scores[i],
                    'log_features': log_features[i],
                    'metric_features': metric_features[i],
                    'context': {'processing_time': datetime.now()}
                }
                assessments.append(assessment)
            
            # Calculate risk scores
            risk_assessments = batch_risk_assessment(assessments, self.risk_scorer)
            
            # Process alerts
            alerts = self.alert_processor.process_risk_assessments(risk_assessments)
            self.stats['alerts_generated'] += len(alerts)
            
            # Add threat intelligence if enabled
            if self.config.get('enable_threat_feeds', True):
                for assessment in risk_assessments:
                    log_message = assessment.get('log_features', {}).get('message', '')
                    if log_message:
                        threat_analysis = self.threat_aggregator.analyze_log_for_threats(log_message)
                        assessment['threat_intelligence'] = threat_analysis
                        
                        if threat_analysis.get('threat_score', 0) > 50:
                            self.stats['threats_detected'] += 1
            
            # Mark events with alerts
            for i, assessment in enumerate(risk_assessments):
                assessment['alert_created'] = i < len(alerts)
                assessment['timestamp'] = datetime.now()
            
            return risk_assessments
            
        except Exception as e:
            self.logger.error(f"Error processing data: {e}")
            return []
    
    def get_status(self) -> Dict:
        """Get current system status."""
        uptime = datetime.now() - self.stats['start_time'] if self.stats['start_time'] else timedelta(0)
        
        return {
            'running': self.running,
            'uptime': str(uptime),
            'statistics': self.stats.copy(),
            'buffer_sizes': {
                'logs': len(self.data_buffer['logs']),
                'metrics': len(self.data_buffer['metrics']),
                'processed_events': len(self.data_buffer['processed_events'])
            },
            'model_loaded': self.ml_model is not None,
            'active_threads': len([t for t in self.threads if t.is_alive()])
        }
    
    def get_recent_events(self, limit: int = 50) -> List[Dict]:
        """Get recent processed events."""
        with self.buffer_lock:
            return self.data_buffer['processed_events'][-limit:]
    
    def get_active_alerts(self) -> List:
        """Get active alerts."""
        return self.alert_processor.get_active_alerts()


def signal_handler(signum, frame):
    """Handle shutdown signals."""
    print("\nReceived shutdown signal, stopping...")
    global orchestrator
    if 'orchestrator' in globals():
        orchestrator.stop_monitoring()
    sys.exit(0)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="AI-Driven Cyber Threat Detection System")
    parser.add_argument('--config', default='config.json', help='Configuration file path')
    parser.add_argument('--mode', choices=['monitor', 'train', 'test', 'dashboard'], 
                       default='monitor', help='Operation mode')
    parser.add_argument('--duration', type=int, help='Monitoring duration in seconds')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Setup signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Initialize orchestrator
    global orchestrator
    orchestrator = ThreatDetectionOrchestrator(args.config)
    
    if args.verbose:
        orchestrator.config['log_level'] = 'DEBUG'
        orchestrator.logger.setLevel('DEBUG')
    
    try:
        if args.mode == 'train':
            print("Training ML model...")
            orchestrator.initialize_ml_model(force_retrain=True)
            print("Model training completed!")
            
        elif args.mode == 'test':
            print("Running system test...")
            orchestrator.initialize_ml_model()
            
            # Process some sample data
            logs = collect_sample_logs()
            metrics = collect_all_metrics()
            events = orchestrator._process_current_data(logs, [metrics])
            
            print(f"Processed {len(events)} events")
            for event in events[:5]:  # Show first 5 events
                risk_data = event.get('risk_assessment', {})
                print(f"  Risk Score: {risk_data.get('risk_score', 0):.1f}, "
                      f"Category: {risk_data.get('threat_category', 'unknown')}")
            
        elif args.mode == 'dashboard':
            print("Starting dashboard...")
            print("Run: streamlit run dashboard/app.py")
            
        else:  # monitor mode
            print("Starting real-time threat monitoring...")
            print("Press Ctrl+C to stop")
            
            orchestrator.start_monitoring()
            
            # Monitor for specified duration or indefinitely
            start_time = time.time()
            
            try:
                while orchestrator.running:
                    time.sleep(10)  # Status update interval
                    
                    status = orchestrator.get_status()
                    print(f"Status: {status['statistics']['logs_processed']} logs, "
                          f"{status['statistics']['alerts_generated']} alerts, "
                          f"uptime: {status['uptime']}")
                    
                    # Check duration limit
                    if args.duration and (time.time() - start_time) >= args.duration:
                        print(f"Monitoring duration ({args.duration}s) reached")
                        break
                        
            except KeyboardInterrupt:
                pass
            
            orchestrator.stop_monitoring()
            
            # Final statistics
            final_status = orchestrator.get_status()
            print("\nFinal Statistics:")
            for key, value in final_status['statistics'].items():
                print(f"  {key}: {value}")
    
    except Exception as e:
        print(f"Error: {e}")
        if orchestrator.running:
            orchestrator.stop_monitoring()
        sys.exit(1)


if __name__ == "__main__":
    main()
