"""
Data preprocessing and normalization module for cyber threat detection.
Handles log parsing, text vectorization, and metric scaling.
"""

import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler, LabelEncoder
from datetime import datetime, timedelta
import re
import json
from typing import List, Dict, Tuple, Optional
import pickle
import os


class LogParser:
    """Parse and extract features from log messages."""
    
    def __init__(self):
        # Common threat indicators in log messages
        self.threat_patterns = {
            'failed_login': r'(failed|failure|invalid|incorrect).*(login|authentication|auth|password)',
            'brute_force': r'(multiple|repeated|excessive).*(attempt|fail|error)',
            'sql_injection': r'(select|union|insert|delete|drop|exec|script|alert)',
            'xss_attempt': r'(<script|javascript:|onload=|onerror=)',
            'directory_traversal': r'(\.\./|\.\.\\|/etc/passwd|/windows/system32)',
            'suspicious_user_agent': r'(bot|crawler|scanner|nikto|sqlmap|nmap)',
            'port_scan': r'(port.scan|connection.refused|timeout)',
            'malware_signature': r'(virus|trojan|malware|backdoor|rootkit)',
            'privilege_escalation': r'(sudo|su |admin|root|privilege)',
            'data_exfiltration': r'(download|export|backup|copy|transfer).*large'
        }
        
        # IP address pattern
        self.ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        
        # Common log severity levels
        self.severity_mapping = {
            'emergency': 0, 'emerg': 0,
            'alert': 1,
            'critical': 2, 'crit': 2,
            'error': 3, 'err': 3,
            'warning': 4, 'warn': 4,
            'notice': 5,
            'info': 6, 'information': 6,
            'debug': 7
        }
    
    def extract_features_from_log(self, log_entry: Dict) -> Dict:
        """
        Extract structured features from a log entry.
        
        Args:
            log_entry: Dictionary containing log information
            
        Returns:
            Dictionary with extracted features
        """
        features = {}
        message = log_entry.get('message', '').lower()
        
        # Basic log information
        features['timestamp'] = log_entry.get('timestamp', datetime.now())
        features['hostname'] = log_entry.get('hostname', 'unknown')
        features['service'] = log_entry.get('service', 'unknown')
        features['source'] = log_entry.get('source', 'unknown')
        
        # Message length and complexity
        features['message_length'] = len(message)
        features['word_count'] = len(message.split())
        features['unique_chars'] = len(set(message))
        
        # Extract IP addresses
        ip_addresses = re.findall(self.ip_pattern, message)
        features['ip_count'] = len(ip_addresses)
        features['unique_ips'] = len(set(ip_addresses))
        features['has_private_ip'] = any(
            ip.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', 
                          '172.19.', '172.20.', '172.21.', '172.22.', '172.23.',
                          '172.24.', '172.25.', '172.26.', '172.27.', '172.28.',
                          '172.29.', '172.30.', '172.31.', '127.'))
            for ip in ip_addresses
        )
        
        # Threat pattern matching
        threat_scores = {}
        for threat_type, pattern in self.threat_patterns.items():
            matches = len(re.findall(pattern, message, re.IGNORECASE))
            threat_scores[f'threat_{threat_type}'] = matches
            features[f'has_{threat_type}'] = matches > 0
        
        features.update(threat_scores)
        
        # Severity scoring
        priority = str(log_entry.get('priority', '6')).lower()
        features['severity_numeric'] = self.severity_mapping.get(priority, 6)
        features['is_high_severity'] = features['severity_numeric'] <= 3
        
        # Time-based features
        timestamp = features['timestamp']
        if isinstance(timestamp, datetime):
            features['hour_of_day'] = timestamp.hour
            features['day_of_week'] = timestamp.weekday()
            features['is_weekend'] = timestamp.weekday() >= 5
            features['is_business_hours'] = 9 <= timestamp.hour <= 17
        
        # Special characters and suspicious patterns
        features['special_char_count'] = len(re.findall(r'[^a-zA-Z0-9\s]', message))
        features['has_base64'] = bool(re.search(r'[A-Za-z0-9+/]{20,}={0,2}', message))
        features['has_hex'] = bool(re.search(r'0x[0-9a-fA-F]+', message))
        features['has_url'] = bool(re.search(r'https?://', message))
        
        return features


class MetricsNormalizer:
    """Normalize and scale system metrics for ML processing."""
    
    def __init__(self):
        self.scalers = {}
        self.is_fitted = False
    
    def extract_features_from_metrics(self, metrics_list: List[Dict]) -> Dict:
        """
        Extract and flatten features from system metrics.
        
        Args:
            metrics_list: List of metric dictionaries
            
        Returns:
            Dictionary with flattened metric features
        """
        features = {'timestamp': datetime.now()}
        
        for metric in metrics_list:
            metric_type = metric.get('metric_type', 'unknown')
            
            if metric_type == 'cpu':
                features.update({
                    'cpu_percent_total': metric.get('cpu_percent_total', 0),
                    'cpu_frequency_mhz': metric.get('cpu_frequency_mhz', 0),
                    'cpu_core_count': metric.get('cpu_core_count', 1),
                    'load_average_1min': metric.get('load_average', [0, 0, 0])[0],
                    'load_average_5min': metric.get('load_average', [0, 0, 0])[1],
                    'load_average_15min': metric.get('load_average', [0, 0, 0])[2]
                })
            
            elif metric_type == 'memory':
                features.update({
                    'memory_total_gb': metric.get('memory_total_gb', 0),
                    'memory_used_gb': metric.get('memory_used_gb', 0),
                    'memory_percent': metric.get('memory_percent', 0),
                    'swap_total_gb': metric.get('swap_total_gb', 0),
                    'swap_used_gb': metric.get('swap_used_gb', 0),
                    'swap_percent': metric.get('swap_percent', 0)
                })
            
            elif metric_type == 'disk':
                # Aggregate disk metrics
                partitions = metric.get('disk_partitions', [])
                if partitions:
                    total_disk_gb = sum(p.get('total_gb', 0) for p in partitions)
                    used_disk_gb = sum(p.get('used_gb', 0) for p in partitions)
                    max_disk_percent = max(p.get('percent', 0) for p in partitions)
                    
                    features.update({
                        'disk_total_gb': total_disk_gb,
                        'disk_used_gb': used_disk_gb,
                        'disk_max_percent': max_disk_percent,
                        'disk_partition_count': len(partitions),
                        'disk_io_read_bytes': metric.get('disk_io_read_bytes', 0),
                        'disk_io_write_bytes': metric.get('disk_io_write_bytes', 0)
                    })
            
            elif metric_type == 'network':
                features.update({
                    'network_bytes_sent': metric.get('total_bytes_sent', 0),
                    'network_bytes_recv': metric.get('total_bytes_recv', 0),
                    'network_active_connections': metric.get('active_connections', 0),
                    'network_interface_count': len(metric.get('interfaces', {}))
                })
            
            elif metric_type == 'processes':
                features.update({
                    'total_processes': metric.get('total_processes', 0)
                })
                
                # Top CPU process info
                top_cpu = metric.get('top_cpu_processes', [])
                if top_cpu:
                    features['top_process_cpu_percent'] = top_cpu[0].get('cpu_percent', 0)
                
                # Top memory process info
                top_memory = metric.get('top_memory_processes', [])
                if top_memory:
                    features['top_process_memory_percent'] = top_memory[0].get('memory_percent', 0)
        
        return features
    
    def fit_scalers(self, features_df: pd.DataFrame):
        """
        Fit scalers on training data.
        
        Args:
            features_df: DataFrame with metric features
        """
        numeric_columns = features_df.select_dtypes(include=[np.number]).columns
        
        for column in numeric_columns:
            if column != 'timestamp':
                scaler = StandardScaler()
                scaler.fit(features_df[[column]].fillna(0))
                self.scalers[column] = scaler
        
        self.is_fitted = True
    
    def transform_features(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """
        Scale numeric features using fitted scalers.
        
        Args:
            features_df: DataFrame with metric features
            
        Returns:
            DataFrame with scaled features
        """
        if not self.is_fitted:
            print("Warning: Scalers not fitted. Fitting on current data.")
            self.fit_scalers(features_df)
        
        scaled_df = features_df.copy()
        
        for column, scaler in self.scalers.items():
            if column in scaled_df.columns:
                scaled_df[column] = scaler.transform(scaled_df[[column]].fillna(0))
        
        return scaled_df


class TextVectorizer:
    """Vectorize log text using TF-IDF."""
    
    def __init__(self, max_features: int = 500):
        self.vectorizer = TfidfVectorizer(
            max_features=max_features,
            stop_words='english',
            lowercase=True,
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.95
        )
        self.is_fitted = False
    
    def fit_transform_logs(self, log_messages: List[str]) -> Tuple[np.ndarray, List[str]]:
        """
        Fit vectorizer and transform log messages.
        
        Args:
            log_messages: List of log message strings
            
        Returns:
            Tuple of (feature matrix, feature names)
        """
        # Clean and preprocess messages
        cleaned_messages = [self._clean_message(msg) for msg in log_messages]
        
        # Fit and transform
        tfidf_matrix = self.vectorizer.fit_transform(cleaned_messages)
        feature_names = self.vectorizer.get_feature_names_out()
        
        self.is_fitted = True
        return tfidf_matrix.toarray(), feature_names.tolist()
    
    def transform_logs(self, log_messages: List[str]) -> np.ndarray:
        """
        Transform log messages using fitted vectorizer.
        
        Args:
            log_messages: List of log message strings
            
        Returns:
            Feature matrix
        """
        if not self.is_fitted:
            raise ValueError("Vectorizer not fitted. Call fit_transform_logs first.")
        
        cleaned_messages = [self._clean_message(msg) for msg in log_messages]
        tfidf_matrix = self.vectorizer.transform(cleaned_messages)
        return tfidf_matrix.toarray()
    
    def _clean_message(self, message: str) -> str:
        """Clean and normalize log message text."""
        if not isinstance(message, str):
            return ""
        
        # Convert to lowercase
        message = message.lower()
        
        # Replace IP addresses with placeholder
        message = re.sub(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', 'IP_ADDRESS', message)
        
        # Replace timestamps with placeholder
        message = re.sub(r'\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}', 'TIMESTAMP', message)
        
        # Replace numbers with placeholder
        message = re.sub(r'\b\d+\b', 'NUMBER', message)
        
        # Remove special characters but keep spaces
        message = re.sub(r'[^\w\s]', ' ', message)
        
        # Remove extra whitespace
        message = ' '.join(message.split())
        
        return message


def create_combined_features(log_features: pd.DataFrame, 
                           metric_features: pd.DataFrame,
                           tfidf_features: np.ndarray,
                           tfidf_feature_names: List[str]) -> pd.DataFrame:
    """
    Combine log features, metric features, and TF-IDF features into a single DataFrame.
    
    Args:
        log_features: DataFrame with extracted log features
        metric_features: DataFrame with system metric features
        tfidf_features: TF-IDF feature matrix
        tfidf_feature_names: Names of TF-IDF features
        
    Returns:
        Combined feature DataFrame
    """
    # Create TF-IDF DataFrame
    tfidf_df = pd.DataFrame(tfidf_features, columns=tfidf_feature_names)
    
    # Ensure all DataFrames have the same number of rows
    min_rows = min(len(log_features), len(metric_features), len(tfidf_df))
    
    log_features = log_features.iloc[:min_rows].reset_index(drop=True)
    metric_features = metric_features.iloc[:min_rows].reset_index(drop=True)
    tfidf_df = tfidf_df.iloc[:min_rows].reset_index(drop=True)
    
    # Combine all features
    combined_df = pd.concat([log_features, metric_features, tfidf_df], axis=1)
    
    # Remove duplicate columns
    combined_df = combined_df.loc[:, ~combined_df.columns.duplicated()]
    
    return combined_df


def save_preprocessors(log_parser: LogParser, 
                      metrics_normalizer: MetricsNormalizer,
                      text_vectorizer: TextVectorizer,
                      filepath: str):
    """Save fitted preprocessors to disk."""
    preprocessors = {
        'log_parser': log_parser,
        'metrics_normalizer': metrics_normalizer,
        'text_vectorizer': text_vectorizer
    }
    
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, 'wb') as f:
        pickle.dump(preprocessors, f)


def load_preprocessors(filepath: str) -> Tuple[LogParser, MetricsNormalizer, TextVectorizer]:
    """Load preprocessors from disk."""
    with open(filepath, 'rb') as f:
        preprocessors = pickle.load(f)
    
    return (preprocessors['log_parser'],
            preprocessors['metrics_normalizer'],
            preprocessors['text_vectorizer'])


# Example usage
if __name__ == "__main__":
    print("Testing preprocessing modules...")
    
    # Sample log data
    sample_logs = [
        {
            'timestamp': datetime.now(),
            'hostname': 'web-server-01',
            'service': 'nginx',
            'message': 'Failed login attempt from 192.168.1.100',
            'priority': '4'
        },
        {
            'timestamp': datetime.now(),
            'hostname': 'db-server-01',
            'service': 'mysql',
            'message': 'SELECT * FROM users WHERE id=1 OR 1=1',
            'priority': '2'
        }
    ]
    
    # Sample metrics
    sample_metrics = [
        [
            {'metric_type': 'cpu', 'cpu_percent_total': 85.5, 'cpu_frequency_mhz': 2400},
            {'metric_type': 'memory', 'memory_percent': 75.2, 'memory_total_gb': 16}
        ],
        [
            {'metric_type': 'cpu', 'cpu_percent_total': 45.2, 'cpu_frequency_mhz': 2400},
            {'metric_type': 'memory', 'memory_percent': 60.1, 'memory_total_gb': 16}
        ]
    ]
    
    # Test log parsing
    print("\n=== Testing Log Parser ===")
    log_parser = LogParser()
    log_features = []
    
    for log in sample_logs:
        features = log_parser.extract_features_from_log(log)
        log_features.append(features)
        print(f"Extracted {len(features)} features from log")
    
    log_df = pd.DataFrame(log_features)
    print(f"Log features shape: {log_df.shape}")
    
    # Test metrics normalization
    print("\n=== Testing Metrics Normalizer ===")
    metrics_normalizer = MetricsNormalizer()
    metric_features = []
    
    for metrics in sample_metrics:
        features = metrics_normalizer.extract_features_from_metrics(metrics)
        metric_features.append(features)
    
    metrics_df = pd.DataFrame(metric_features)
    print(f"Metrics features shape: {metrics_df.shape}")
    
    # Test text vectorization
    print("\n=== Testing Text Vectorizer ===")
    text_vectorizer = TextVectorizer(max_features=100)
    log_messages = [log['message'] for log in sample_logs]
    
    tfidf_matrix, feature_names = text_vectorizer.fit_transform_logs(log_messages)
    print(f"TF-IDF matrix shape: {tfidf_matrix.shape}")
    print(f"Feature names: {feature_names[:10]}...")  # Show first 10 features
    
    # Test combined features
    print("\n=== Testing Combined Features ===")
    combined_df = create_combined_features(log_df, metrics_df, tfidf_matrix, feature_names)
    print(f"Combined features shape: {combined_df.shape}")
    print(f"Combined columns: {list(combined_df.columns)[:10]}...")  # Show first 10 columns
