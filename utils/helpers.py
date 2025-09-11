"""
Helper utility functions for the cyber threat detection system.
Provides common functionality used across multiple modules.
"""

import os
import json
import pickle
import hashlib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Union
import pandas as pd
import numpy as np
from pathlib import Path


def setup_logging(log_level: str = "INFO", log_file: Optional[str] = None) -> logging.Logger:
    """
    Setup logging configuration for the application.
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Optional log file path
        
    Returns:
        Configured logger instance
    """
    logger = logging.getLogger("cyber_threat_detector")
    logger.setLevel(getattr(logging, log_level.upper()))
    
    # Clear existing handlers
    logger.handlers.clear()
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    # File handler (if specified)
    if log_file:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    
    return logger


def load_config(config_path: str) -> Dict:
    """
    Load configuration from JSON file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Configuration dictionary
    """
    try:
        with open(config_path, 'r') as f:
            config = json.load(f)
        return config
    except FileNotFoundError:
        print(f"Configuration file not found: {config_path}")
        return {}
    except json.JSONDecodeError as e:
        print(f"Error parsing configuration file: {e}")
        return {}


def save_config(config: Dict, config_path: str):
    """
    Save configuration to JSON file.
    
    Args:
        config: Configuration dictionary
        config_path: Path to save configuration
    """
    os.makedirs(os.path.dirname(config_path), exist_ok=True)
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2, default=str)


def create_data_hash(data: Union[str, Dict, List]) -> str:
    """
    Create MD5 hash of data for caching and deduplication.
    
    Args:
        data: Data to hash
        
    Returns:
        MD5 hash string
    """
    if isinstance(data, (dict, list)):
        data_str = json.dumps(data, sort_keys=True, default=str)
    else:
        data_str = str(data)
    
    return hashlib.md5(data_str.encode()).hexdigest()


def ensure_directory(directory_path: str):
    """
    Ensure directory exists, create if it doesn't.
    
    Args:
        directory_path: Path to directory
    """
    Path(directory_path).mkdir(parents=True, exist_ok=True)


def clean_old_files(directory: str, max_age_days: int = 7, pattern: str = "*"):
    """
    Clean old files from directory based on age.
    
    Args:
        directory: Directory to clean
        max_age_days: Maximum age in days
        pattern: File pattern to match
    """
    if not os.path.exists(directory):
        return
    
    cutoff_time = datetime.now() - timedelta(days=max_age_days)
    
    for file_path in Path(directory).glob(pattern):
        if file_path.is_file():
            file_time = datetime.fromtimestamp(file_path.stat().st_mtime)
            if file_time < cutoff_time:
                try:
                    file_path.unlink()
                    print(f"Deleted old file: {file_path}")
                except Exception as e:
                    print(f"Error deleting file {file_path}: {e}")


def validate_ip_address(ip: str) -> bool:
    """
    Validate IP address format.
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IP address
    """
    import ipaddress
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_domain(domain: str) -> bool:
    """
    Validate domain name format.
    
    Args:
        domain: Domain name string
        
    Returns:
        True if valid domain
    """
    import re
    pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    return bool(re.match(pattern, domain)) and len(domain) <= 253


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename by removing invalid characters.
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename
    """
    import re
    # Remove invalid characters
    sanitized = re.sub(r'[<>:"/\\|?*]', '_', filename)
    # Remove leading/trailing spaces and dots
    sanitized = sanitized.strip(' .')
    # Limit length
    if len(sanitized) > 255:
        sanitized = sanitized[:255]
    
    return sanitized or "unnamed_file"


def format_bytes(bytes_value: int) -> str:
    """
    Format bytes into human-readable string.
    
    Args:
        bytes_value: Number of bytes
        
    Returns:
        Formatted string (e.g., "1.5 GB")
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024.0:
            return f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024.0
    return f"{bytes_value:.1f} PB"


def format_duration(seconds: float) -> str:
    """
    Format duration in seconds to human-readable string.
    
    Args:
        seconds: Duration in seconds
        
    Returns:
        Formatted string (e.g., "2h 30m 15s")
    """
    if seconds < 60:
        return f"{seconds:.1f}s"
    
    minutes = int(seconds // 60)
    seconds = seconds % 60
    
    if minutes < 60:
        return f"{minutes}m {seconds:.0f}s"
    
    hours = minutes // 60
    minutes = minutes % 60
    
    if hours < 24:
        return f"{hours}h {minutes}m"
    
    days = hours // 24
    hours = hours % 24
    
    return f"{days}d {hours}h"


def calculate_entropy(data: str) -> float:
    """
    Calculate Shannon entropy of string data.
    
    Args:
        data: Input string
        
    Returns:
        Entropy value (0-8 for byte data)
    """
    if not data:
        return 0
    
    # Count character frequencies
    char_counts = {}
    for char in data:
        char_counts[char] = char_counts.get(char, 0) + 1
    
    # Calculate entropy
    entropy = 0
    data_len = len(data)
    
    for count in char_counts.values():
        probability = count / data_len
        if probability > 0:
            entropy -= probability * np.log2(probability)
    
    return entropy


def detect_encoding_anomalies(text: str) -> Dict:
    """
    Detect potential encoding-based attacks or anomalies.
    
    Args:
        text: Text to analyze
        
    Returns:
        Dictionary with anomaly indicators
    """
    anomalies = {
        'high_entropy': False,
        'base64_like': False,
        'hex_like': False,
        'unicode_anomalies': False,
        'control_characters': False,
        'entropy_score': 0
    }
    
    if not text:
        return anomalies
    
    # Calculate entropy
    entropy = calculate_entropy(text)
    anomalies['entropy_score'] = entropy
    anomalies['high_entropy'] = entropy > 6.0
    
    # Check for base64-like patterns
    import re
    base64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
    anomalies['base64_like'] = bool(re.search(base64_pattern, text))
    
    # Check for hex-like patterns
    hex_pattern = r'[0-9a-fA-F]{32,}'
    anomalies['hex_like'] = bool(re.search(hex_pattern, text))
    
    # Check for unicode anomalies
    try:
        text.encode('ascii')
    except UnicodeEncodeError:
        anomalies['unicode_anomalies'] = True
    
    # Check for control characters
    control_chars = sum(1 for c in text if ord(c) < 32 and c not in '\t\n\r')
    anomalies['control_characters'] = control_chars > 0
    
    return anomalies


def extract_network_indicators(text: str) -> Dict:
    """
    Extract network-related indicators from text.
    
    Args:
        text: Text to analyze
        
    Returns:
        Dictionary with network indicators
    """
    import re
    
    indicators = {
        'ip_addresses': [],
        'domains': [],
        'urls': [],
        'email_addresses': [],
        'ports': []
    }
    
    # IP addresses
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    indicators['ip_addresses'] = re.findall(ip_pattern, text)
    
    # Domains (simplified)
    domain_pattern = r'\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+\b'
    indicators['domains'] = re.findall(domain_pattern, text)
    
    # URLs
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    indicators['urls'] = re.findall(url_pattern, text)
    
    # Email addresses
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    indicators['email_addresses'] = re.findall(email_pattern, text)
    
    # Port numbers
    port_pattern = r':(\d{1,5})\b'
    potential_ports = re.findall(port_pattern, text)
    indicators['ports'] = [int(p) for p in potential_ports if 1 <= int(p) <= 65535]
    
    return indicators


def create_summary_statistics(data: List[Dict], key_fields: List[str]) -> Dict:
    """
    Create summary statistics for a list of data records.
    
    Args:
        data: List of data dictionaries
        key_fields: Fields to analyze
        
    Returns:
        Summary statistics dictionary
    """
    if not data:
        return {}
    
    stats = {
        'total_records': len(data),
        'field_statistics': {}
    }
    
    for field in key_fields:
        values = [record.get(field) for record in data if field in record]
        
        if not values:
            continue
        
        field_stats = {
            'count': len(values),
            'unique_count': len(set(str(v) for v in values if v is not None))
        }
        
        # Numeric statistics
        numeric_values = [v for v in values if isinstance(v, (int, float))]
        if numeric_values:
            field_stats.update({
                'min': min(numeric_values),
                'max': max(numeric_values),
                'mean': sum(numeric_values) / len(numeric_values),
                'median': sorted(numeric_values)[len(numeric_values) // 2]
            })
        
        # String statistics
        string_values = [str(v) for v in values if v is not None]
        if string_values:
            field_stats.update({
                'avg_length': sum(len(s) for s in string_values) / len(string_values),
                'max_length': max(len(s) for s in string_values),
                'min_length': min(len(s) for s in string_values)
            })
        
        stats['field_statistics'][field] = field_stats
    
    return stats


def export_data_to_csv(data: List[Dict], filename: str, timestamp: bool = True):
    """
    Export data to CSV file.
    
    Args:
        data: List of data dictionaries
        filename: Output filename
        timestamp: Whether to add timestamp to filename
    """
    if not data:
        print("No data to export")
        return
    
    # Add timestamp to filename if requested
    if timestamp:
        base_name, ext = os.path.splitext(filename)
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{base_name}_{timestamp_str}{ext}"
    
    # Convert to DataFrame and save
    df = pd.DataFrame(data)
    
    # Ensure directory exists
    ensure_directory(os.path.dirname(filename))
    
    df.to_csv(filename, index=False)
    print(f"Data exported to: {filename}")


def load_data_from_csv(filename: str) -> List[Dict]:
    """
    Load data from CSV file.
    
    Args:
        filename: CSV filename
        
    Returns:
        List of data dictionaries
    """
    try:
        df = pd.read_csv(filename)
        return df.to_dict('records')
    except Exception as e:
        print(f"Error loading CSV file {filename}: {e}")
        return []


# Example usage and testing
if __name__ == "__main__":
    print("Testing utility functions...")
    
    # Test logging setup
    logger = setup_logging("INFO")
    logger.info("Logging system initialized")
    
    # Test data hashing
    test_data = {"key": "value", "number": 123}
    data_hash = create_data_hash(test_data)
    print(f"Data hash: {data_hash}")
    
    # Test validation functions
    test_ips = ["192.168.1.1", "invalid_ip", "8.8.8.8"]
    for ip in test_ips:
        print(f"IP {ip} valid: {validate_ip_address(ip)}")
    
    test_domains = ["example.com", "invalid..domain", "google.com"]
    for domain in test_domains:
        print(f"Domain {domain} valid: {validate_domain(domain)}")
    
    # Test entropy calculation
    test_strings = [
        "hello world",
        "aaaaaaaaaaaa",
        "Zm9vYmFyMTIzNDU2Nzg5MA==",  # base64
        "41414141414141414141"  # hex-like
    ]
    
    for test_str in test_strings:
        entropy = calculate_entropy(test_str)
        anomalies = detect_encoding_anomalies(test_str)
        print(f"String: {test_str[:20]}... Entropy: {entropy:.2f}, Anomalies: {anomalies}")
    
    # Test network indicator extraction
    test_text = """
    Connection from 192.168.1.100 to google.com on port 443.
    Email sent to admin@example.com from https://malicious-site.org/payload.exe
    """
    
    indicators = extract_network_indicators(test_text)
    print(f"Network indicators: {indicators}")
    
    # Test file size formatting
    test_sizes = [1024, 1048576, 1073741824, 1099511627776]
    for size in test_sizes:
        print(f"{size} bytes = {format_bytes(size)}")
    
    # Test duration formatting
    test_durations = [30, 150, 3661, 90061]
    for duration in test_durations:
        print(f"{duration} seconds = {format_duration(duration)}")
