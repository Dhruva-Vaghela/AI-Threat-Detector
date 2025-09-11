"""
System metrics collection module for monitoring CPU, memory, disk, and network usage.
Provides real-time system performance data for anomaly detection.
"""

import psutil
import time
from datetime import datetime
from typing import Dict, List, Generator
import json


def collect_cpu_metrics() -> Dict:
    """
    Collect CPU usage metrics.
    
    Returns:
        Dictionary containing CPU usage statistics
    """
    try:
        cpu_percent = psutil.cpu_percent(interval=1, percpu=True)
        cpu_freq = psutil.cpu_freq()
        cpu_count = psutil.cpu_count()
        
        return {
            'timestamp': datetime.now(),
            'cpu_percent_total': sum(cpu_percent) / len(cpu_percent),
            'cpu_percent_per_core': cpu_percent,
            'cpu_frequency_mhz': cpu_freq.current if cpu_freq else 0,
            'cpu_core_count': cpu_count,
            'load_average': psutil.getloadavg() if hasattr(psutil, 'getloadavg') else [0, 0, 0],
            'metric_type': 'cpu'
        }
    except Exception as e:
        print(f"Error collecting CPU metrics: {e}")
        return {'timestamp': datetime.now(), 'metric_type': 'cpu', 'error': str(e)}


def collect_memory_metrics() -> Dict:
    """
    Collect memory usage metrics.
    
    Returns:
        Dictionary containing memory usage statistics
    """
    try:
        memory = psutil.virtual_memory()
        swap = psutil.swap_memory()
        
        return {
            'timestamp': datetime.now(),
            'memory_total_gb': memory.total / (1024**3),
            'memory_available_gb': memory.available / (1024**3),
            'memory_used_gb': memory.used / (1024**3),
            'memory_percent': memory.percent,
            'swap_total_gb': swap.total / (1024**3),
            'swap_used_gb': swap.used / (1024**3),
            'swap_percent': swap.percent,
            'metric_type': 'memory'
        }
    except Exception as e:
        print(f"Error collecting memory metrics: {e}")
        return {'timestamp': datetime.now(), 'metric_type': 'memory', 'error': str(e)}


def collect_disk_metrics() -> Dict:
    """
    Collect disk usage metrics for all mounted filesystems.
    
    Returns:
        Dictionary containing disk usage statistics
    """
    try:
        disk_usage = []
        disk_io = psutil.disk_io_counters()
        
        # Get usage for all disk partitions
        for partition in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                disk_usage.append({
                    'device': partition.device,
                    'mountpoint': partition.mountpoint,
                    'fstype': partition.fstype,
                    'total_gb': usage.total / (1024**3),
                    'used_gb': usage.used / (1024**3),
                    'free_gb': usage.free / (1024**3),
                    'percent': (usage.used / usage.total) * 100
                })
            except PermissionError:
                continue
        
        return {
            'timestamp': datetime.now(),
            'disk_partitions': disk_usage,
            'disk_io_read_bytes': disk_io.read_bytes if disk_io else 0,
            'disk_io_write_bytes': disk_io.write_bytes if disk_io else 0,
            'disk_io_read_count': disk_io.read_count if disk_io else 0,
            'disk_io_write_count': disk_io.write_count if disk_io else 0,
            'metric_type': 'disk'
        }
    except Exception as e:
        print(f"Error collecting disk metrics: {e}")
        return {'timestamp': datetime.now(), 'metric_type': 'disk', 'error': str(e)}


def collect_network_metrics() -> Dict:
    """
    Collect network interface metrics.
    
    Returns:
        Dictionary containing network usage statistics
    """
    try:
        network_io = psutil.net_io_counters(pernic=True)
        
        # Handle network connections with permission error fallback
        try:
            network_connections = len(psutil.net_connections())
        except (psutil.AccessDenied, OSError):
            network_connections = 0
        
        interfaces = {}
        total_bytes_sent = 0
        total_bytes_recv = 0
        
        if network_io:
            for interface, stats in network_io.items():
                interfaces[interface] = {
                    'bytes_sent': stats.bytes_sent,
                    'bytes_recv': stats.bytes_recv,
                    'packets_sent': stats.packets_sent,
                    'packets_recv': stats.packets_recv,
                    'errin': stats.errin,
                    'errout': stats.errout,
                    'dropin': stats.dropin,
                    'dropout': stats.dropout
                }
                total_bytes_sent += stats.bytes_sent
                total_bytes_recv += stats.bytes_recv
        
        return {
            'timestamp': datetime.now(),
            'interfaces': interfaces,
            'total_bytes_sent': total_bytes_sent,
            'total_bytes_recv': total_bytes_recv,
            'active_connections': network_connections,
            'metric_type': 'network'
        }
    except Exception as e:
        # Return minimal network metrics on error (suppress verbose errors)
        return {
            'timestamp': datetime.now(),
            'interfaces': {},
            'total_bytes_sent': 0,
            'total_bytes_recv': 0,
            'active_connections': 0,
            'metric_type': 'network'
        }


def collect_process_metrics(top_n: int = 10) -> Dict:
    """
    Collect metrics for top processes by CPU and memory usage.
    
    Args:
        top_n: Number of top processes to include
        
    Returns:
        Dictionary containing process statistics
    """
    try:
        processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'memory_info']):
            try:
                proc_info = proc.info
                # Handle None memory_info
                if proc_info.get('memory_info') is not None:
                    proc_info['memory_mb'] = proc_info['memory_info'].rss / (1024**2)
                else:
                    proc_info['memory_mb'] = 0
                processes.append(proc_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
                continue
        
        # Sort by CPU usage and get top N (handle None values)
        top_cpu = sorted(processes, key=lambda x: x.get('cpu_percent', 0) or 0, reverse=True)[:top_n]
        
        # Sort by memory usage and get top N (handle None values)
        top_memory = sorted(processes, key=lambda x: x.get('memory_percent', 0) or 0, reverse=True)[:top_n]
        
        return {
            'timestamp': datetime.now(),
            'total_processes': len(processes),
            'top_cpu_processes': top_cpu,
            'top_memory_processes': top_memory,
            'metric_type': 'processes'
        }
    except Exception as e:
        # Return minimal process metrics on error (suppress verbose errors)
        return {
            'timestamp': datetime.now(),
            'total_processes': 0,
            'top_cpu_processes': [],
            'top_memory_processes': [],
            'metric_type': 'processes'
        }


def collect_all_metrics() -> List[Dict]:
    """
    Collect all system metrics in one call.
    
    Returns:
        List of dictionaries containing all metric types
    """
    metrics = []
    
    # Collect all metric types
    metrics.append(collect_cpu_metrics())
    metrics.append(collect_memory_metrics())
    metrics.append(collect_disk_metrics())
    metrics.append(collect_network_metrics())
    metrics.append(collect_process_metrics())
    
    return metrics


def real_time_metrics_stream(interval: int = 5) -> Generator[List[Dict], None, None]:
    """
    Generator that yields system metrics in real-time.
    
    Args:
        interval: Time interval between collections in seconds
        
    Yields:
        List of dictionaries containing current system metrics
    """
    while True:
        metrics = collect_all_metrics()
        yield metrics
        time.sleep(interval)


def detect_anomalous_metrics(metrics: List[Dict], thresholds: Dict = None) -> List[Dict]:
    """
    Detect potentially anomalous metric values based on thresholds.
    
    Args:
        metrics: List of metric dictionaries
        thresholds: Custom threshold values (optional)
        
    Returns:
        List of anomalous metrics with alert information
    """
    if thresholds is None:
        thresholds = {
            'cpu_percent_high': 90.0,
            'memory_percent_high': 85.0,
            'disk_percent_high': 90.0,
            'active_connections_high': 1000
        }
    
    anomalies = []
    
    for metric in metrics:
        if metric['metric_type'] == 'cpu' and 'cpu_percent_total' in metric:
            if metric['cpu_percent_total'] > thresholds['cpu_percent_high']:
                anomalies.append({
                    'timestamp': metric['timestamp'],
                    'type': 'high_cpu_usage',
                    'value': metric['cpu_percent_total'],
                    'threshold': thresholds['cpu_percent_high'],
                    'severity': 'high'
                })
        
        elif metric['metric_type'] == 'memory' and 'memory_percent' in metric:
            if metric['memory_percent'] > thresholds['memory_percent_high']:
                anomalies.append({
                    'timestamp': metric['timestamp'],
                    'type': 'high_memory_usage',
                    'value': metric['memory_percent'],
                    'threshold': thresholds['memory_percent_high'],
                    'severity': 'high'
                })
        
        elif metric['metric_type'] == 'disk' and 'disk_partitions' in metric:
            for partition in metric['disk_partitions']:
                if partition['percent'] > thresholds['disk_percent_high']:
                    anomalies.append({
                        'timestamp': metric['timestamp'],
                        'type': 'high_disk_usage',
                        'value': partition['percent'],
                        'device': partition['device'],
                        'threshold': thresholds['disk_percent_high'],
                        'severity': 'medium'
                    })
        
        elif metric['metric_type'] == 'network' and 'active_connections' in metric:
            if metric['active_connections'] > thresholds['active_connections_high']:
                anomalies.append({
                    'timestamp': metric['timestamp'],
                    'type': 'high_network_connections',
                    'value': metric['active_connections'],
                    'threshold': thresholds['active_connections_high'],
                    'severity': 'medium'
                })
    
    return anomalies


# Example usage
if __name__ == "__main__":
    print("Testing system metrics collection...")
    
    # Test individual metric collection
    print("\n=== CPU Metrics ===")
    cpu_metrics = collect_cpu_metrics()
    print(json.dumps(cpu_metrics, indent=2, default=str))
    
    print("\n=== Memory Metrics ===")
    memory_metrics = collect_memory_metrics()
    print(json.dumps(memory_metrics, indent=2, default=str))
    
    print("\n=== Disk Metrics ===")
    disk_metrics = collect_disk_metrics()
    print(json.dumps(disk_metrics, indent=2, default=str))
    
    print("\n=== Network Metrics ===")
    network_metrics = collect_network_metrics()
    print(json.dumps(network_metrics, indent=2, default=str))
    
    # Test anomaly detection
    all_metrics = collect_all_metrics()
    anomalies = detect_anomalous_metrics(all_metrics)
    if anomalies:
        print(f"\n=== Detected {len(anomalies)} Anomalies ===")
        for anomaly in anomalies:
            print(json.dumps(anomaly, indent=2, default=str))
