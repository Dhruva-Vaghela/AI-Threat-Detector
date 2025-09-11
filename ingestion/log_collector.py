"""
Log collection module for real-time system log monitoring.
Supports both Linux and Windows log sources.
"""

import os
import platform
import subprocess
import json
from datetime import datetime
from typing import List, Dict, Generator
import time


def collect_linux_syslog(lines: int = 100) -> List[Dict]:
    """
    Collect recent entries from Linux syslog.
    
    Args:
        lines: Number of recent log lines to collect
        
    Returns:
        List of dictionaries containing parsed log entries
    """
    logs = []
    try:
        # Use journalctl for systemd systems, fallback to tail for syslog
        if os.path.exists('/bin/journalctl'):
            cmd = f"journalctl -n {lines} --output=json --no-pager"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            for line in result.stdout.strip().split('\n'):
                if line:
                    try:
                        entry = json.loads(line)
                        logs.append({
                            'timestamp': datetime.fromtimestamp(int(entry.get('__REALTIME_TIMESTAMP', 0)) / 1000000),
                            'hostname': entry.get('_HOSTNAME', 'unknown'),
                            'service': entry.get('_SYSTEMD_UNIT', entry.get('SYSLOG_IDENTIFIER', 'unknown')),
                            'message': entry.get('MESSAGE', ''),
                            'priority': entry.get('PRIORITY', '6'),
                            'source': 'journalctl'
                        })
                    except json.JSONDecodeError:
                        continue
        else:
            # Fallback to syslog file
            syslog_path = '/var/log/syslog'
            if os.path.exists(syslog_path):
                cmd = f"tail -n {lines} {syslog_path}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                
                for line in result.stdout.strip().split('\n'):
                    if line:
                        parts = line.split(' ', 5)
                        if len(parts) >= 6:
                            logs.append({
                                'timestamp': datetime.now(),  # Simplified parsing
                                'hostname': parts[3],
                                'service': parts[4].rstrip(':'),
                                'message': parts[5],
                                'priority': '6',  # Default info level
                                'source': 'syslog'
                            })
                            
    except Exception as e:
        print(f"Error collecting Linux logs: {e}")
        
    return logs


def collect_windows_event_logs(log_name: str = 'Security', lines: int = 100) -> List[Dict]:
    """
    Collect Windows Event Log entries.
    
    Args:
        log_name: Event log name (Security, System, Application)
        lines: Number of recent entries to collect
        
    Returns:
        List of dictionaries containing parsed log entries
    """
    logs = []
    try:
        if platform.system() == 'Windows':
            # PowerShell command to get event logs
            cmd = f'powershell "Get-EventLog -LogName {log_name} -Newest {lines} | ConvertTo-Json"'
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.stdout:
                events = json.loads(result.stdout)
                if not isinstance(events, list):
                    events = [events]
                    
                for event in events:
                    logs.append({
                        'timestamp': datetime.strptime(event['TimeGenerated'], '%m/%d/%Y %I:%M:%S %p'),
                        'hostname': event.get('MachineName', 'unknown'),
                        'service': event.get('Source', 'unknown'),
                        'message': event.get('Message', ''),
                        'priority': str(event.get('EntryType', 'Information')),
                        'event_id': event.get('EventID', 0),
                        'source': f'windows_{log_name.lower()}'
                    })
    except Exception as e:
        print(f"Error collecting Windows logs: {e}")
        
    return logs


def collect_sample_logs() -> List[Dict]:
    """
    Generate sample log entries for testing and demonstration.
    
    Returns:
        List of sample log entries with various threat indicators
    """
    sample_logs = [
        {
            'timestamp': datetime.now(),
            'hostname': 'web-server-01',
            'service': 'nginx',
            'message': 'Failed login attempt from 192.168.1.100',
            'priority': '4',
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'hostname': 'db-server-01',
            'service': 'mysql',
            'message': 'Multiple failed authentication attempts detected',
            'priority': '3',
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'hostname': 'firewall-01',
            'service': 'iptables',
            'message': 'Blocked suspicious traffic from 10.0.0.50',
            'priority': '5',
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'hostname': 'app-server-01',
            'service': 'apache',
            'message': 'SQL injection attempt detected in request',
            'priority': '2',
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'hostname': 'mail-server-01',
            'service': 'postfix',
            'message': 'Unusual outbound email volume detected',
            'priority': '4',
            'source': 'sample'
        }
    ]
    
    return sample_logs


def real_time_log_stream() -> Generator[Dict, None, None]:
    """
    Generator that yields log entries in real-time.
    Combines actual system logs with sample data for demonstration.
    
    Yields:
        Dictionary containing log entry data
    """
    while True:
        # Collect real system logs
        system = platform.system()
        
        if system == 'Linux':
            logs = collect_linux_syslog(lines=10)
        elif system == 'Windows':
            logs = collect_windows_event_logs(lines=10)
        else:
            logs = []
            
        # Add sample logs for demonstration
        logs.extend(collect_sample_logs()[:2])
        
        for log in logs:
            yield log
            
        time.sleep(5)  # Wait 5 seconds before next collection


# Example usage
if __name__ == "__main__":
    print("Testing log collection...")
    
    # Test system-specific log collection
    system = platform.system()
    print(f"Detected system: {system}")
    
    if system == 'Linux':
        logs = collect_linux_syslog(lines=5)
        print(f"Collected {len(logs)} Linux logs")
    elif system == 'Windows':
        logs = collect_windows_event_logs(lines=5)
        print(f"Collected {len(logs)} Windows logs")
    
    # Test sample logs
    sample_logs = collect_sample_logs()
    print(f"Generated {len(sample_logs)} sample logs")
    
    # Display first few logs
    all_logs = logs + sample_logs if 'logs' in locals() else sample_logs
    for i, log in enumerate(all_logs[:3]):
        print(f"Log {i+1}: {log}")
