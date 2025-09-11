"""
Alert processing module for managing, grouping, and dispatching security alerts.
Handles alert deduplication, escalation, and notification workflows.
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict
import json
import hashlib
from enum import Enum


class AlertStatus(Enum):
    """Alert status enumeration."""
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertPriority(Enum):
    """Alert priority enumeration."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Alert:
    """Individual security alert representation."""
    
    def __init__(self, 
                 alert_id: str,
                 title: str,
                 description: str,
                 risk_score: float,
                 risk_level: str,
                 threat_category: str,
                 source_data: Dict,
                 timestamp: Optional[datetime] = None):
        """
        Initialize security alert.
        
        Args:
            alert_id: Unique alert identifier
            title: Alert title/summary
            description: Detailed alert description
            risk_score: Numerical risk score (0-100)
            risk_level: Risk level (low, medium, high, critical)
            threat_category: Type of threat detected
            source_data: Original data that triggered the alert
            timestamp: Alert creation time
        """
        self.alert_id = alert_id
        self.title = title
        self.description = description
        self.risk_score = risk_score
        self.risk_level = risk_level
        self.threat_category = threat_category
        self.source_data = source_data
        self.timestamp = timestamp or datetime.now()
        
        # Alert management fields
        self.status = AlertStatus.NEW
        self.priority = self._calculate_priority()
        self.assigned_to = None
        self.tags = set()
        self.related_alerts = []
        self.escalation_count = 0
        self.last_updated = self.timestamp
        
        # Tracking fields
        self.acknowledgment_time = None
        self.resolution_time = None
        self.false_positive_reason = None
    
    def _calculate_priority(self) -> AlertPriority:
        """Calculate alert priority based on risk score and category."""
        if self.risk_score >= 90:
            return AlertPriority.CRITICAL
        elif self.risk_score >= 70:
            return AlertPriority.HIGH
        elif self.risk_score >= 40:
            return AlertPriority.MEDIUM
        else:
            return AlertPriority.LOW
    
    def acknowledge(self, user: str, notes: Optional[str] = None):
        """Acknowledge the alert."""
        self.status = AlertStatus.ACKNOWLEDGED
        self.assigned_to = user
        self.acknowledgment_time = datetime.now()
        self.last_updated = datetime.now()
        
        if notes:
            self.add_tag(f"ack_notes:{notes}")
    
    def start_investigation(self, user: str):
        """Start investigating the alert."""
        self.status = AlertStatus.INVESTIGATING
        self.assigned_to = user
        self.last_updated = datetime.now()
    
    def resolve(self, user: str, resolution_notes: Optional[str] = None):
        """Resolve the alert."""
        self.status = AlertStatus.RESOLVED
        self.resolution_time = datetime.now()
        self.last_updated = datetime.now()
        
        if resolution_notes:
            self.add_tag(f"resolution:{resolution_notes}")
    
    def mark_false_positive(self, user: str, reason: str):
        """Mark alert as false positive."""
        self.status = AlertStatus.FALSE_POSITIVE
        self.false_positive_reason = reason
        self.resolution_time = datetime.now()
        self.last_updated = datetime.now()
        self.add_tag(f"false_positive:{reason}")
    
    def add_tag(self, tag: str):
        """Add a tag to the alert."""
        self.tags.add(tag)
        self.last_updated = datetime.now()
    
    def escalate(self):
        """Escalate the alert priority."""
        if self.priority != AlertPriority.CRITICAL:
            self.priority = AlertPriority(self.priority.value + 1)
            self.escalation_count += 1
            self.last_updated = datetime.now()
    
    def to_dict(self) -> Dict:
        """Convert alert to dictionary representation."""
        return {
            'alert_id': self.alert_id,
            'title': self.title,
            'description': self.description,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'threat_category': self.threat_category,
            'timestamp': self.timestamp.isoformat(),
            'status': self.status.value,
            'priority': self.priority.name,
            'assigned_to': self.assigned_to,
            'tags': list(self.tags),
            'escalation_count': self.escalation_count,
            'last_updated': self.last_updated.isoformat(),
            'acknowledgment_time': self.acknowledgment_time.isoformat() if self.acknowledgment_time else None,
            'resolution_time': self.resolution_time.isoformat() if self.resolution_time else None
        }


class AlertGrouper:
    """Group related alerts to reduce noise and improve efficiency."""
    
    def __init__(self, 
                 time_window: timedelta = timedelta(minutes=30),
                 similarity_threshold: float = 0.8):
        """
        Initialize alert grouper.
        
        Args:
            time_window: Time window for grouping alerts
            similarity_threshold: Minimum similarity for grouping
        """
        self.time_window = time_window
        self.similarity_threshold = similarity_threshold
    
    def group_alerts(self, alerts: List[Alert]) -> List[List[Alert]]:
        """
        Group similar alerts within time windows.
        
        Args:
            alerts: List of alerts to group
            
        Returns:
            List of alert groups (each group is a list of similar alerts)
        """
        if not alerts:
            return []
        
        # Sort alerts by timestamp
        sorted_alerts = sorted(alerts, key=lambda x: x.timestamp)
        
        groups = []
        current_group = [sorted_alerts[0]]
        
        for alert in sorted_alerts[1:]:
            # Check if alert should be added to current group
            if self._should_group_with_current(alert, current_group):
                current_group.append(alert)
            else:
                # Start new group
                groups.append(current_group)
                current_group = [alert]
        
        # Add the last group
        if current_group:
            groups.append(current_group)
        
        return groups
    
    def _should_group_with_current(self, alert: Alert, current_group: List[Alert]) -> bool:
        """Check if alert should be grouped with current group."""
        if not current_group:
            return False
        
        # Check time window
        time_diff = alert.timestamp - current_group[0].timestamp
        if time_diff > self.time_window:
            return False
        
        # Check similarity with any alert in the group
        for group_alert in current_group:
            if self._calculate_similarity(alert, group_alert) >= self.similarity_threshold:
                return True
        
        return False
    
    def _calculate_similarity(self, alert1: Alert, alert2: Alert) -> float:
        """Calculate similarity between two alerts."""
        similarity_score = 0.0
        
        # Threat category similarity (40% weight)
        if alert1.threat_category == alert2.threat_category:
            similarity_score += 0.4
        
        # Risk level similarity (30% weight)
        if alert1.risk_level == alert2.risk_level:
            similarity_score += 0.3
        
        # Source similarity (30% weight)
        source1 = alert1.source_data.get('log_features', {})
        source2 = alert2.source_data.get('log_features', {})
        
        # Check hostname similarity
        if source1.get('hostname') == source2.get('hostname'):
            similarity_score += 0.15
        
        # Check service similarity
        if source1.get('service') == source2.get('service'):
            similarity_score += 0.15
        
        return similarity_score
    
    def create_group_summary(self, alert_group: List[Alert]) -> Dict:
        """Create summary for a group of alerts."""
        if not alert_group:
            return {}
        
        # Sort by risk score (highest first)
        sorted_alerts = sorted(alert_group, key=lambda x: x.risk_score, reverse=True)
        primary_alert = sorted_alerts[0]
        
        return {
            'group_id': self._generate_group_id(alert_group),
            'primary_alert_id': primary_alert.alert_id,
            'alert_count': len(alert_group),
            'threat_category': primary_alert.threat_category,
            'max_risk_score': primary_alert.risk_score,
            'min_risk_score': min(alert.risk_score for alert in alert_group),
            'avg_risk_score': sum(alert.risk_score for alert in alert_group) / len(alert_group),
            'time_span': {
                'start': min(alert.timestamp for alert in alert_group),
                'end': max(alert.timestamp for alert in alert_group)
            },
            'affected_hosts': list(set(
                alert.source_data.get('log_features', {}).get('hostname', 'unknown')
                for alert in alert_group
            )),
            'alert_ids': [alert.alert_id for alert in alert_group]
        }
    
    def _generate_group_id(self, alert_group: List[Alert]) -> str:
        """Generate unique ID for alert group."""
        # Create hash based on primary characteristics
        primary_alert = max(alert_group, key=lambda x: x.risk_score)
        
        hash_input = f"{primary_alert.threat_category}_{primary_alert.risk_level}_{len(alert_group)}"
        return hashlib.md5(hash_input.encode()).hexdigest()[:8]


class AlertProcessor:
    """Main alert processing engine."""
    
    def __init__(self, 
                 min_risk_threshold: float = 70.0,
                 max_alerts_per_hour: int = 100,
                 auto_escalation_time: timedelta = timedelta(hours=2)):
        """
        Initialize alert processor.
        
        Args:
            min_risk_threshold: Minimum risk score to generate alerts
            max_alerts_per_hour: Maximum alerts to process per hour (rate limiting)
            auto_escalation_time: Time after which unacknowledged alerts are escalated
        """
        self.min_risk_threshold = min_risk_threshold
        self.max_alerts_per_hour = max_alerts_per_hour
        self.auto_escalation_time = auto_escalation_time
        
        self.alert_store = {}  # alert_id -> Alert
        self.alert_groups = {}  # group_id -> List[Alert]
        self.grouper = AlertGrouper()
        
        # Rate limiting
        self.hourly_alert_count = 0
        self.last_hour_reset = datetime.now()
        
        # Statistics
        self.stats = {
            'total_alerts_created': 0,
            'alerts_by_category': defaultdict(int),
            'alerts_by_risk_level': defaultdict(int),
            'false_positive_rate': 0.0
        }
    
    def process_risk_assessments(self, risk_assessments: List[Dict]) -> List[Alert]:
        """
        Process risk assessments and create alerts for high-risk events.
        
        Args:
            risk_assessments: List of events with risk assessments
            
        Returns:
            List of created alerts
        """
        created_alerts = []
        
        # Reset hourly counter if needed
        self._check_hourly_reset()
        
        for assessment in risk_assessments:
            risk_data = assessment.get('risk_assessment', {})
            risk_score = risk_data.get('risk_score', 0)
            
            # Check if alert should be created
            if (risk_score >= self.min_risk_threshold and 
                self.hourly_alert_count < self.max_alerts_per_hour):
                
                alert = self._create_alert_from_assessment(assessment)
                created_alerts.append(alert)
                
                # Store alert
                self.alert_store[alert.alert_id] = alert
                
                # Update statistics
                self._update_statistics(alert)
                
                self.hourly_alert_count += 1
        
        # Group new alerts
        if created_alerts:
            self._group_new_alerts(created_alerts)
        
        return created_alerts
    
    def _create_alert_from_assessment(self, assessment: Dict) -> Alert:
        """Create Alert object from risk assessment."""
        risk_data = assessment['risk_assessment']
        log_features = assessment.get('log_features', {})
        
        # Generate alert ID
        alert_id = self._generate_alert_id(assessment)
        
        # Create title and description
        title = self._generate_alert_title(risk_data, log_features)
        description = self._generate_alert_description(risk_data, assessment)
        
        alert = Alert(
            alert_id=alert_id,
            title=title,
            description=description,
            risk_score=risk_data['risk_score'],
            risk_level=risk_data['risk_level'],
            threat_category=risk_data['threat_category'],
            source_data=assessment,
            timestamp=risk_data.get('timestamp', datetime.now())
        )
        
        # Add relevant tags
        self._add_alert_tags(alert, risk_data, log_features)
        
        return alert
    
    def _generate_alert_id(self, assessment: Dict) -> str:
        """Generate unique alert ID."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        risk_score = assessment['risk_assessment']['risk_score']
        category = assessment['risk_assessment']['threat_category']
        
        hash_input = f"{timestamp}_{risk_score}_{category}"
        hash_suffix = hashlib.md5(hash_input.encode()).hexdigest()[:6]
        
        return f"ALERT_{timestamp}_{hash_suffix}"
    
    def _generate_alert_title(self, risk_data: Dict, log_features: Dict) -> str:
        """Generate descriptive alert title."""
        threat_category = risk_data['threat_category'].replace('_', ' ').title()
        risk_level = risk_data['risk_level'].upper()
        
        # Add specific details based on detected threats
        details = []
        detected_threats = risk_data.get('details', {}).get('detected_threats', [])
        
        if detected_threats:
            threat_types = [t['type'].replace('_', ' ').title() for t in detected_threats[:2]]
            details.extend(threat_types)
        
        hostname = log_features.get('hostname', 'Unknown Host')
        
        if details:
            return f"{risk_level} Risk: {', '.join(details)} on {hostname}"
        else:
            return f"{risk_level} Risk: {threat_category} Activity on {hostname}"
    
    def _generate_alert_description(self, risk_data: Dict, assessment: Dict) -> str:
        """Generate detailed alert description."""
        description_parts = []
        
        # Risk summary
        description_parts.append(f"Risk Score: {risk_data['risk_score']}/100")
        description_parts.append(f"Threat Category: {risk_data['threat_category']}")
        
        # Detected threats
        detected_threats = risk_data.get('details', {}).get('detected_threats', [])
        if detected_threats:
            threat_list = [f"- {t['type']} (severity: {t['severity']})" for t in detected_threats]
            description_parts.append("Detected Threats:")
            description_parts.extend(threat_list)
        
        # System indicators
        system_indicators = risk_data.get('details', {}).get('system_indicators', [])
        if system_indicators:
            description_parts.append("System Indicators:")
            description_parts.extend([f"- {indicator}" for indicator in system_indicators])
        
        # Recommendations
        recommendations = risk_data.get('details', {}).get('recommendations', [])
        if recommendations:
            description_parts.append("Recommendations:")
            description_parts.extend([f"- {rec}" for rec in recommendations[:3]])
        
        return "\n".join(description_parts)
    
    def _add_alert_tags(self, alert: Alert, risk_data: Dict, log_features: Dict):
        """Add relevant tags to alert."""
        # Add risk level tag
        alert.add_tag(f"risk_level:{risk_data['risk_level']}")
        
        # Add threat category tag
        alert.add_tag(f"category:{risk_data['threat_category']}")
        
        # Add hostname tag
        hostname = log_features.get('hostname')
        if hostname:
            alert.add_tag(f"host:{hostname}")
        
        # Add service tag
        service = log_features.get('service')
        if service:
            alert.add_tag(f"service:{service}")
        
        # Add time-based tags
        timestamp = alert.timestamp
        if not log_features.get('is_business_hours', True):
            alert.add_tag("after_hours")
        
        if timestamp.weekday() >= 5:
            alert.add_tag("weekend")
    
    def _group_new_alerts(self, new_alerts: List[Alert]):
        """Group new alerts with existing ones."""
        # Get recent alerts for grouping (last 2 hours)
        cutoff_time = datetime.now() - timedelta(hours=2)
        recent_alerts = [
            alert for alert in self.alert_store.values()
            if alert.timestamp >= cutoff_time
        ]
        
        # Group all recent alerts including new ones
        all_recent = recent_alerts + new_alerts
        groups = self.grouper.group_alerts(all_recent)
        
        # Update group storage
        for group in groups:
            if len(group) > 1:  # Only store actual groups
                group_summary = self.grouper.create_group_summary(group)
                group_id = group_summary['group_id']
                self.alert_groups[group_id] = group
    
    def _check_hourly_reset(self):
        """Reset hourly alert counter if needed."""
        now = datetime.now()
        if now - self.last_hour_reset >= timedelta(hours=1):
            self.hourly_alert_count = 0
            self.last_hour_reset = now
    
    def _update_statistics(self, alert: Alert):
        """Update processing statistics."""
        self.stats['total_alerts_created'] += 1
        self.stats['alerts_by_category'][alert.threat_category] += 1
        self.stats['alerts_by_risk_level'][alert.risk_level] += 1
    
    def get_active_alerts(self, 
                         status_filter: Optional[List[AlertStatus]] = None,
                         priority_filter: Optional[List[AlertPriority]] = None) -> List[Alert]:
        """Get active alerts with optional filtering."""
        alerts = list(self.alert_store.values())
        
        if status_filter:
            alerts = [alert for alert in alerts if alert.status in status_filter]
        
        if priority_filter:
            alerts = [alert for alert in alerts if alert.priority in priority_filter]
        
        return sorted(alerts, key=lambda x: (x.priority.value, x.risk_score), reverse=True)
    
    def get_alert_groups(self) -> List[Dict]:
        """Get all alert groups with summaries."""
        group_summaries = []
        
        for group_id, alerts in self.alert_groups.items():
            summary = self.grouper.create_group_summary(alerts)
            group_summaries.append(summary)
        
        return sorted(group_summaries, key=lambda x: x['max_risk_score'], reverse=True)
    
    def auto_escalate_alerts(self):
        """Automatically escalate unacknowledged alerts after timeout."""
        cutoff_time = datetime.now() - self.auto_escalation_time
        
        for alert in self.alert_store.values():
            if (alert.status == AlertStatus.NEW and 
                alert.timestamp <= cutoff_time):
                alert.escalate()
    
    def get_statistics(self) -> Dict:
        """Get processing statistics."""
        total_alerts = len(self.alert_store)
        resolved_alerts = len([a for a in self.alert_store.values() 
                              if a.status == AlertStatus.RESOLVED])
        false_positives = len([a for a in self.alert_store.values() 
                              if a.status == AlertStatus.FALSE_POSITIVE])
        
        stats = self.stats.copy()
        stats.update({
            'total_stored_alerts': total_alerts,
            'resolved_alerts': resolved_alerts,
            'false_positives': false_positives,
            'resolution_rate': resolved_alerts / total_alerts if total_alerts > 0 else 0,
            'false_positive_rate': false_positives / total_alerts if total_alerts > 0 else 0
        })
        
        return stats


# Example usage
if __name__ == "__main__":
    print("Testing alert processing system...")
    
    # Sample risk assessments
    sample_assessments = [
        {
            'anomaly_score': 0.85,
            'log_features': {
                'hostname': 'web-server-01',
                'service': 'nginx',
                'timestamp': datetime.now(),
                'is_business_hours': False
            },
            'metric_features': {
                'cpu_percent_total': 90.0,
                'memory_percent': 75.0
            },
            'risk_assessment': {
                'risk_score': 82.5,
                'risk_level': 'high',
                'threat_category': 'authentication',
                'timestamp': datetime.now(),
                'details': {
                    'detected_threats': [
                        {'type': 'failed_login', 'severity': 60},
                        {'type': 'brute_force', 'severity': 80}
                    ],
                    'system_indicators': ['High CPU usage: 90.0%'],
                    'recommendations': [
                        'Implement account lockout policies',
                        'Review authentication logs'
                    ]
                }
            }
        },
        {
            'anomaly_score': 0.95,
            'log_features': {
                'hostname': 'db-server-01',
                'service': 'mysql',
                'timestamp': datetime.now()
            },
            'metric_features': {
                'cpu_percent_total': 95.0,
                'memory_percent': 88.0
            },
            'risk_assessment': {
                'risk_score': 94.2,
                'risk_level': 'critical',
                'threat_category': 'network_intrusion',
                'timestamp': datetime.now(),
                'details': {
                    'detected_threats': [
                        {'type': 'sql_injection', 'severity': 90}
                    ],
                    'system_indicators': ['High CPU usage: 95.0%', 'High memory usage: 88.0%'],
                    'recommendations': [
                        'Implement input validation',
                        'Review database security'
                    ]
                }
            }
        }
    ]
    
    # Initialize alert processor
    processor = AlertProcessor(min_risk_threshold=70.0)
    
    # Process assessments
    print("\n=== Processing Risk Assessments ===")
    alerts = processor.process_risk_assessments(sample_assessments)
    
    print(f"Created {len(alerts)} alerts")
    
    for alert in alerts:
        print(f"\nAlert: {alert.alert_id}")
        print(f"  Title: {alert.title}")
        print(f"  Risk Score: {alert.risk_score}")
        print(f"  Priority: {alert.priority.name}")
        print(f"  Tags: {list(alert.tags)}")
    
    # Test alert management
    if alerts:
        print(f"\n=== Testing Alert Management ===")
        test_alert = alerts[0]
        
        print(f"Acknowledging alert {test_alert.alert_id}")
        test_alert.acknowledge("security_analyst", "Investigating suspicious login attempts")
        
        print(f"Alert status: {test_alert.status.value}")
        print(f"Assigned to: {test_alert.assigned_to}")
    
    # Get statistics
    stats = processor.get_statistics()
    print(f"\n=== Statistics ===")
    print(json.dumps(stats, indent=2, default=str))
