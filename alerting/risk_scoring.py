"""
Risk scoring module for converting anomaly scores to actionable risk levels.
Provides threat classification and severity assessment.
"""

import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
from enum import Enum
import json


class RiskLevel(Enum):
    """Risk level enumeration."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatCategory(Enum):
    """Threat category enumeration."""
    AUTHENTICATION = "authentication"
    MALWARE = "malware"
    NETWORK_INTRUSION = "network_intrusion"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SYSTEM_ANOMALY = "system_anomaly"
    UNKNOWN = "unknown"


class RiskScorer:
    """Convert anomaly scores to risk scores and classifications."""
    
    def __init__(self, 
                 risk_thresholds: Optional[Dict[str, float]] = None,
                 severity_weights: Optional[Dict[str, float]] = None):
        """
        Initialize risk scorer with configurable thresholds.
        
        Args:
            risk_thresholds: Custom risk level thresholds
            severity_weights: Weights for different threat indicators
        """
        # Default risk thresholds (0-100 scale)
        self.risk_thresholds = risk_thresholds or {
            'low': 30.0,
            'medium': 60.0,
            'high': 85.0,
            'critical': 95.0
        }
        
        # Weights for different threat indicators
        self.severity_weights = severity_weights or {
            'anomaly_score': 0.4,
            'threat_patterns': 0.3,
            'system_impact': 0.2,
            'temporal_factors': 0.1
        }
        
        # Threat pattern scoring rules
        self.threat_patterns = {
            'failed_login': {'base_score': 20, 'category': ThreatCategory.AUTHENTICATION},
            'brute_force': {'base_score': 60, 'category': ThreatCategory.AUTHENTICATION},
            'sql_injection': {'base_score': 80, 'category': ThreatCategory.NETWORK_INTRUSION},
            'xss_attempt': {'base_score': 70, 'category': ThreatCategory.NETWORK_INTRUSION},
            'directory_traversal': {'base_score': 75, 'category': ThreatCategory.NETWORK_INTRUSION},
            'malware_signature': {'base_score': 90, 'category': ThreatCategory.MALWARE},
            'privilege_escalation': {'base_score': 85, 'category': ThreatCategory.PRIVILEGE_ESCALATION},
            'data_exfiltration': {'base_score': 95, 'category': ThreatCategory.DATA_EXFILTRATION},
            'port_scan': {'base_score': 40, 'category': ThreatCategory.NETWORK_INTRUSION},
            'suspicious_user_agent': {'base_score': 30, 'category': ThreatCategory.NETWORK_INTRUSION}
        }
    
    def calculate_risk_score(self, 
                           anomaly_score: float,
                           log_features: Dict,
                           metric_features: Dict,
                           context: Optional[Dict] = None) -> Dict:
        """
        Calculate comprehensive risk score from multiple factors.
        
        Args:
            anomaly_score: ML model anomaly score (0-1)
            log_features: Extracted log features
            metric_features: System metric features
            context: Additional context information
            
        Returns:
            Dictionary with risk assessment details
        """
        context = context or {}
        
        # 1. Convert anomaly score to 0-100 scale
        anomaly_component = anomaly_score * 100
        
        # 2. Calculate threat pattern score
        threat_component = self._calculate_threat_pattern_score(log_features)
        
        # 3. Calculate system impact score
        impact_component = self._calculate_system_impact_score(metric_features)
        
        # 4. Calculate temporal factors
        temporal_component = self._calculate_temporal_factors(log_features, context)
        
        # 5. Weighted combination
        risk_score = (
            anomaly_component * self.severity_weights['anomaly_score'] +
            threat_component * self.severity_weights['threat_patterns'] +
            impact_component * self.severity_weights['system_impact'] +
            temporal_component * self.severity_weights['temporal_factors']
        )
        
        # Ensure score is in 0-100 range
        risk_score = np.clip(risk_score, 0, 100)
        
        # Determine risk level and category
        risk_level = self._get_risk_level(risk_score)
        threat_category = self._get_primary_threat_category(log_features)
        
        return {
            'risk_score': round(risk_score, 2),
            'risk_level': risk_level.value,
            'threat_category': threat_category.value,
            'components': {
                'anomaly_score': round(anomaly_component, 2),
                'threat_patterns': round(threat_component, 2),
                'system_impact': round(impact_component, 2),
                'temporal_factors': round(temporal_component, 2)
            },
            'timestamp': datetime.now(),
            'details': self._get_risk_details(log_features, metric_features)
        }
    
    def _calculate_threat_pattern_score(self, log_features: Dict) -> float:
        """Calculate score based on detected threat patterns."""
        total_score = 0
        pattern_count = 0
        
        for pattern_name, pattern_info in self.threat_patterns.items():
            # Check if pattern was detected in log features
            pattern_key = f'has_{pattern_name}'
            threat_count_key = f'threat_{pattern_name}'
            
            if log_features.get(pattern_key, False):
                base_score = pattern_info['base_score']
                # Multiply by count if available
                multiplier = log_features.get(threat_count_key, 1)
                multiplier = min(multiplier, 5)  # Cap at 5x
                
                pattern_score = base_score * (1 + (multiplier - 1) * 0.2)
                total_score += pattern_score
                pattern_count += 1
        
        # Average score, with bonus for multiple patterns
        if pattern_count == 0:
            return 0
        
        avg_score = total_score / pattern_count
        
        # Bonus for multiple different threat patterns
        if pattern_count > 1:
            avg_score *= (1 + (pattern_count - 1) * 0.1)
        
        return min(avg_score, 100)
    
    def _calculate_system_impact_score(self, metric_features: Dict) -> float:
        """Calculate score based on system resource impact."""
        impact_score = 0
        
        # CPU impact
        cpu_percent = metric_features.get('cpu_percent_total', 0)
        if cpu_percent > 90:
            impact_score += 30
        elif cpu_percent > 75:
            impact_score += 20
        elif cpu_percent > 50:
            impact_score += 10
        
        # Memory impact
        memory_percent = metric_features.get('memory_percent', 0)
        if memory_percent > 90:
            impact_score += 25
        elif memory_percent > 80:
            impact_score += 15
        elif memory_percent > 60:
            impact_score += 5
        
        # Disk impact
        disk_percent = metric_features.get('disk_max_percent', 0)
        if disk_percent > 95:
            impact_score += 20
        elif disk_percent > 85:
            impact_score += 10
        
        # Network impact
        active_connections = metric_features.get('network_active_connections', 0)
        if active_connections > 1000:
            impact_score += 15
        elif active_connections > 500:
            impact_score += 8
        
        # Process impact
        total_processes = metric_features.get('total_processes', 0)
        if total_processes > 500:
            impact_score += 10
        elif total_processes > 300:
            impact_score += 5
        
        return min(impact_score, 100)
    
    def _calculate_temporal_factors(self, log_features: Dict, context: Dict) -> float:
        """Calculate score based on temporal patterns."""
        temporal_score = 0
        
        # Time of day factor
        timestamp = log_features.get('timestamp')
        if isinstance(timestamp, datetime):
            hour = timestamp.hour
            
            # Higher risk during off-hours
            if hour < 6 or hour > 22:  # Night time
                temporal_score += 20
            elif hour < 9 or hour > 18:  # Outside business hours
                temporal_score += 10
            
            # Weekend factor
            if timestamp.weekday() >= 5:  # Weekend
                temporal_score += 15
        
        # Frequency factor from context
        recent_events = context.get('recent_similar_events', 0)
        if recent_events > 10:
            temporal_score += 30
        elif recent_events > 5:
            temporal_score += 20
        elif recent_events > 2:
            temporal_score += 10
        
        return min(temporal_score, 100)
    
    def _get_risk_level(self, risk_score: float) -> RiskLevel:
        """Determine risk level based on score."""
        if risk_score >= self.risk_thresholds['critical']:
            return RiskLevel.CRITICAL
        elif risk_score >= self.risk_thresholds['high']:
            return RiskLevel.HIGH
        elif risk_score >= self.risk_thresholds['medium']:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW
    
    def _get_primary_threat_category(self, log_features: Dict) -> ThreatCategory:
        """Determine primary threat category based on detected patterns."""
        detected_categories = {}
        
        for pattern_name, pattern_info in self.threat_patterns.items():
            pattern_key = f'has_{pattern_name}'
            if log_features.get(pattern_key, False):
                category = pattern_info['category']
                score = pattern_info['base_score']
                
                if category not in detected_categories:
                    detected_categories[category] = 0
                detected_categories[category] += score
        
        if not detected_categories:
            return ThreatCategory.SYSTEM_ANOMALY
        
        # Return category with highest total score
        return max(detected_categories.items(), key=lambda x: x[1])[0]
    
    def _get_risk_details(self, log_features: Dict, metric_features: Dict) -> Dict:
        """Generate detailed risk assessment information."""
        details = {
            'detected_threats': [],
            'system_indicators': [],
            'recommendations': []
        }
        
        # Detected threat patterns
        for pattern_name, pattern_info in self.threat_patterns.items():
            pattern_key = f'has_{pattern_name}'
            if log_features.get(pattern_key, False):
                details['detected_threats'].append({
                    'type': pattern_name,
                    'category': pattern_info['category'].value,
                    'severity': pattern_info['base_score']
                })
        
        # System performance indicators
        cpu_percent = metric_features.get('cpu_percent_total', 0)
        memory_percent = metric_features.get('memory_percent', 0)
        
        if cpu_percent > 80:
            details['system_indicators'].append(f"High CPU usage: {cpu_percent:.1f}%")
        if memory_percent > 80:
            details['system_indicators'].append(f"High memory usage: {memory_percent:.1f}%")
        
        # Generate recommendations
        details['recommendations'] = self._generate_recommendations(log_features, metric_features)
        
        return details
    
    def _generate_recommendations(self, log_features: Dict, metric_features: Dict) -> List[str]:
        """Generate security recommendations based on detected issues."""
        recommendations = []
        
        # Authentication-related recommendations
        if log_features.get('has_failed_login', False):
            recommendations.append("Review authentication logs and consider implementing account lockout policies")
        
        if log_features.get('has_brute_force', False):
            recommendations.append("Implement rate limiting and IP blocking for failed login attempts")
        
        # Network security recommendations
        if log_features.get('has_sql_injection', False):
            recommendations.append("Review web application security and implement input validation")
        
        if log_features.get('has_port_scan', False):
            recommendations.append("Review firewall rules and network segmentation")
        
        # System performance recommendations
        cpu_percent = metric_features.get('cpu_percent_total', 0)
        if cpu_percent > 90:
            recommendations.append("Investigate high CPU usage and potential resource exhaustion attacks")
        
        memory_percent = metric_features.get('memory_percent', 0)
        if memory_percent > 90:
            recommendations.append("Monitor memory usage for potential memory leaks or DoS attacks")
        
        return recommendations


def batch_risk_assessment(events: List[Dict], risk_scorer: RiskScorer) -> List[Dict]:
    """
    Perform risk assessment on a batch of events.
    
    Args:
        events: List of event dictionaries with features and anomaly scores
        risk_scorer: Configured RiskScorer instance
        
    Returns:
        List of events with risk assessments added
    """
    assessed_events = []
    
    for event in events:
        anomaly_score = event.get('anomaly_score', 0)
        log_features = event.get('log_features', {})
        metric_features = event.get('metric_features', {})
        context = event.get('context', {})
        
        # Calculate risk assessment
        risk_assessment = risk_scorer.calculate_risk_score(
            anomaly_score, log_features, metric_features, context
        )
        
        # Add risk assessment to event
        event_with_risk = event.copy()
        event_with_risk['risk_assessment'] = risk_assessment
        
        assessed_events.append(event_with_risk)
    
    return assessed_events


def filter_high_risk_events(events: List[Dict], min_risk_score: float = 70.0) -> List[Dict]:
    """
    Filter events to only include those above a minimum risk threshold.
    
    Args:
        events: List of events with risk assessments
        min_risk_score: Minimum risk score threshold
        
    Returns:
        Filtered list of high-risk events
    """
    high_risk_events = []
    
    for event in events:
        risk_assessment = event.get('risk_assessment', {})
        risk_score = risk_assessment.get('risk_score', 0)
        
        if risk_score >= min_risk_score:
            high_risk_events.append(event)
    
    return high_risk_events


def generate_risk_summary(events: List[Dict]) -> Dict:
    """
    Generate summary statistics for risk assessments.
    
    Args:
        events: List of events with risk assessments
        
    Returns:
        Dictionary with risk summary statistics
    """
    if not events:
        return {
            'total_events': 0,
            'risk_distribution': {},
            'threat_categories': {},
            'average_risk_score': 0,
            'max_risk_score': 0
        }
    
    risk_scores = []
    risk_levels = []
    threat_categories = []
    
    for event in events:
        risk_assessment = event.get('risk_assessment', {})
        
        risk_score = risk_assessment.get('risk_score', 0)
        risk_level = risk_assessment.get('risk_level', 'low')
        threat_category = risk_assessment.get('threat_category', 'unknown')
        
        risk_scores.append(risk_score)
        risk_levels.append(risk_level)
        threat_categories.append(threat_category)
    
    # Calculate distributions
    risk_distribution = {}
    for level in risk_levels:
        risk_distribution[level] = risk_distribution.get(level, 0) + 1
    
    category_distribution = {}
    for category in threat_categories:
        category_distribution[category] = category_distribution.get(category, 0) + 1
    
    return {
        'total_events': len(events),
        'risk_distribution': risk_distribution,
        'threat_categories': category_distribution,
        'average_risk_score': round(np.mean(risk_scores), 2) if risk_scores else 0,
        'max_risk_score': round(max(risk_scores), 2) if risk_scores else 0,
        'min_risk_score': round(min(risk_scores), 2) if risk_scores else 0
    }


# Example usage
if __name__ == "__main__":
    print("Testing risk scoring system...")
    
    # Create sample events
    sample_events = [
        {
            'anomaly_score': 0.8,
            'log_features': {
                'has_failed_login': True,
                'threat_failed_login': 3,
                'has_brute_force': True,
                'timestamp': datetime.now(),
                'is_business_hours': False
            },
            'metric_features': {
                'cpu_percent_total': 85.0,
                'memory_percent': 70.0,
                'network_active_connections': 150
            }
        },
        {
            'anomaly_score': 0.95,
            'log_features': {
                'has_sql_injection': True,
                'threat_sql_injection': 1,
                'has_malware_signature': True,
                'timestamp': datetime.now()
            },
            'metric_features': {
                'cpu_percent_total': 95.0,
                'memory_percent': 88.0,
                'network_active_connections': 800
            }
        },
        {
            'anomaly_score': 0.3,
            'log_features': {
                'timestamp': datetime.now(),
                'message_length': 50
            },
            'metric_features': {
                'cpu_percent_total': 25.0,
                'memory_percent': 45.0,
                'network_active_connections': 50
            }
        }
    ]
    
    # Initialize risk scorer
    risk_scorer = RiskScorer()
    
    # Perform risk assessment
    print("\n=== Risk Assessment Results ===")
    assessed_events = batch_risk_assessment(sample_events, risk_scorer)
    
    for i, event in enumerate(assessed_events):
        risk_assessment = event['risk_assessment']
        print(f"\nEvent {i+1}:")
        print(f"  Risk Score: {risk_assessment['risk_score']}")
        print(f"  Risk Level: {risk_assessment['risk_level']}")
        print(f"  Threat Category: {risk_assessment['threat_category']}")
        print(f"  Components: {risk_assessment['components']}")
        
        if risk_assessment['details']['detected_threats']:
            print(f"  Detected Threats: {[t['type'] for t in risk_assessment['details']['detected_threats']]}")
    
    # Filter high-risk events
    high_risk_events = filter_high_risk_events(assessed_events, min_risk_score=70.0)
    print(f"\n=== High Risk Events: {len(high_risk_events)} out of {len(assessed_events)} ===")
    
    # Generate summary
    summary = generate_risk_summary(assessed_events)
    print(f"\n=== Risk Summary ===")
    print(json.dumps(summary, indent=2))
