"""
Threat intelligence feed integration module.
Provides interfaces to external threat intelligence sources and IOC databases.
"""

import requests
import json
import hashlib
import ipaddress
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Union
import re
import time
from urllib.parse import urlparse


class ThreatIntelligence:
    """Base class for threat intelligence sources."""
    
    def __init__(self, api_key: Optional[str] = None, rate_limit: int = 100):
        """
        Initialize threat intelligence source.
        
        Args:
            api_key: API key for the service (if required)
            rate_limit: Maximum requests per hour
        """
        self.api_key = api_key
        self.rate_limit = rate_limit
        self.request_count = 0
        self.last_reset = datetime.now()
        
        # Cache for threat intelligence data
        self.ioc_cache = {}
        self.cache_ttl = timedelta(hours=1)
    
    def _check_rate_limit(self) -> bool:
        """Check if we're within rate limits."""
        now = datetime.now()
        if now - self.last_reset >= timedelta(hours=1):
            self.request_count = 0
            self.last_reset = now
        
        return self.request_count < self.rate_limit
    
    def _make_request(self, url: str, headers: Optional[Dict] = None, params: Optional[Dict] = None) -> Optional[Dict]:
        """Make HTTP request with rate limiting."""
        if not self._check_rate_limit():
            print(f"Rate limit exceeded for {self.__class__.__name__}")
            return None
        
        try:
            response = requests.get(url, headers=headers, params=params, timeout=10)
            self.request_count += 1
            
            if response.status_code == 200:
                return response.json()
            else:
                print(f"API request failed: {response.status_code}")
                return None
                
        except Exception as e:
            print(f"Request error: {e}")
            return None
    
    def lookup_ip(self, ip_address: str) -> Dict:
        """Lookup IP address in threat intelligence."""
        raise NotImplementedError("Subclasses must implement lookup_ip")
    
    def lookup_domain(self, domain: str) -> Dict:
        """Lookup domain in threat intelligence."""
        raise NotImplementedError("Subclasses must implement lookup_domain")
    
    def lookup_hash(self, file_hash: str) -> Dict:
        """Lookup file hash in threat intelligence."""
        raise NotImplementedError("Subclasses must implement lookup_hash")


class VirusTotalAPI(ThreatIntelligence):
    """VirusTotal API integration (placeholder implementation)."""
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, rate_limit=4)  # Free tier: 4 requests/minute
        self.base_url = "https://www.virustotal.com/vtapi/v2"
    
    def lookup_ip(self, ip_address: str) -> Dict:
        """Lookup IP address reputation."""
        # Placeholder implementation - would require actual API key
        if not self.api_key:
            return self._generate_mock_ip_data(ip_address)
        
        url = f"{self.base_url}/ip-address/report"
        params = {
            'apikey': self.api_key,
            'ip': ip_address
        }
        
        result = self._make_request(url, params=params)
        if result:
            return {
                'source': 'virustotal',
                'ip': ip_address,
                'malicious': result.get('detected_urls', []),
                'reputation_score': len(result.get('detected_urls', [])),
                'last_seen': result.get('scan_date'),
                'raw_data': result
            }
        
        return self._generate_mock_ip_data(ip_address)
    
    def lookup_domain(self, domain: str) -> Dict:
        """Lookup domain reputation."""
        if not self.api_key:
            return self._generate_mock_domain_data(domain)
        
        url = f"{self.base_url}/domain/report"
        params = {
            'apikey': self.api_key,
            'domain': domain
        }
        
        result = self._make_request(url, params=params)
        if result:
            return {
                'source': 'virustotal',
                'domain': domain,
                'malicious': result.get('positives', 0) > 0,
                'detection_ratio': f"{result.get('positives', 0)}/{result.get('total', 0)}",
                'categories': result.get('categories', []),
                'raw_data': result
            }
        
        return self._generate_mock_domain_data(domain)
    
    def lookup_hash(self, file_hash: str) -> Dict:
        """Lookup file hash reputation."""
        if not self.api_key:
            return self._generate_mock_hash_data(file_hash)
        
        url = f"{self.base_url}/file/report"
        params = {
            'apikey': self.api_key,
            'resource': file_hash
        }
        
        result = self._make_request(url, params=params)
        if result:
            return {
                'source': 'virustotal',
                'hash': file_hash,
                'malicious': result.get('positives', 0) > 0,
                'detection_ratio': f"{result.get('positives', 0)}/{result.get('total', 0)}",
                'scan_date': result.get('scan_date'),
                'raw_data': result
            }
        
        return self._generate_mock_hash_data(file_hash)
    
    def _generate_mock_ip_data(self, ip: str) -> Dict:
        """Generate mock IP reputation data for testing."""
        # Simple heuristic for demo purposes
        is_private = ipaddress.ip_address(ip).is_private
        is_suspicious = ip.startswith(('10.0.0.', '192.168.1.')) and not is_private
        
        return {
            'source': 'virustotal_mock',
            'ip': ip,
            'malicious': is_suspicious,
            'reputation_score': 5 if is_suspicious else 0,
            'last_seen': datetime.now().isoformat(),
            'categories': ['malware'] if is_suspicious else ['clean']
        }
    
    def _generate_mock_domain_data(self, domain: str) -> Dict:
        """Generate mock domain reputation data for testing."""
        suspicious_domains = ['malware.com', 'phishing.net', 'badsite.org']
        is_suspicious = any(bad in domain.lower() for bad in suspicious_domains)
        
        return {
            'source': 'virustotal_mock',
            'domain': domain,
            'malicious': is_suspicious,
            'detection_ratio': '5/70' if is_suspicious else '0/70',
            'categories': ['malware', 'phishing'] if is_suspicious else ['clean']
        }
    
    def _generate_mock_hash_data(self, file_hash: str) -> Dict:
        """Generate mock hash reputation data for testing."""
        # Simple heuristic based on hash characteristics
        hash_int = int(file_hash[:8], 16) if len(file_hash) >= 8 else 0
        is_suspicious = hash_int % 10 < 2  # 20% chance of being suspicious
        
        return {
            'source': 'virustotal_mock',
            'hash': file_hash,
            'malicious': is_suspicious,
            'detection_ratio': '15/70' if is_suspicious else '0/70',
            'scan_date': datetime.now().isoformat()
        }


class AbuseIPDBAPI(ThreatIntelligence):
    """AbuseIPDB API integration (placeholder implementation)."""
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, rate_limit=1000)  # 1000 requests/day
        self.base_url = "https://api.abuseipdb.com/api/v2"
    
    def lookup_ip(self, ip_address: str) -> Dict:
        """Check IP address against AbuseIPDB."""
        if not self.api_key:
            return self._generate_mock_abuse_data(ip_address)
        
        url = f"{self.base_url}/check"
        headers = {
            'Key': self.api_key,
            'Accept': 'application/json'
        }
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': 90,
            'verbose': ''
        }
        
        result = self._make_request(url, headers=headers, params=params)
        if result and 'data' in result:
            data = result['data']
            return {
                'source': 'abuseipdb',
                'ip': ip_address,
                'abuse_confidence': data.get('abuseConfidencePercentage', 0),
                'is_public': data.get('isPublic', False),
                'country_code': data.get('countryCode'),
                'usage_type': data.get('usageType'),
                'isp': data.get('isp'),
                'total_reports': data.get('totalReports', 0),
                'raw_data': result
            }
        
        return self._generate_mock_abuse_data(ip_address)
    
    def lookup_domain(self, domain: str) -> Dict:
        """AbuseIPDB doesn't support domain lookup directly."""
        return {'source': 'abuseipdb', 'domain': domain, 'supported': False}
    
    def lookup_hash(self, file_hash: str) -> Dict:
        """AbuseIPDB doesn't support hash lookup."""
        return {'source': 'abuseipdb', 'hash': file_hash, 'supported': False}
    
    def _generate_mock_abuse_data(self, ip: str) -> Dict:
        """Generate mock AbuseIPDB data for testing."""
        try:
            ip_obj = ipaddress.ip_address(ip)
            is_private = ip_obj.is_private
            
            # Mock abuse confidence based on IP characteristics
            abuse_confidence = 0
            if not is_private:
                if ip.startswith(('1.', '2.', '3.')):
                    abuse_confidence = 75  # High confidence for certain ranges
                elif ip.startswith(('192.168.', '10.', '172.')):
                    abuse_confidence = 0   # Private IPs
                else:
                    abuse_confidence = 25  # Medium confidence for others
            
            return {
                'source': 'abuseipdb_mock',
                'ip': ip,
                'abuse_confidence': abuse_confidence,
                'is_public': not is_private,
                'country_code': 'US',
                'usage_type': 'datacenter' if abuse_confidence > 50 else 'residential',
                'total_reports': abuse_confidence // 10
            }
        except ValueError:
            return {'source': 'abuseipdb_mock', 'ip': ip, 'error': 'Invalid IP address'}


class ThreatFeedAggregator:
    """Aggregates data from multiple threat intelligence sources."""
    
    def __init__(self, sources: Optional[List[ThreatIntelligence]] = None):
        """
        Initialize threat feed aggregator.
        
        Args:
            sources: List of threat intelligence sources
        """
        if sources is None:
            # Initialize with mock sources for demonstration
            self.sources = [
                VirusTotalAPI(),
                AbuseIPDBAPI()
            ]
        else:
            self.sources = sources
        
        # IOC extraction patterns
        self.ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        self.domain_pattern = re.compile(r'\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\b')
        self.hash_pattern = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
        self.url_pattern = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+')
    
    def extract_iocs_from_text(self, text: str) -> Dict[str, Set[str]]:
        """
        Extract Indicators of Compromise (IOCs) from text.
        
        Args:
            text: Text to analyze
            
        Returns:
            Dictionary with IOC types and sets of found indicators
        """
        iocs = {
            'ips': set(),
            'domains': set(),
            'hashes': set(),
            'urls': set()
        }
        
        # Extract IP addresses
        ips = self.ip_pattern.findall(text)
        for ip in ips:
            try:
                # Validate IP address
                ipaddress.ip_address(ip)
                iocs['ips'].add(ip)
            except ValueError:
                continue
        
        # Extract domains
        domains = self.domain_pattern.findall(text)
        for domain_match in domains:
            if isinstance(domain_match, tuple):
                domain = ''.join(domain_match)
            else:
                domain = domain_match
            
            # Basic domain validation
            if '.' in domain and len(domain) > 3:
                iocs['domains'].add(domain.lower())
        
        # Extract hashes
        hashes = self.hash_pattern.findall(text)
        for hash_val in hashes:
            if len(hash_val) in [32, 40, 64]:  # MD5, SHA1, SHA256
                iocs['hashes'].add(hash_val.lower())
        
        # Extract URLs
        urls = self.url_pattern.findall(text)
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.netloc:
                    iocs['urls'].add(url)
            except Exception:
                continue
        
        return iocs
    
    def lookup_ip_reputation(self, ip_address: str) -> Dict:
        """
        Lookup IP reputation across all sources.
        
        Args:
            ip_address: IP address to lookup
            
        Returns:
            Aggregated reputation data
        """
        results = []
        
        for source in self.sources:
            try:
                result = source.lookup_ip(ip_address)
                if result:
                    results.append(result)
            except Exception as e:
                print(f"Error querying {source.__class__.__name__}: {e}")
        
        return self._aggregate_ip_results(ip_address, results)
    
    def lookup_domain_reputation(self, domain: str) -> Dict:
        """
        Lookup domain reputation across all sources.
        
        Args:
            domain: Domain to lookup
            
        Returns:
            Aggregated reputation data
        """
        results = []
        
        for source in self.sources:
            try:
                result = source.lookup_domain(domain)
                if result and result.get('supported', True):
                    results.append(result)
            except Exception as e:
                print(f"Error querying {source.__class__.__name__}: {e}")
        
        return self._aggregate_domain_results(domain, results)
    
    def lookup_hash_reputation(self, file_hash: str) -> Dict:
        """
        Lookup file hash reputation across all sources.
        
        Args:
            file_hash: File hash to lookup
            
        Returns:
            Aggregated reputation data
        """
        results = []
        
        for source in self.sources:
            try:
                result = source.lookup_hash(file_hash)
                if result and result.get('supported', True):
                    results.append(result)
            except Exception as e:
                print(f"Error querying {source.__class__.__name__}: {e}")
        
        return self._aggregate_hash_results(file_hash, results)
    
    def analyze_log_for_threats(self, log_message: str) -> Dict:
        """
        Analyze log message for threat indicators.
        
        Args:
            log_message: Log message to analyze
            
        Returns:
            Threat analysis results
        """
        # Extract IOCs
        iocs = self.extract_iocs_from_text(log_message)
        
        threat_results = {
            'iocs_found': iocs,
            'reputation_checks': {},
            'threat_score': 0,
            'threats_detected': []
        }
        
        total_threats = 0
        
        # Check IP reputations
        for ip in list(iocs['ips'])[:5]:  # Limit to 5 IPs to avoid rate limits
            rep_data = self.lookup_ip_reputation(ip)
            threat_results['reputation_checks'][ip] = rep_data
            
            if rep_data.get('is_malicious', False):
                total_threats += 1
                threat_results['threats_detected'].append(f"Malicious IP: {ip}")
        
        # Check domain reputations
        for domain in list(iocs['domains'])[:3]:  # Limit to 3 domains
            rep_data = self.lookup_domain_reputation(domain)
            threat_results['reputation_checks'][domain] = rep_data
            
            if rep_data.get('is_malicious', False):
                total_threats += 1
                threat_results['threats_detected'].append(f"Malicious domain: {domain}")
        
        # Calculate threat score
        ioc_count = sum(len(ioc_set) for ioc_set in iocs.values())
        threat_results['threat_score'] = min(100, (total_threats * 30) + (ioc_count * 5))
        
        return threat_results
    
    def _aggregate_ip_results(self, ip: str, results: List[Dict]) -> Dict:
        """Aggregate IP reputation results from multiple sources."""
        if not results:
            return {'ip': ip, 'sources': 0, 'is_malicious': False}
        
        malicious_count = 0
        abuse_scores = []
        sources = []
        
        for result in results:
            sources.append(result.get('source', 'unknown'))
            
            # Check various malicious indicators
            if result.get('malicious', False):
                malicious_count += 1
            
            if result.get('reputation_score', 0) > 0:
                malicious_count += 1
            
            abuse_confidence = result.get('abuse_confidence', 0)
            if abuse_confidence > 0:
                abuse_scores.append(abuse_confidence)
        
        avg_abuse_score = sum(abuse_scores) / len(abuse_scores) if abuse_scores else 0
        
        return {
            'ip': ip,
            'sources': len(results),
            'source_names': sources,
            'is_malicious': malicious_count > 0,
            'malicious_sources': malicious_count,
            'average_abuse_score': avg_abuse_score,
            'confidence': min(100, (malicious_count * 40) + (avg_abuse_score * 0.6)),
            'raw_results': results
        }
    
    def _aggregate_domain_results(self, domain: str, results: List[Dict]) -> Dict:
        """Aggregate domain reputation results from multiple sources."""
        if not results:
            return {'domain': domain, 'sources': 0, 'is_malicious': False}
        
        malicious_count = 0
        sources = []
        categories = set()
        
        for result in results:
            sources.append(result.get('source', 'unknown'))
            
            if result.get('malicious', False):
                malicious_count += 1
            
            result_categories = result.get('categories', [])
            if isinstance(result_categories, list):
                categories.update(result_categories)
        
        return {
            'domain': domain,
            'sources': len(results),
            'source_names': sources,
            'is_malicious': malicious_count > 0,
            'malicious_sources': malicious_count,
            'categories': list(categories),
            'confidence': min(100, malicious_count * 50),
            'raw_results': results
        }
    
    def _aggregate_hash_results(self, file_hash: str, results: List[Dict]) -> Dict:
        """Aggregate hash reputation results from multiple sources."""
        if not results:
            return {'hash': file_hash, 'sources': 0, 'is_malicious': False}
        
        malicious_count = 0
        sources = []
        detection_ratios = []
        
        for result in results:
            sources.append(result.get('source', 'unknown'))
            
            if result.get('malicious', False):
                malicious_count += 1
            
            detection_ratio = result.get('detection_ratio', '0/0')
            if '/' in detection_ratio:
                try:
                    detected, total = map(int, detection_ratio.split('/'))
                    if total > 0:
                        detection_ratios.append(detected / total)
                except ValueError:
                    pass
        
        avg_detection_rate = sum(detection_ratios) / len(detection_ratios) if detection_ratios else 0
        
        return {
            'hash': file_hash,
            'sources': len(results),
            'source_names': sources,
            'is_malicious': malicious_count > 0,
            'malicious_sources': malicious_count,
            'average_detection_rate': avg_detection_rate,
            'confidence': min(100, (malicious_count * 40) + (avg_detection_rate * 60)),
            'raw_results': results
        }


# Example usage and testing
if __name__ == "__main__":
    print("Testing threat intelligence integration...")
    
    # Initialize aggregator
    aggregator = ThreatFeedAggregator()
    
    # Test IOC extraction
    sample_text = """
    Suspicious activity detected from IP 192.168.1.100 and 8.8.8.8.
    Connection to malware.com and download of file with hash 
    d41d8cd98f00b204e9800998ecf8427e detected.
    URL: https://badsite.org/malware.exe accessed.
    """
    
    print("\n=== IOC Extraction Test ===")
    iocs = aggregator.extract_iocs_from_text(sample_text)
    for ioc_type, ioc_set in iocs.items():
        if ioc_set:
            print(f"{ioc_type}: {list(ioc_set)}")
    
    # Test IP reputation lookup
    print("\n=== IP Reputation Test ===")
    test_ips = ['8.8.8.8', '192.168.1.100', '1.2.3.4']
    
    for ip in test_ips:
        reputation = aggregator.lookup_ip_reputation(ip)
        print(f"IP {ip}: Malicious={reputation.get('is_malicious', False)}, "
              f"Confidence={reputation.get('confidence', 0)}")
    
    # Test domain reputation lookup
    print("\n=== Domain Reputation Test ===")
    test_domains = ['google.com', 'malware.com', 'example.org']
    
    for domain in test_domains:
        reputation = aggregator.lookup_domain_reputation(domain)
        print(f"Domain {domain}: Malicious={reputation.get('is_malicious', False)}, "
              f"Categories={reputation.get('categories', [])}")
    
    # Test log analysis
    print("\n=== Log Analysis Test ===")
    sample_log = "Failed login from 1.2.3.4 to admin account, followed by connection to malware.com"
    
    analysis = aggregator.analyze_log_for_threats(sample_log)
    print(f"Threat Score: {analysis['threat_score']}")
    print(f"Threats Detected: {analysis['threats_detected']}")
    print(f"IOCs Found: {dict(analysis['iocs_found'])}")
