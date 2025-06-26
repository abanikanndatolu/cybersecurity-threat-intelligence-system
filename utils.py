import re
import ipaddress
import hashlib
from urllib.parse import urlparse
import socket
from datetime import datetime, timedelta
import json

def extract_iocs_from_text(text):
    """
    Extract various types of Indicators of Compromise (IOCs) from text.
    Returns a dictionary with IOC types as keys and lists of found IOCs as values.
    """
    iocs = {
        'ipv4': [],
        'ipv6': [],
        'domain': [],
        'url': [],
        'email': [],
        'md5': [],
        'sha1': [],
        'sha256': [],
        'cve': []
    }
    
    # IPv4 addresses
    ipv4_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    ipv4_matches = re.findall(ipv4_pattern, text)
    for ip in ipv4_matches:
        if is_valid_ip(ip) and not is_private_ip(ip):
            iocs['ipv4'].append(ip)
    
    # IPv6 addresses
    ipv6_pattern = r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}\b|\b(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}\b|\b[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}\b|\b:(?::[0-9a-fA-F]{1,4}){1,7}\b|\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b'
    ipv6_matches = re.findall(ipv6_pattern, text)
    for ip in ipv6_matches:
        if is_valid_ipv6(ip):
            iocs['ipv6'].append(ip)
    
    # Domain names (more sophisticated pattern)
    domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    domain_matches = re.findall(domain_pattern, text)
    for domain in domain_matches:
        if is_valid_domain(domain) and not is_common_domain(domain):
            iocs['domain'].append(domain.lower())
    
    # URLs
    url_pattern = r'https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:[\w.])*)?)?'
    url_matches = re.findall(url_pattern, text)
    for url in url_matches:
        parsed = urlparse(url)
        if parsed.netloc and not is_common_domain(parsed.netloc):
            iocs['url'].append(url)
    
    # Email addresses
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    email_matches = re.findall(email_pattern, text)
    for email in email_matches:
        if not is_common_email_domain(email.split('@')[1]):
            iocs['email'].append(email.lower())
    
    # MD5 hashes
    md5_pattern = r'\b[a-fA-F0-9]{32}\b'
    md5_matches = re.findall(md5_pattern, text)
    iocs['md5'].extend([h.lower() for h in md5_matches])
    
    # SHA1 hashes
    sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
    sha1_matches = re.findall(sha1_pattern, text)
    iocs['sha1'].extend([h.lower() for h in sha1_matches])
    
    # SHA256 hashes
    sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
    sha256_matches = re.findall(sha256_pattern, text)
    iocs['sha256'].extend([h.lower() for h in sha256_matches])
    
    # CVE identifiers
    cve_pattern = r'\bCVE-\d{4}-\d{4,7}\b'
    cve_matches = re.findall(cve_pattern, text, re.IGNORECASE)
    iocs['cve'].extend([cve.upper() for cve in cve_matches])
    
    # Remove duplicates
    for ioc_type in iocs:
        iocs[ioc_type] = list(set(iocs[ioc_type]))
    
    return iocs

def is_valid_ip(ip_string):
    """Check if string is a valid IP address"""
    try:
        ipaddress.ip_address(ip_string)
        return True
    except ValueError:
        return False

def is_valid_ipv6(ip_string):
    """Check if string is a valid IPv6 address"""
    try:
        ipaddress.IPv6Address(ip_string)
        return True
    except ValueError:
        return False

def is_private_ip(ip_string):
    """Check if IP address is private/reserved"""
    try:
        ip = ipaddress.ip_address(ip_string)
        return ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local
    except ValueError:
        return True  # If invalid, treat as private to exclude

def is_valid_domain(domain):
    """Basic domain validation"""
    if len(domain) > 253:
        return False
    if domain.endswith('.'):
        domain = domain[:-1]
    
    allowed = re.compile(r'^[a-zA-Z0-9.-]+$')
    if not allowed.match(domain):
        return False
    
    parts = domain.split('.')
    if len(parts) < 2:
        return False
    
    for part in parts:
        if len(part) == 0 or len(part) > 63:
            return False
        if part.startswith('-') or part.endswith('-'):
            return False
    
    return True

def is_valid_hash(hash_string, hash_type):
    """Validate hash format"""
    hash_lengths = {
        'md5': 32,
        'sha1': 40,
        'sha256': 64
    }
    
    if hash_type not in hash_lengths:
        return False
    
    if len(hash_string) != hash_lengths[hash_type]:
        return False
    
    return re.match(r'^[a-fA-F0-9]+$', hash_string) is not None

def is_common_domain(domain):
    """Check if domain is a common legitimate domain to reduce false positives"""
    common_domains = {
        'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com',
        'twitter.com', 'linkedin.com', 'github.com', 'stackoverflow.com',
        'wikipedia.org', 'youtube.com', 'gmail.com', 'yahoo.com', 'outlook.com',
        'reddit.com', 'instagram.com', 'tiktok.com', 'netflix.com', 'adobe.com',
        'salesforce.com', 'oracle.com', 'ibm.com', 'cisco.com', 'vmware.com'
    }
    
    domain = domain.lower()
    if domain in common_domains:
        return True
    
    # Check if it's a subdomain of common domains
    for common in common_domains:
        if domain.endswith('.' + common):
            return True
    
    return False

def is_common_email_domain(domain):
    """Check if email domain is common to reduce false positives"""
    common_email_domains = {
        'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com',
        'icloud.com', 'protonmail.com', 'mail.com', 'yandex.com', 'zoho.com'
    }
    return domain.lower() in common_email_domains

def calculate_ioc_risk_score(ioc_type, ioc_value, enrichment_data=None):
    """Calculate a risk score for an IOC based on type and enrichment data"""
    base_scores = {
        'ipv4': 50,
        'ipv6': 50,
        'domain': 40,
        'url': 60,
        'email': 30,
        'md5': 70,
        'sha1': 70,
        'sha256': 70,
        'cve': 80
    }
    
    score = base_scores.get(ioc_type, 50)
    
    if enrichment_data:
        # Adjust score based on VirusTotal results
        if 'virustotal' in enrichment_data:
            vt_data = enrichment_data['virustotal']
            malicious_votes = vt_data.get('malicious_votes', 0)
            total_votes = vt_data.get('total_votes', 0)
            
            if total_votes > 0:
                malicious_ratio = malicious_votes / total_votes
                score += malicious_ratio * 30  # Add up to 30 points
        
        # Adjust score based on Shodan results
        if 'shodan' in enrichment_data:
            shodan_data = enrichment_data['shodan']
            ports = shodan_data.get('ports', [])
            
            # Suspicious ports increase score
            suspicious_ports = {22, 23, 135, 139, 445, 1433, 3389, 5900}
            if any(port in suspicious_ports for port in ports):
                score += 15
    
    return min(score, 100)  # Cap at 100

def format_timestamp(timestamp):
    """Format timestamp for display"""
    if isinstance(timestamp, str):
        try:
            timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        except:
            return timestamp
    
    if isinstance(timestamp, datetime):
        now = datetime.now()
        diff = now - timestamp
        
        if diff.days > 0:
            return f"{diff.days} days ago"
        elif diff.seconds > 3600:
            hours = diff.seconds // 3600
            return f"{hours} hours ago"
        elif diff.seconds > 60:
            minutes = diff.seconds // 60
            return f"{minutes} minutes ago"
        else:
            return "Just now"
    
    return str(timestamp)

def sanitize_input(input_string):
    """Sanitize user input to prevent injection attacks"""
    if not isinstance(input_string, str):
        return str(input_string)
    
    # Remove potentially dangerous characters
    sanitized = re.sub(r'[<>"\';\\]', '', input_string)
    
    # Limit length
    sanitized = sanitized[:1000]
    
    return sanitized.strip()

def validate_ioc_input(ioc_value, ioc_type):
    """Validate IOC input based on type"""
    ioc_value = sanitize_input(ioc_value)
    
    validators = {
        'ipv4': lambda x: is_valid_ip(x) and not is_private_ip(x),
        'ipv6': lambda x: is_valid_ipv6(x),
        'domain': lambda x: is_valid_domain(x) and len(x) <= 253,
        'url': lambda x: bool(urlparse(x).netloc),
        'email': lambda x: '@' in x and is_valid_domain(x.split('@')[1]),
        'md5': lambda x: is_valid_hash(x, 'md5'),
        'sha1': lambda x: is_valid_hash(x, 'sha1'),
        'sha256': lambda x: is_valid_hash(x, 'sha256'),
        'cve': lambda x: re.match(r'^CVE-\d{4}-\d{4,7}$', x, re.IGNORECASE) is not None
    }
    
    validator = validators.get(ioc_type)
    if validator:
        return validator(ioc_value)
    
    return True  # Default to valid for unknown types

def generate_ioc_context(ioc_value, ioc_type, enrichment_data=None):
    """Generate contextual information about an IOC"""
    context = {
        'type_description': {
            'ipv4': 'IPv4 Address',
            'ipv6': 'IPv6 Address',
            'domain': 'Domain Name',
            'url': 'URL',
            'email': 'Email Address',
            'md5': 'MD5 Hash',
            'sha1': 'SHA1 Hash',
            'sha256': 'SHA256 Hash',
            'cve': 'CVE Identifier'
        }.get(ioc_type, 'Unknown'),
        'risk_level': 'Unknown',
        'recommendations': []
    }
    
    # Calculate risk score
    risk_score = calculate_ioc_risk_score(ioc_type, ioc_value, enrichment_data)
    
    if risk_score >= 80:
        context['risk_level'] = 'Critical'
        context['recommendations'].append('Block immediately')
        context['recommendations'].append('Investigate all related activity')
    elif risk_score >= 60:
        context['risk_level'] = 'High'
        context['recommendations'].append('Monitor closely')
        context['recommendations'].append('Consider blocking')
    elif risk_score >= 40:
        context['risk_level'] = 'Medium'
        context['recommendations'].append('Monitor for suspicious activity')
    else:
        context['risk_level'] = 'Low'
        context['recommendations'].append('Continue monitoring')
    
    # Add type-specific recommendations
    if ioc_type in ['ipv4', 'ipv6']:
        context['recommendations'].append('Check firewall logs')
        context['recommendations'].append('Verify network connections')
    elif ioc_type == 'domain':
        context['recommendations'].append('Check DNS logs')
        context['recommendations'].append('Monitor web traffic')
    elif ioc_type == 'url':
        context['recommendations'].append('Check web proxy logs')
        context['recommendations'].append('Scan for malware')
    elif ioc_type in ['md5', 'sha1', 'sha256']:
        context['recommendations'].append('Scan systems for file')
        context['recommendations'].append('Check antivirus logs')
    
    return context

def export_iocs_to_json(iocs):
    """Export IOCs to JSON format"""
    export_data = {
        'export_timestamp': datetime.now().isoformat(),
        'total_iocs': len(iocs),
        'iocs': []
    }
    
    for ioc in iocs:
        export_data['iocs'].append({
            'value': ioc['value'],
            'type': ioc['type'],
            'source': ioc['source'],
            'first_seen': ioc['first_seen'],
            'last_seen': ioc['last_seen'],
            'confidence': ioc['confidence'],
            'severity': ioc['severity'],
            'tags': ioc['tags'].split(',') if ioc['tags'] else []
        })
    
    return json.dumps(export_data, indent=2)

def import_iocs_from_json(json_data):
    """Import IOCs from JSON format"""
    try:
        data = json.loads(json_data)
        imported_iocs = []
        
        for ioc_data in data.get('iocs', []):
            if validate_ioc_input(ioc_data['value'], ioc_data['type']):
                imported_iocs.append({
                    'value': ioc_data['value'],
                    'type': ioc_data['type'],
                    'source': ioc_data.get('source', 'import'),
                    'confidence': ioc_data.get('confidence', 50),
                    'severity': ioc_data.get('severity', 'medium'),
                    'tags': ','.join(ioc_data.get('tags', []))
                })
        
        return imported_iocs
    
    except json.JSONDecodeError:
        return []

if __name__ == '__main__':
    # Test the utility functions
    test_text = """
    The malicious IP address 192.168.1.100 and 8.8.8.8 were observed.
    Also found domain evil-domain.com and legitimate google.com.
    Hash: d41d8cd98f00b204e9800998ecf8427e
    CVE-2021-44228 was exploited.
    """
    
    iocs = extract_iocs_from_text(test_text)
    print("Extracted IOCs:")
    for ioc_type, values in iocs.items():
        if values:
            print(f"  {ioc_type}: {values}")
    
    # Test validation
    print(f"\nValidation tests:")
    print(f"Valid IP: {validate_ioc_input('8.8.8.8', 'ipv4')}")
    print(f"Invalid IP: {validate_ioc_input('999.999.999.999', 'ipv4')}")
    print(f"Valid domain: {validate_ioc_input('example.com', 'domain')}")
    print(f"Valid hash: {validate_ioc_input('d41d8cd98f00b204e9800998ecf8427e', 'md5')}")

