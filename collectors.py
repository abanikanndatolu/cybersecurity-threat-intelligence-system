import requests
import feedparser
from bs4 import BeautifulSoup
import re
import hashlib
from datetime import datetime, timedelta
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import socket
import ipaddress
from urllib.parse import urlparse, urljoin
import dns.resolver
import whois
import logging

from database import (
    add_article, add_ioc, get_active_data_sources, update_data_source_poll_time,
    get_setting, add_relationship
)
from utils import extract_iocs_from_text, is_valid_ip, is_valid_domain, is_valid_hash

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class OSINTCollector:
    """Main OSINT data collection class"""
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        
    def collect_from_all_sources(self):
        """Collect data from all active sources"""
        sources = get_active_data_sources()
        results = []
        
        with ThreadPoolExecutor(max_workers=5) as executor:
            future_to_source = {}
            
            for source in sources:
                if source['type'] == 'rss':
                    future = executor.submit(self.collect_from_rss, source)
                elif source['type'] == 'web_scrape':
                    future = executor.submit(self.collect_from_web_scrape, source)
                elif source['type'] == 'api':
                    future = executor.submit(self.collect_from_api, source)
                else:
                    continue
                    
                future_to_source[future] = source
            
            for future in as_completed(future_to_source):
                source = future_to_source[future]
                try:
                    result = future.result()
                    results.append({
                        'source': source['name'],
                        'success': True,
                        'data': result
                    })
                    update_data_source_poll_time(source['id'])
                except Exception as e:
                    logger.error(f"Error collecting from {source['name']}: {str(e)}")
                    results.append({
                        'source': source['name'],
                        'success': False,
                        'error': str(e)
                    })
        
        return results
    
    def collect_from_rss(self, source):
        """Collect articles from RSS feeds"""
        try:
            feed = feedparser.parse(source['url'])
            articles_added = 0
            
            for entry in feed.entries[:20]:  # Limit to 20 most recent
                # Parse published date
                published_date = None
                if hasattr(entry, 'published_parsed') and entry.published_parsed:
                    published_date = datetime(*entry.published_parsed[:6])
                
                # Get content
                content = ""
                if hasattr(entry, 'content') and entry.content:
                    content = entry.content[0].value
                elif hasattr(entry, 'summary'):
                    content = entry.summary
                
                # Clean HTML from content
                if content:
                    soup = BeautifulSoup(content, 'html.parser')
                    content = soup.get_text()
                
                # Add article to database
                article_id = add_article(
                    title=entry.title,
                    url=entry.link,
                    source_name=source['name'],
                    published_date=published_date,
                    content_summary=content[:500] if content else None,
                    raw_content=content
                )
                
                if article_id:
                    articles_added += 1
                    # Extract IOCs from content
                    self.extract_and_store_iocs(content, source['name'], article_id)
            
            return {'articles_added': articles_added}
            
        except Exception as e:
            logger.error(f"RSS collection error for {source['name']}: {str(e)}")
            raise
    
    def collect_from_web_scrape(self, source):
        """Collect data from web scraping"""
        try:
            response = self.session.get(source['url'], timeout=30)
            response.raise_for_status()
            
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Extract text content
            text_content = soup.get_text()
            
            # Extract IOCs
            iocs_found = self.extract_and_store_iocs(text_content, source['name'])
            
            return {'iocs_found': len(iocs_found)}
            
        except Exception as e:
            logger.error(f"Web scraping error for {source['name']}: {str(e)}")
            raise
    
    def collect_from_api(self, source):
        """Collect data from API endpoints"""
        try:
            headers = {}
            if source['api_key']:
                headers['Authorization'] = f"Bearer {source['api_key']}"
            
            response = self.session.get(source['url'], headers=headers, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            
            # Process API response (this would be customized per API)
            processed_items = self.process_api_response(data, source['name'])
            
            return {'items_processed': processed_items}
            
        except Exception as e:
            logger.error(f"API collection error for {source['name']}: {str(e)}")
            raise
    
    def extract_and_store_iocs(self, text, source_name, article_id=None):
        """Extract IOCs from text and store them"""
        iocs = extract_iocs_from_text(text)
        stored_iocs = []
        
        for ioc_type, ioc_values in iocs.items():
            for value in ioc_values:
                ioc_id = add_ioc(
                    value=value,
                    type=ioc_type,
                    source=source_name,
                    confidence=60  # Default confidence for automated extraction
                )
                
                if ioc_id:
                    stored_iocs.append({'id': ioc_id, 'value': value, 'type': ioc_type})
                    
                    # Create relationship to article if provided
                    if article_id:
                        add_relationship(
                            source_id=article_id,
                            source_type='article',
                            target_id=ioc_id,
                            target_type='ioc',
                            relationship_type='contains',
                            description=f"IOC extracted from article"
                        )
        
        return stored_iocs
    
    def process_api_response(self, data, source_name):
        """Process API response data (customizable per API)"""
        # This is a generic processor - would be customized for specific APIs
        processed = 0
        
        if isinstance(data, dict):
            # Look for common IOC fields
            for key, value in data.items():
                if key in ['indicators', 'iocs', 'observables']:
                    if isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                ioc_value = item.get('value') or item.get('indicator')
                                ioc_type = item.get('type') or 'unknown'
                                
                                if ioc_value:
                                    add_ioc(
                                        value=ioc_value,
                                        type=ioc_type,
                                        source=source_name,
                                        confidence=item.get('confidence', 70)
                                    )
                                    processed += 1
        
        return processed

class ThreatIntelligenceEnricher:
    """Enrich IOCs with additional threat intelligence"""
    
    def __init__(self):
        self.session = requests.Session()
        self.vt_api_key = get_setting('virustotal_api_key')
        self.shodan_api_key = get_setting('shodan_api_key')
    
    def enrich_ip_address(self, ip_address):
        """Enrich IP address with geolocation and threat intelligence"""
        enrichment_data = {}
        
        try:
            # Basic DNS lookup
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                enrichment_data['hostname'] = hostname
            except:
                pass
            
            # Geolocation (using a free service)
            try:
                response = self.session.get(f"http://ip-api.com/json/{ip_address}")
                if response.status_code == 200:
                    geo_data = response.json()
                    enrichment_data['geolocation'] = {
                        'country': geo_data.get('country'),
                        'city': geo_data.get('city'),
                        'isp': geo_data.get('isp'),
                        'org': geo_data.get('org')
                    }
            except:
                pass
            
            # VirusTotal lookup (if API key available)
            if self.vt_api_key:
                enrichment_data.update(self.virustotal_ip_lookup(ip_address))
            
            # Shodan lookup (if API key available)
            if self.shodan_api_key:
                enrichment_data.update(self.shodan_ip_lookup(ip_address))
                
        except Exception as e:
            logger.error(f"Error enriching IP {ip_address}: {str(e)}")
        
        return enrichment_data
    
    def enrich_domain(self, domain):
        """Enrich domain with DNS and threat intelligence"""
        enrichment_data = {}
        
        try:
            # DNS resolution
            try:
                answers = dns.resolver.resolve(domain, 'A')
                enrichment_data['a_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = dns.resolver.resolve(domain, 'MX')
                enrichment_data['mx_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            # WHOIS lookup
            try:
                w = whois.whois(domain)
                enrichment_data['whois'] = {
                    'registrar': w.registrar,
                    'creation_date': str(w.creation_date) if w.creation_date else None,
                    'expiration_date': str(w.expiration_date) if w.expiration_date else None
                }
            except:
                pass
            
            # VirusTotal lookup
            if self.vt_api_key:
                enrichment_data.update(self.virustotal_domain_lookup(domain))
                
        except Exception as e:
            logger.error(f"Error enriching domain {domain}: {str(e)}")
        
        return enrichment_data
    
    def enrich_hash(self, file_hash):
        """Enrich file hash with threat intelligence"""
        enrichment_data = {}
        
        try:
            # VirusTotal lookup
            if self.vt_api_key:
                enrichment_data.update(self.virustotal_hash_lookup(file_hash))
                
        except Exception as e:
            logger.error(f"Error enriching hash {file_hash}: {str(e)}")
        
        return enrichment_data
    
    def virustotal_ip_lookup(self, ip_address):
        """Lookup IP address in VirusTotal"""
        try:
            headers = {'X-Apikey': self.vt_api_key}
            response = self.session.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}",
                headers=headers
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'virustotal': {
                        'malicious_votes': data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {}).get('malicious', 0),
                        'reputation': data.get('data', {}).get('attributes', {}).get('reputation', 0)
                    }
                }
        except Exception as e:
            logger.error(f"VirusTotal IP lookup error: {str(e)}")
        
        return {}
    
    def virustotal_domain_lookup(self, domain):
        """Lookup domain in VirusTotal"""
        try:
            headers = {'X-Apikey': self.vt_api_key}
            response = self.session.get(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                headers=headers
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'virustotal': {
                        'malicious_votes': data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {}).get('malicious', 0),
                        'reputation': data.get('data', {}).get('attributes', {}).get('reputation', 0)
                    }
                }
        except Exception as e:
            logger.error(f"VirusTotal domain lookup error: {str(e)}")
        
        return {}
    
    def virustotal_hash_lookup(self, file_hash):
        """Lookup file hash in VirusTotal"""
        try:
            headers = {'X-Apikey': self.vt_api_key}
            response = self.session.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers=headers
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                return {
                    'virustotal': {
                        'malicious_votes': attributes.get('last_analysis_stats', {}).get('malicious', 0),
                        'total_votes': sum(attributes.get('last_analysis_stats', {}).values()),
                        'file_type': attributes.get('type_description'),
                        'file_size': attributes.get('size'),
                        'names': attributes.get('names', [])
                    }
                }
        except Exception as e:
            logger.error(f"VirusTotal hash lookup error: {str(e)}")
        
        return {}
    
    def shodan_ip_lookup(self, ip_address):
        """Lookup IP address in Shodan"""
        try:
            response = self.session.get(
                f"https://api.shodan.io/shodan/host/{ip_address}?key={self.shodan_api_key}"
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'shodan': {
                        'ports': data.get('ports', []),
                        'hostnames': data.get('hostnames', []),
                        'organization': data.get('org'),
                        'country': data.get('country_name'),
                        'city': data.get('city')
                    }
                }
        except Exception as e:
            logger.error(f"Shodan IP lookup error: {str(e)}")
        
        return {}

class AutomatedCollectionScheduler:
    """Schedule and manage automated OSINT collection"""
    
    def __init__(self):
        self.collector = OSINTCollector()
        self.enricher = ThreatIntelligenceEnricher()
        self.running = False
        self.collection_thread = None
    
    def start_automated_collection(self, interval_minutes=60):
        """Start automated collection process"""
        if self.running:
            return False
        
        self.running = True
        self.collection_thread = threading.Thread(
            target=self._collection_loop,
            args=(interval_minutes,),
            daemon=True
        )
        self.collection_thread.start()
        return True
    
    def stop_automated_collection(self):
        """Stop automated collection process"""
        self.running = False
        if self.collection_thread:
            self.collection_thread.join(timeout=5)
    
    def _collection_loop(self, interval_minutes):
        """Main collection loop"""
        while self.running:
            try:
                logger.info("Starting automated OSINT collection...")
                results = self.collector.collect_from_all_sources()
                
                # Log results
                for result in results:
                    if result['success']:
                        logger.info(f"Successfully collected from {result['source']}")
                    else:
                        logger.error(f"Failed to collect from {result['source']}: {result['error']}")
                
                logger.info("Automated OSINT collection completed")
                
            except Exception as e:
                logger.error(f"Error in collection loop: {str(e)}")
            
            # Wait for next collection cycle
            for _ in range(interval_minutes * 60):  # Convert minutes to seconds
                if not self.running:
                    break
                time.sleep(1)
    
    def run_single_collection(self):
        """Run a single collection cycle"""
        return self.collector.collect_from_all_sources()

# Global scheduler instance
collection_scheduler = AutomatedCollectionScheduler()

if __name__ == '__main__':
    # Test the collector
    collector = OSINTCollector()
    enricher = ThreatIntelligenceEnricher()
    
    # Test IOC extraction
    test_text = """
    The malicious IP address 192.168.1.100 was observed communicating with evil.com.
    The malware sample has MD5 hash d41d8cd98f00b204e9800998ecf8427e.
    """
    
    iocs = collector.extract_and_store_iocs(test_text, "test_source")
    print(f"Extracted IOCs: {iocs}")
    
    # Test enrichment
    if iocs:
        for ioc in iocs:
            if ioc['type'] == 'ipv4':
                enrichment = enricher.enrich_ip_address(ioc['value'])
                print(f"IP enrichment for {ioc['value']}: {enrichment}")

