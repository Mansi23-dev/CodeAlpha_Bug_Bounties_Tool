import streamlit as st
import socket
import requests
import urllib.parse
import ssl
import threading
import time
import json
import re
import base64
from datetime import datetime, timedelta
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
import hashlib
import random
import string
from urllib.robotparser import RobotFileParser
import subprocess
import os
from typing import List, Dict, Tuple, Optional, Set
import logging
import warnings
from collections import defaultdict
import ipaddress
import whois
from bs4 import BeautifulSoup
import certifi
import urllib3

# Suppress SSL warnings for testing
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings('ignore')

# Configure logging with better formatting
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Try importing DNS resolver with fallback
try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
    logger.warning("dnspython not installed. DNS enumeration will be limited.")

class AdvancedBugBountyScanner:
    def __init__(self, target_url: str, scan_intensity: str = "Normal"):
        """
        Initialize the advanced scanner with target URL
        """
        self.target_url = self.normalize_url(target_url)
        self.parsed_url = urllib.parse.urlparse(self.target_url)
        self.hostname = self.parsed_url.netloc.split(':')[0] if ':' in self.parsed_url.netloc else self.parsed_url.netloc
        self.results = {}
        self.vulnerabilities = []
        self.scan_progress = 0
        self.total_checks = 0
        self.scan_intensity = scan_intensity
        self.discovered_urls = set()
        self.technologies = set()
        self.rate_limit_delay = self._get_rate_limit()
        
        # Enhanced session configuration
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': self._get_random_user_agent(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
        
        # Configure SSL verification with fallback
        self.session.verify = certifi.where() if certifi else True
        
        # Set timeouts based on scan intensity
        self.timeout = {
            'Light': 5,
            'Normal': 10,
            'Aggressive': 20
        }.get(scan_intensity, 10)
    
    def normalize_url(self, url: str) -> str:
        """Normalize and validate URL"""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url.rstrip('/')
    
    def _get_random_user_agent(self) -> str:
        """Get random user agent for stealth"""
        user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        ]
        return random.choice(user_agents)
    
    def _get_rate_limit(self) -> float:
        """Get rate limit delay based on scan intensity"""
        delays = {
            'Light': 1.0,
            'Normal': 0.5,
            'Aggressive': 0.1
        }
        return delays.get(self.scan_intensity, 0.5)
    
    def update_progress(self, increment: int = 1):
        """Update scan progress"""
        self.scan_progress += increment
    
    def port_scan(self, ports: List[int]) -> List[Dict]:
        """
        Enhanced port scanning with service detection
        """
        open_ports = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((self.hostname, port))
                
                if result == 0:
                    service = self.get_service_info(port)
                    banner = self.grab_banner(sock, port)
                    
                    port_info = {
                        'port': port,
                        'service': service,
                        'banner': banner,
                        'risk_level': self.assess_port_risk(port, service, banner)
                    }
                    
                    # Check for specific vulnerabilities
                    vulnerabilities = self.check_port_vulnerabilities(port, service, banner)
                    if vulnerabilities:
                        port_info['vulnerabilities'] = vulnerabilities
                        self.vulnerabilities.extend(vulnerabilities)
                    
                    return port_info
                
                sock.close()
            except Exception as e:
                logger.error(f"Error scanning port {port}: {e}")
            return None
        
        # Parallel port scanning
        with ThreadPoolExecutor(max_workers=50) as executor:
            future_to_port = {executor.submit(scan_port, port): port for port in ports}
            
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    open_ports.append(result)
                self.update_progress()
        
        return open_ports
    
    def grab_banner(self, sock: socket.socket, port: int) -> str:
        """
        Grab service banner for fingerprinting
        """
        try:
            if port in [80, 8080, 8443]:
                sock.send(b"GET / HTTP/1.1\r\nHost: " + self.hostname.encode() + b"\r\n\r\n")
            elif port == 21:
                pass  # FTP sends banner automatically
            elif port == 22:
                pass  # SSH sends banner automatically
            elif port == 25:
                sock.send(b"EHLO test\r\n")
            
            sock.settimeout(2)
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:200]  # Limit banner length
        except:
            return ""
    
    def get_service_info(self, port: int) -> str:
        """
        Enhanced service detection
        """
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS-SSN",
            143: "IMAP", 443: "HTTPS", 993: "IMAPS", 995: "POP3S",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
            6379: "Redis", 27017: "MongoDB", 8080: "HTTP-Proxy",
            8443: "HTTPS-Alt", 9200: "Elasticsearch"
        }
        return services.get(port, f"Unknown-{port}")
    
    def assess_port_risk(self, port: int, service: str, banner: str) -> str:
        """
        Assess risk level of open port
        """
        high_risk_ports = [21, 23, 135, 3389, 5900, 6379, 27017]
        medium_risk_ports = [22, 25, 110, 143, 3306, 5432]
        
        if port in high_risk_ports:
            return "HIGH"
        elif port in medium_risk_ports:
            return "MEDIUM"
        elif "admin" in banner.lower() or "default" in banner.lower():
            return "MEDIUM"
        else:
            return "LOW"
    
    def check_port_vulnerabilities(self, port: int, service: str, banner: str) -> List[str]:
        """
        Check for port-specific vulnerabilities
        """
        vulnerabilities = []
        
        vuln_checks = {
            21: ["Anonymous FTP access possible", "Weak FTP authentication"],
            23: ["Telnet transmits credentials in plaintext", "No encryption"],
            25: ["Open SMTP relay possible", "Email spoofing risk"],
            135: ["RPC service vulnerable to buffer overflow", "MS-RPC exploits"],
            3389: ["RDP brute force attacks", "BlueKeep vulnerability (CVE-2019-0708)"],
            6379: ["Redis unauthorized access", "No authentication configured"],
            27017: ["MongoDB unauthorized access", "NoSQL injection possible"]
        }
        
        if port in vuln_checks:
            vulnerabilities.extend([f"Port {port} ({service}): {vuln}" for vuln in vuln_checks[port]])
        
        # Banner-based vulnerability detection
        if banner:
            if "microsoft" in banner.lower() and "2008" in banner:
                vulnerabilities.append(f"Outdated Microsoft service detected on port {port}")
            if "openssh" in banner.lower():
                # Extract version and check for known vulnerabilities
                version_match = re.search(r'OpenSSH[_\s](\d+\.\d+)', banner)
                if version_match and float(version_match.group(1)) < 7.4:
                    vulnerabilities.append(f"Outdated OpenSSH version on port {port}")
        
        return vulnerabilities
    
    def security_headers_scan(self) -> Dict:
        """
        Enhanced security headers analysis
        """
        try:
            response = self.session.get(self.target_url, timeout=10, allow_redirects=True)
            headers = {k.lower(): v for k, v in response.headers.items()}
            
            security_headers = {
                'content-security-policy': {
                    'present': False,
                    'value': '',
                    'risk': 'HIGH',
                    'description': 'Prevents XSS and data injection attacks'
                },
                'strict-transport-security': {
                    'present': False,
                    'value': '',
                    'risk': 'HIGH',
                    'description': 'Enforces HTTPS connections'
                },
                'x-content-type-options': {
                    'present': False,
                    'value': '',
                    'risk': 'MEDIUM',
                    'description': 'Prevents MIME type confusion attacks'
                },
                'x-frame-options': {
                    'present': False,
                    'value': '',
                    'risk': 'MEDIUM',
                    'description': 'Prevents clickjacking attacks'
                },
                'x-xss-protection': {
                    'present': False,
                    'value': '',
                    'risk': 'MEDIUM',
                    'description': 'Enables XSS filtering (deprecated but still useful)'
                },
                'referrer-policy': {
                    'present': False,
                    'value': '',
                    'risk': 'LOW',
                    'description': 'Controls referrer information'
                },
                'permissions-policy': {
                    'present': False,
                    'value': '',
                    'risk': 'LOW',
                    'description': 'Controls browser features and APIs'
                }
            }
            
            # Check each header
            for header_name, header_info in security_headers.items():
                if header_name in headers:
                    header_info['present'] = True
                    header_info['value'] = headers[header_name]
                else:
                    # Add vulnerability
                    self.vulnerabilities.append(
                        f"Missing Security Header: {header_name.upper()} - {header_info['description']}"
                    )
            
            # Additional checks
            server_header = headers.get('server', '')
            if server_header:
                if any(tech in server_header.lower() for tech in ['apache/2.2', 'nginx/1.0', 'iis/6.0']):
                    self.vulnerabilities.append(f"Outdated server software detected: {server_header}")
            
            # Cookie security
            set_cookie = headers.get('set-cookie', '')
            if set_cookie and 'secure' not in set_cookie.lower():
                self.vulnerabilities.append("Cookies not marked as Secure")
            if set_cookie and 'httponly' not in set_cookie.lower():
                self.vulnerabilities.append("Cookies not marked as HttpOnly")
            
            return {
                'headers': security_headers,
                'response_code': response.status_code,
                'server': server_header,
                'cookies': set_cookie
            }
            
        except Exception as e:
            logger.error(f"Error checking security headers: {e}")
            return {'error': str(e)}
    
    def ssl_analysis(self) -> Dict:
        """
        Enhanced SSL/TLS analysis
        """
        if self.parsed_url.scheme != 'https':
            return {'error': 'Target is not using HTTPS'}
        
        try:
            # Get certificate
            context = ssl.create_default_context()
            with socket.create_connection((self.hostname, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Analyze certificate
                    cert_info = {
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'version': cert['version'],
                        'serial_number': cert['serialNumber'],
                        'not_before': cert['notBefore'],
                        'not_after': cert['notAfter'],
                        'cipher': cipher,
                        'tls_version': version
                    }
                    
                    # Check for vulnerabilities
                    self.check_ssl_vulnerabilities(cert_info)
                    
                    return cert_info
                    
        except Exception as e:
            logger.error(f"Error analyzing SSL: {e}")
            self.vulnerabilities.append(f"SSL Analysis Error: {str(e)}")
            return {'error': str(e)}
    
    def check_ssl_vulnerabilities(self, cert_info: Dict):
        """
        Check SSL/TLS vulnerabilities
        """
        # Check TLS version
        if cert_info['tls_version'] in ['TLSv1', 'TLSv1.1']:
            self.vulnerabilities.append(f"Outdated TLS version: {cert_info['tls_version']}")
        
        # Check cipher strength
        cipher = cert_info.get('cipher', [])
        if cipher and len(cipher) > 2:
            if cipher[2] < 128:  # Key length
                self.vulnerabilities.append(f"Weak cipher suite: {cipher[0]} with {cipher[2]}-bit keys")
        
        # Check certificate expiry
        try:
            not_after = datetime.strptime(cert_info['not_after'], '%b %d %H:%M:%S %Y %Z')
            days_until_expiry = (not_after - datetime.now()).days
            
            if days_until_expiry < 0:
                self.vulnerabilities.append("SSL Certificate has expired")
            elif days_until_expiry < 30:
                self.vulnerabilities.append(f"SSL Certificate expires soon ({days_until_expiry} days)")
        except Exception as e:
            logger.error(f"Error checking certificate expiry: {e}")
    
    def web_vulnerability_scan(self) -> Dict:
        """
        Scan for common web vulnerabilities
        """
        results = {
            'sql_injection': self.test_sql_injection(),
            'xss': self.test_xss(),
            'directory_traversal': self.test_directory_traversal(),
            'csrf': self.test_csrf_protection(),
            'clickjacking': self.test_clickjacking()
        }
        
        return results
    
    def test_sql_injection(self) -> Dict:
        """
        Enhanced SQL injection testing with multiple techniques
        """
        # Extended payload list with various SQL injection techniques
        payloads = [
            # Classic SQL injection
            "' OR '1'='1",
            "' OR 1=1--",
            "' OR 'x'='x",
            "1' OR '1'='1' --",
            "admin'--",
            "' OR 1=1#",
            
            # Union-based injection
            "' UNION SELECT 1,2,3--",
            "' UNION SELECT NULL,NULL,NULL--",
            "' UNION ALL SELECT 1,2,3,4,5--",
            
            # Time-based blind injection
            "'; WAITFOR DELAY '00:00:05'--",
            "' OR SLEEP(5)--",
            "'; SELECT pg_sleep(5)--",
            
            # Boolean-based blind injection
            "' AND '1'='1",
            "' AND '1'='2",
            "1' AND 1=1--",
            "1' AND 1=2--",
            
            # Error-based injection
            "' AND (SELECT * FROM (SELECT COUNT(*),CONCAT((SELECT version()),0x3a,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--",
            "' extractvalue(1,concat(0x5c,version()))--",
            
            # Second-order injection
            "admin' AND '1'='1",
            "admin\' AND \'1\'=\'1",
            
            # NoSQL injection (for MongoDB, etc.)
            "{'$ne': null}",
            "{'$gt': ''}",
            "{\"username\":{\"$ne\": null}, \"password\":{\"$ne\": null}}"
        ]
        
        vulnerable_params = []
        error_indicators = [
            # MySQL errors
            'mysql_fetch_array', 'Warning: mysql_', 'valid MySQL result',
            'MySqlClient.', 'com.mysql.jdbc.exceptions',
            
            # PostgreSQL errors  
            'PostgreSQL query failed', 'pg_query()', 'pg_exec()',
            'supplied argument is not a valid PostgreSQL',
            
            # MS SQL Server errors
            'Microsoft ODBC SQL Server Driver', 'SQLServer JDBC Driver',
            'SqlException', 'ODBC SQL Server Driver',
            
            # Oracle errors
            'ORA-01756', 'oracle.jdbc.driver', 'SQLExceptionORA',
            
            # MS Access errors
            'Microsoft JET Database', 'Microsoft Access Driver',
            
            # Generic SQL errors
            'SQL syntax', 'sql error', 'syntax error',
            'database error', 'query failed'
        ]
        
        # Extended parameter list
        test_params = [
            'id', 'user', 'username', 'email', 'password', 'page', 'cat', 
            'category', 'item', 'product', 'search', 'q', 'query', 'keyword',
            'filter', 'sort', 'order', 'limit', 'offset', 'action', 'type',
            'name', 'value', 'data', 'token', 'session'
        ]
        
        # Test URL paths for REST APIs
        test_paths = [
            '/api/users/',
            '/api/search/',
            '/api/products/',
            '/api/login/'
        ]
        
        for param in test_params:
            time.sleep(self.rate_limit_delay)  # Rate limiting
            
            for payload in payloads[:10]:  # Limit payloads for performance
                try:
                    # Test GET parameters
                    test_url = f"{self.target_url}?{param}={urllib.parse.quote(payload)}"
                    response = self.session.get(test_url, timeout=self.timeout)
                    
                    # Check for SQL error messages
                    response_text = response.text.lower()
                    for error in error_indicators:
                        if error.lower() in response_text:
                            vulnerable_params.append({
                                'parameter': param,
                                'payload': payload,
                                'method': 'GET',
                                'evidence': f'SQL error detected: {error}',
                                'response_code': response.status_code
                            })
                            self.vulnerabilities.append(
                                f"HIGH: SQL Injection vulnerability in parameter '{param}' (Method: GET)"
                            )
                            break
                    
                    # Test for time-based blind SQL injection
                    if 'WAITFOR' in payload or 'SLEEP' in payload or 'pg_sleep' in payload:
                        start_time = time.time()
                        response = self.session.get(test_url, timeout=self.timeout + 6)
                        elapsed = time.time() - start_time
                        
                        if elapsed > 5:  # If response took more than 5 seconds
                            vulnerable_params.append({
                                'parameter': param,
                                'payload': payload,
                                'method': 'GET',
                                'evidence': f'Time-based blind SQL injection (delay: {elapsed:.2f}s)',
                                'response_code': response.status_code
                            })
                            self.vulnerabilities.append(
                                f"HIGH: Time-based SQL Injection in parameter '{param}'"
                            )
                            
                except requests.RequestException:
                    continue
                except Exception as e:
                    logger.debug(f"Error testing SQL injection: {e}")
                    continue
        
        # Test POST parameters if forms exist
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms[:3]:  # Limit to first 3 forms
                action = form.get('action', '')
                method = form.get('method', 'get').upper()
                
                if method == 'POST':
                    inputs = form.find_all('input')
                    for input_field in inputs:
                        input_name = input_field.get('name', '')
                        if input_name:
                            for payload in payloads[:5]:
                                try:
                                    post_data = {input_name: payload}
                                    post_url = urllib.parse.urljoin(self.target_url, action)
                                    response = self.session.post(post_url, data=post_data, timeout=self.timeout)
                                    
                                    # Check for errors
                                    if any(error.lower() in response.text.lower() for error in error_indicators):
                                        vulnerable_params.append({
                                            'parameter': input_name,
                                            'payload': payload,
                                            'method': 'POST',
                                            'form_action': action,
                                            'evidence': 'SQL error in POST request'
                                        })
                                        self.vulnerabilities.append(
                                            f"HIGH: SQL Injection in POST parameter '{input_name}'"
                                        )
                                        break
                                except:
                                    continue
        except:
            pass
        
        return {
            'vulnerable': len(vulnerable_params) > 0,
            'parameters': vulnerable_params,
            'tested_payloads': len(payloads),
            'severity': 'HIGH' if vulnerable_params else 'NONE'
        }
    
    def test_xss(self) -> Dict:
        """
        Test for Cross-Site Scripting vulnerabilities
        """
        payloads = [
            "<script>alert('XSS')</script>",
            "javascript:alert('XSS')",
            "<img src=x onerror=alert('XSS')>",
            "';alert('XSS');//",
            "<svg onload=alert('XSS')>",
            "\"><script>alert('XSS')</script>",
            "<iframe src=\"javascript:alert('XSS')\"></iframe>"
        ]
        
        vulnerable_params = []
        test_params = ['search', 'q', 'query', 'name', 'comment', 'message']
        
        for param in test_params:
            for payload in payloads:
                try:
                    test_url = f"{self.target_url}?{param}={urllib.parse.quote(payload)}"
                    response = self.session.get(test_url, timeout=5)
                    
                    # Check if payload is reflected in response
                    if payload in response.text or urllib.parse.unquote(payload) in response.text:
                        vulnerable_params.append({
                            'parameter': param,
                            'payload': payload,
                            'evidence': 'Payload reflected in response'
                        })
                        self.vulnerabilities.append(f"XSS vulnerability in parameter: {param}")
                        break
                        
                except Exception as e:
                    continue
        
        return {
            'vulnerable': len(vulnerable_params) > 0,
            'parameters': vulnerable_params,
            'tested_payloads': len(payloads)
        }
    
    def test_directory_traversal(self) -> Dict:
        """
        Test for directory traversal vulnerabilities
        """
        payloads = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..%252f..%252f..%252fetc%252fpasswd"
        ]
        
        indicators = [
            'root:', 'daemon:', 'bin:', 'sys:', 'sync:',
            '[boot loader]', '[operating systems]', 'localhost'
        ]
        
        vulnerable_params = []
        test_params = ['file', 'path', 'dir', 'page', 'include', 'document']
        
        for param in test_params:
            for payload in payloads:
                try:
                    test_url = f"{self.target_url}?{param}={urllib.parse.quote(payload)}"
                    response = self.session.get(test_url, timeout=5)
                    
                    if any(indicator in response.text.lower() for indicator in indicators):
                        vulnerable_params.append({
                            'parameter': param,
                            'payload': payload,
                            'evidence': 'System file content detected'
                        })
                        self.vulnerabilities.append(f"Directory traversal vulnerability in parameter: {param}")
                        break
                        
                except Exception as e:
                    continue
        
        return {
            'vulnerable': len(vulnerable_params) > 0,
            'parameters': vulnerable_params
        }
    
    def test_csrf_protection(self) -> Dict:
        """
        Test CSRF protection mechanisms
        """
        try:
            response = self.session.get(self.target_url, timeout=10)
            
            # Check for CSRF tokens in forms
            csrf_tokens = re.findall(r'name=["\'](?:csrf|_token|authenticity_token)["\'][^>]*value=["\']([^"\']+)["\']', response.text, re.IGNORECASE)
            
            # Check for forms without CSRF protection
            forms = re.findall(r'<form[^>]*>(.*?)</form>', response.text, re.DOTALL | re.IGNORECASE)
            unprotected_forms = []
            
            for i, form in enumerate(forms):
                if not any(token_type in form.lower() for token_type in ['csrf', '_token', 'authenticity_token']):
                    if 'method="post"' in form.lower() or 'method=post' in form.lower():
                        unprotected_forms.append(f"Form {i+1}")
            
            if unprotected_forms:
                self.vulnerabilities.append(f"Forms without CSRF protection detected: {', '.join(unprotected_forms)}")
            
            return {
                'csrf_tokens_found': len(csrf_tokens),
                'unprotected_forms': unprotected_forms,
                'protected': len(csrf_tokens) > 0 and len(unprotected_forms) == 0
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def test_clickjacking(self) -> Dict:
        """
        Test clickjacking protection
        """
        try:
            response = self.session.get(self.target_url, timeout=10)
            headers = {k.lower(): v for k, v in response.headers.items()}
            
            x_frame_options = headers.get('x-frame-options', '').lower()
            csp = headers.get('content-security-policy', '').lower()
            
            protected = False
            protection_method = []
            
            if x_frame_options:
                if x_frame_options in ['deny', 'sameorigin']:
                    protected = True
                    protection_method.append(f"X-Frame-Options: {x_frame_options}")
            
            if 'frame-ancestors' in csp:
                protected = True
                protection_method.append("CSP frame-ancestors directive")
            
            if not protected:
                self.vulnerabilities.append("No clickjacking protection detected")
            
            return {
                'protected': protected,
                'protection_method': protection_method,
                'x_frame_options': x_frame_options,
                'csp_frame_ancestors': 'frame-ancestors' in csp
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def dns_enumeration(self) -> Dict:
        """
        Enhanced DNS enumeration with subdomain discovery
        """
        results = {
            'subdomains': [],
            'mx_records': [],
            'txt_records': [],
            'ns_records': [],
            'cname_records': [],
            'ipv4_addresses': [],
            'ipv6_addresses': []
        }
        
        # Extended subdomain wordlist
        common_subdomains = [
            # Common subdomains
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging', 'api',
            'blog', 'shop', 'support', 'cdn', 'static', 'assets', 'img',
            
            # Development/Testing
            'dev', 'development', 'stage', 'staging', 'test', 'testing',
            'uat', 'demo', 'sandbox', 'alpha', 'beta', 'preview',
            
            # Services
            'mail', 'email', 'smtp', 'pop', 'imap', 'webmail', 'mx', 'mx1', 'mx2',
            'ns', 'ns1', 'ns2', 'dns', 'dns1', 'dns2',
            
            # Applications
            'app', 'apps', 'api', 'api1', 'api2', 'rest', 'graphql',
            'mobile', 'm', 'mdm', 'ios', 'android',
            
            # Infrastructure
            'vpn', 'ssh', 'ftp', 'sftp', 'ftps', 'remote', 'rdp',
            'jenkins', 'gitlab', 'github', 'git', 'svn', 'repo',
            
            # Content/Media
            'cdn', 'cdn1', 'cdn2', 'media', 'images', 'img', 'video',
            'static', 'assets', 'content', 'cache',
            
            # Database
            'db', 'database', 'mysql', 'postgres', 'mongodb', 'redis',
            'elasticsearch', 'kibana', 'grafana',
            
            # Administrative
            'admin', 'administrator', 'panel', 'cpanel', 'webmin',
            'portal', 'dashboard', 'console', 'manage', 'manager',
            
            # Security
            'secure', 'ssl', 'sso', 'auth', 'oauth', 'login', 'signin',
            'signup', 'register', 'account', 'accounts', 'user', 'users',
            
            # Regional/Language
            'en', 'us', 'uk', 'de', 'fr', 'es', 'it', 'jp', 'cn',
            'br', 'ru', 'in', 'au', 'ca'
        ]
        
        if not DNS_AVAILABLE:
            # Fallback method using HTTP requests
            for sub in common_subdomains[:20]:  # Limit for performance
                try:
                    test_url = f"https://{sub}.{self.hostname}"
                    response = self.session.head(test_url, timeout=3, allow_redirects=False)
                    if response.status_code < 500:
                        results['subdomains'].append(f"{sub}.{self.hostname}")
                except:
                    continue
        else:
            # DNS resolution method
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            
            # Test subdomains
            with ThreadPoolExecutor(max_workers=20) as executor:
                def check_subdomain(sub):
                    try:
                        full_domain = f"{sub}.{self.hostname}"
                        answers = resolver.resolve(full_domain, 'A')
                        ips = [str(answer) for answer in answers]
                        return {'subdomain': full_domain, 'ips': ips}
                    except:
                        return None
                
                futures = [executor.submit(check_subdomain, sub) for sub in common_subdomains]
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        results['subdomains'].append(result['subdomain'])
                        results['ipv4_addresses'].extend(result['ips'])
            
            # Get DNS records
            record_types = {
                'MX': 'mx_records',
                'TXT': 'txt_records',
                'NS': 'ns_records',
                'CNAME': 'cname_records'
            }
            
            for record_type, result_key in record_types.items():
                try:
                    answers = resolver.resolve(self.hostname, record_type)
                    results[result_key] = [str(answer) for answer in answers]
                except:
                    pass
            
            # Get IPv6 addresses
            try:
                aaaa_answers = resolver.resolve(self.hostname, 'AAAA')
                results['ipv6_addresses'] = [str(answer) for answer in aaaa_answers]
            except:
                pass
        
        # Analyze DNS security
        if results['txt_records']:
            # Check for SPF records
            spf_found = any('spf' in record.lower() for record in results['txt_records'])
            if not spf_found:
                self.vulnerabilities.append("MEDIUM: No SPF record found (email spoofing risk)")
            
            # Check for DMARC
            dmarc_found = any('dmarc' in record.lower() for record in results['txt_records'])
            if not dmarc_found:
                self.vulnerabilities.append("MEDIUM: No DMARC record found (email security risk)")
        
        return results
    
    def technology_detection(self) -> Dict:
        """
        Detect technologies used by the target
        """
        technologies = {
            'cms': [],
            'frameworks': [],
            'servers': [],
            'languages': [],
            'javascript': [],
            'analytics': [],
            'cdn': [],
            'security': []
        }
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            headers = response.headers
            content = response.text
            soup = BeautifulSoup(content, 'html.parser')
            
            # Server detection
            server = headers.get('Server', '').lower()
            if 'nginx' in server:
                technologies['servers'].append('Nginx')
            elif 'apache' in server:
                technologies['servers'].append('Apache')
            elif 'iis' in server:
                technologies['servers'].append('Microsoft IIS')
            elif 'cloudflare' in server:
                technologies['cdn'].append('Cloudflare')
            
            # CMS detection
            cms_indicators = {
                'WordPress': ['/wp-content/', '/wp-includes/', 'wp-json'],
                'Joomla': ['/components/com_', '/modules/mod_', 'joomla'],
                'Drupal': ['/sites/default/', 'drupal.js', 'Drupal.settings'],
                'Magento': ['/skin/frontend/', 'Mage.Cookies', 'magento'],
                'Shopify': ['cdn.shopify.com', 'shopify-features'],
                'Wix': ['wixstatic.com', 'wix-code-sdk'],
                'Squarespace': ['squarespace.com', 'squarespace-cdn']
            }
            
            for cms, indicators in cms_indicators.items():
                if any(indicator in content for indicator in indicators):
                    technologies['cms'].append(cms)
            
            # Framework detection
            framework_indicators = {
                'React': ['react', 'React.', '_react', 'react-dom'],
                'Angular': ['ng-app', 'angular', 'Angular'],
                'Vue.js': ['vue', 'Vue.', 'v-for', 'v-if'],
                'jQuery': ['jquery', 'jQuery', '$.'],
                'Bootstrap': ['bootstrap', 'Bootstrap'],
                'Laravel': ['laravel', 'Laravel'],
                'Django': ['django', 'Django', 'csrfmiddlewaretoken'],
                'Ruby on Rails': ['Rails', 'rails', 'authenticity_token']
            }
            
            for framework, indicators in framework_indicators.items():
                if any(indicator in content for indicator in indicators):
                    technologies['frameworks'].append(framework)
            
            # Language detection via headers
            if 'x-powered-by' in headers:
                powered_by = headers['x-powered-by'].lower()
                if 'php' in powered_by:
                    technologies['languages'].append('PHP')
                elif 'asp' in powered_by:
                    technologies['languages'].append('ASP.NET')
                elif 'express' in powered_by:
                    technologies['languages'].append('Node.js')
            
            # Analytics and tracking
            if 'google-analytics.com' in content or 'gtag' in content:
                technologies['analytics'].append('Google Analytics')
            if 'googletagmanager.com' in content:
                technologies['analytics'].append('Google Tag Manager')
            if 'facebook.com/tr' in content:
                technologies['analytics'].append('Facebook Pixel')
            
            # Security products
            security_headers = {
                'Cloudflare': 'cf-ray',
                'Sucuri': 'x-sucuri',
                'Incapsula': 'x-iinfo',
                'AWS WAF': 'x-amzn-trace-id'
            }
            
            for product, header in security_headers.items():
                if header in headers:
                    technologies['security'].append(product)
            
            # Store detected technologies
            self.technologies = technologies
            
        except Exception as e:
            logger.error(f"Error in technology detection: {e}")
        
        return technologies
    
    def generate_report(self) -> Dict:
        """
        Generate comprehensive security report
        """
        return {
            'target': self.target_url,
            'hostname': self.hostname,
            'scan_date': datetime.now().isoformat(),
            'vulnerabilities': self.vulnerabilities,
            'vulnerability_count': len(self.vulnerabilities),
            'results': self.results,
            'risk_score': self.calculate_risk_score(),
            'recommendations': self.generate_recommendations()
        }
    
    def calculate_risk_score(self) -> Dict:
        """
        Calculate overall risk score
        """
        high_risk_count = sum(1 for v in self.vulnerabilities if any(keyword in v.lower() for keyword in ['sql injection', 'xss', 'rce', 'authentication bypass']))
        medium_risk_count = sum(1 for v in self.vulnerabilities if any(keyword in v.lower() for keyword in ['missing header', 'weak cipher', 'csrf']))
        low_risk_count = len(self.vulnerabilities) - high_risk_count - medium_risk_count
        
        risk_score = (high_risk_count * 3) + (medium_risk_count * 2) + (low_risk_count * 1)
        
        if risk_score == 0:
            risk_level = "LOW"
        elif risk_score <= 10:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"
        
        return {
            'score': risk_score,
            'level': risk_level,
            'high_risk': high_risk_count,
            'medium_risk': medium_risk_count,
            'low_risk': low_risk_count
        }
    
    def generate_recommendations(self) -> List[str]:
        """
        Generate security recommendations
        """
        recommendations = [
            "Implement all missing security headers (CSP, HSTS, X-Frame-Options)",
            "Use HTTPS for all connections and implement proper TLS configuration",
            "Close unnecessary open ports and services",
            "Implement proper input validation and output encoding",
            "Use parameterized queries to prevent SQL injection",
            "Implement CSRF protection on all forms",
            "Regular security testing and code reviews",
            "Keep all software and dependencies updated",
            "Implement proper error handling to avoid information disclosure",
            "Use Web Application Firewall (WAF) for additional protection"
        ]
        
        return recommendations


def main():
    """
    Enhanced Streamlit web application for Advanced Bug Bounty Scanner
    """
    st.set_page_config(
        page_title="Advanced Bug Bounty Scanner v2.0",
        page_icon="🔒",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Initialize session state
    if 'scan_history' not in st.session_state:
        st.session_state.scan_history = []
    if 'consent_given' not in st.session_state:
        st.session_state.consent_given = False
    
    # Custom CSS
    st.markdown("""
    <style>
    .main-header {
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        padding: 2rem;
        border-radius: 10px;
        margin-bottom: 2rem;
        color: white;
    }
    
    .vulnerability-high {
        background-color: #ffebee;
        border-left: 4px solid #f44336;
        padding: 10px;
        margin: 5px 0;
        border-radius: 4px;
    }
    
    .vulnerability-medium {
        background-color: #fff3e0;
        border-left: 4px solid #ff9800;
        padding: 10px;
        margin: 5px 0;
        border-radius: 4px;
    }
    
    .vulnerability-low {
        background-color: #f3e5f5;
        border-left: 4px solid #9c27b0;
        padding: 10px;
        margin: 5px 0;
        border-radius: 4px;
    }
    
    .scan-result-card {
        background: #f8f9fa;
        padding: 1.5rem;
        border-radius: 10px;
        border: 1px solid #dee2e6;
        margin: 1rem 0;
    }
    </style>
    """, unsafe_allow_html=True)
    
    # Main header
    st.markdown("""
    <div class="main-header">
        <h1>🔒 Advanced Bug Bounty Vulnerability Scanner</h1>
        <p>Comprehensive security assessment tool for web applications and services</p>
        <p><strong>CodeAlpha Internship Project</strong></p>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar configuration
    st.sidebar.title("🛠️ Scan Configuration")
    
    # Target URL input
    target_url = st.sidebar.text_input(
        "Target URL",
        placeholder="https://example.com",
        help="Enter the target website URL to scan"
    )
    
    # Scan options
    st.sidebar.subheader("Scan Options")
    
    scan_options = {
        "Port Scan": st.sidebar.checkbox("Port Scanning", value=True),
        "Security Headers": st.sidebar.checkbox("Security Headers Analysis", value=True),
        "SSL/TLS Analysis": st.sidebar.checkbox("SSL/TLS Configuration", value=True),
        "Web Vulnerabilities": st.sidebar.checkbox("Web Vulnerability Testing", value=True),
        "DNS Enumeration": st.sidebar.checkbox("DNS Enumeration", value=True)
    }
    
    # Port range selection
    if scan_options["Port Scan"]:
        port_range = st.sidebar.selectbox(
            "Port Range",
            ["Common Ports (Top 100)", "Extended Ports (Top 1000)", "Custom Range"],
            help="Select the range of ports to scan"
        )
        
        if port_range == "Custom Range":
            custom_ports = st.sidebar.text_input(
                "Custom Ports",
                placeholder="80,443,8080,8443",
                help="Enter comma-separated port numbers"
            )
    
    # Scan intensity
    scan_intensity = st.sidebar.selectbox(
        "Scan Intensity",
        ["Light", "Normal", "Aggressive"],
        index=1,
        help="Higher intensity means more thorough but slower scanning"
    )
    
    # Advanced options
    with st.sidebar.expander("Advanced Options"):
        timeout_setting = st.number_input("Timeout (seconds)", min_value=1, max_value=30, value=10)
        max_threads = st.number_input("Max Threads", min_value=1, max_value=100, value=50)
        user_agent = st.text_input("Custom User-Agent", placeholder="Default User-Agent")
    
    # Main content area
    if target_url:
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        # Validate URL
        try:
            parsed = urllib.parse.urlparse(target_url)
            if not parsed.netloc:
                st.error("❌ Invalid URL format")
                return
        except Exception as e:
            st.error(f"❌ Error parsing URL: {e}")
            return
        
        # Target info
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("🎯 Target", parsed.netloc)
        with col2:
            st.metric("🔒 Protocol", parsed.scheme.upper())
        with col3:
            st.metric("📊 Scan Type", scan_intensity)
        
        # Legal consent check
        if not st.session_state.consent_given:
            with st.warning("⚖️ **Legal Consent Required**"):
                st.write("""By using this scanner, you confirm that:
                - You have explicit permission to scan the target
                - You understand the legal implications of security testing
                - You will not use this tool for malicious purposes""")
                
                col1, col2 = st.columns(2)
                with col1:
                    if st.button("I Agree and Have Permission", type="primary"):
                        st.session_state.consent_given = True
                        st.rerun()
                with col2:
                    if st.button("Cancel"):
                        st.stop()
            return
        
        # Scan button
        if st.button("🚀 Start Security Scan", type="primary", use_container_width=True):
            # Initialize scanner with intensity setting
            scanner = AdvancedBugBountyScanner(target_url, scan_intensity)
            
            # Calculate total checks for progress
            total_checks = sum([
                100 if scan_options["Port Scan"] else 0,
                10 if scan_options["Security Headers"] else 0,
                5 if scan_options["SSL/TLS Analysis"] else 0,
                50 if scan_options["Web Vulnerabilities"] else 0,
                20 if scan_options["DNS Enumeration"] else 0
            ])
            
            scanner.total_checks = total_checks
            
            # Progress tracking
            progress_bar = st.progress(0)
            status_text = st.empty()
            scan_start_time = time.time()
            
            # Results containers
            results_container = st.container()
            
            with results_container:
                # Create tabs for different result categories
                tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8 = st.tabs([
                    "🔍 Overview", 
                    "🔓 Vulnerabilities", 
                    "🌐 Ports", 
                    "🛡️ Headers", 
                    "🔐 SSL/TLS",
                    "🌐 DNS",
                    "📦 Tech Stack",
                    "📊 Reports"
                ])
                
                try:
                    # Port Scanning
                    if scan_options["Port Scan"]:
                        status_text.text("🔍 Scanning ports...")
                        
                        # Determine port list
                        if port_range == "Common Ports (Top 100)":
                            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995, 3306, 3389, 5432, 5900, 6379, 8080, 8443] + list(range(8000, 8010)) + list(range(9000, 9010))
                        elif port_range == "Extended Ports (Top 1000)":
                            ports = list(range(1, 1001))
                        else:  # Custom Range
                            if 'custom_ports' in locals() and custom_ports:
                                try:
                                    ports = [int(p.strip()) for p in custom_ports.split(',')]
                                except:
                                    ports = [80, 443, 8080, 8443]
                            else:
                                ports = [80, 443, 8080, 8443]
                        
                        port_results = scanner.port_scan(ports[:100])  # Limit for demo
                        scanner.results['port_scan'] = port_results
                        progress_bar.progress(min(scanner.scan_progress / scanner.total_checks, 1.0))
                    
                    # Security Headers Analysis
                    if scan_options["Security Headers"]:
                        status_text.text("🛡️ Analyzing security headers...")
                        header_results = scanner.security_headers_scan()
                        scanner.results['security_headers'] = header_results
                        scanner.update_progress(10)
                        progress_bar.progress(min(scanner.scan_progress / scanner.total_checks, 1.0))
                    
                    # SSL/TLS Analysis
                    if scan_options["SSL/TLS Analysis"]:
                        status_text.text("🔐 Analyzing SSL/TLS configuration...")
                        ssl_results = scanner.ssl_analysis()
                        scanner.results['ssl_analysis'] = ssl_results
                        scanner.update_progress(5)
                        progress_bar.progress(min(scanner.scan_progress / scanner.total_checks, 1.0))
                    
                    # Web Vulnerability Testing
                    if scan_options["Web Vulnerabilities"]:
                        status_text.text("🕷️ Testing for web vulnerabilities...")
                        web_vuln_results = scanner.web_vulnerability_scan()
                        scanner.results['web_vulnerabilities'] = web_vuln_results
                        scanner.update_progress(50)
                        progress_bar.progress(min(scanner.scan_progress / scanner.total_checks, 1.0))
                    
                    # DNS Enumeration
                    if scan_options["DNS Enumeration"]:
                        status_text.text("🌐 Performing DNS enumeration...")
                        dns_results = scanner.dns_enumeration()
                        scanner.results['dns_enumeration'] = dns_results
                        scanner.update_progress(10)
                        progress_bar.progress(min(scanner.scan_progress / scanner.total_checks, 1.0))
                    
                    # Technology Detection
                    status_text.text("🔬 Detecting technologies...")
                    tech_results = scanner.technology_detection()
                    scanner.results['technologies'] = tech_results
                    scanner.update_progress(10)
                    progress_bar.progress(1.0)
                    
                    scan_duration = time.time() - scan_start_time
                    status_text.text(f"✅ Scan completed in {scan_duration:.2f} seconds")
                    
                    # Generate final report
                    final_report = scanner.generate_report()
                    
                    # Display results in tabs
                    with tab1:
                        st.subheader("📋 Scan Summary")
                        
                        col1, col2, col3, col4 = st.columns(4)
                        with col1:
                            st.metric("🎯 Target Scanned", scanner.hostname)
                        with col2:
                            st.metric("🚨 Vulnerabilities", len(scanner.vulnerabilities))
                        with col3:
                            risk_score = final_report['risk_score']
                            st.metric("📊 Risk Score", f"{risk_score['score']}/30", f"{risk_score['level']}")
                        with col4:
                            st.metric("⏱️ Scan Duration", f"{scan_duration:.1f}s")
                        
                        # Risk distribution chart
                        if scanner.vulnerabilities:
                            risk_data = final_report['risk_score']
                            fig = px.pie(
                                values=[risk_data['high_risk'], risk_data['medium_risk'], risk_data['low_risk']],
                                names=['High Risk', 'Medium Risk', 'Low Risk'],
                                title="Vulnerability Risk Distribution",
                                color_discrete_sequence=['#ff4444', '#ff9800', '#9c27b0']
                            )
                            st.plotly_chart(fig, use_container_width=True)
                    
                    with tab2:
                        st.subheader("🚨 Security Vulnerabilities")
                        
                        if scanner.vulnerabilities:
                            # Categorize vulnerabilities
                            high_risk_vulns = [v for v in scanner.vulnerabilities if any(keyword in v.lower() for keyword in ['sql injection', 'xss', 'rce', 'authentication bypass', 'expired', 'telnet', 'ftp anonymous'])]
                            medium_risk_vulns = [v for v in scanner.vulnerabilities if any(keyword in v.lower() for keyword in ['missing header', 'weak cipher', 'csrf', 'outdated', 'cookie'])]
                            low_risk_vulns = [v for v in scanner.vulnerabilities if v not in high_risk_vulns and v not in medium_risk_vulns]
                            
                            if high_risk_vulns:
                                st.markdown("### 🔴 High Risk Vulnerabilities")
                                for vuln in high_risk_vulns:
                                    st.markdown(f'<div class="vulnerability-high">🚨 {vuln}</div>', unsafe_allow_html=True)
                            
                            if medium_risk_vulns:
                                st.markdown("### 🟡 Medium Risk Vulnerabilities")
                                for vuln in medium_risk_vulns:
                                    st.markdown(f'<div class="vulnerability-medium">⚠️ {vuln}</div>', unsafe_allow_html=True)
                            
                            if low_risk_vulns:
                                st.markdown("### 🟣 Low Risk Vulnerabilities")
                                for vuln in low_risk_vulns:
                                    st.markdown(f'<div class="vulnerability-low">ℹ️ {vuln}</div>', unsafe_allow_html=True)
                        else:
                            st.success("✅ No major vulnerabilities detected in the basic scan!")
                            st.info("💡 This doesn't guarantee complete security. Consider professional penetration testing for comprehensive analysis.")
                    
                    with tab3:
                        st.subheader("🔍 Port Scan Results")
                        
                        if 'port_scan' in scanner.results:
                            port_data = scanner.results['port_scan']
                            
                            if port_data:
                                # Create DataFrame for port results
                                df_ports = pd.DataFrame(port_data)
                                
                                # Port status chart
                                fig = px.bar(
                                    df_ports, 
                                    x='port', 
                                    y=[1] * len(df_ports),
                                    color='risk_level',
                                    title="Open Ports by Risk Level",
                                    labels={'y': 'Port Count', 'port': 'Port Number'},
                                    color_discrete_map={'HIGH': '#ff4444', 'MEDIUM': '#ff9800', 'LOW': '#4caf50'}
                                )
                                st.plotly_chart(fig, use_container_width=True)
                                
                                # Port details table
                                st.markdown("### Port Details")
                                for port_info in port_data:
                                    with st.expander(f"Port {port_info['port']} - {port_info['service']} ({port_info['risk_level']} Risk)"):
                                        col1, col2 = st.columns(2)
                                        with col1:
                                            st.write(f"**Service:** {port_info['service']}")
                                            st.write(f"**Risk Level:** {port_info['risk_level']}")
                                        with col2:
                                            if port_info['banner']:
                                                st.write(f"**Banner:** {port_info['banner'][:100]}...")
                                            if 'vulnerabilities' in port_info:
                                                st.write("**Vulnerabilities:**")
                                                for vuln in port_info['vulnerabilities']:
                                                    st.write(f"• {vuln}")
                            else:
                                st.info("No open ports detected in the scanned range.")
                    
                    with tab4:
                        st.subheader("🛡️ Security Headers Analysis")
                        
                        if 'security_headers' in scanner.results:
                            header_data = scanner.results['security_headers']
                            
                            if 'headers' in header_data:
                                headers = header_data['headers']
                                
                                # Create header status chart
                                header_names = list(headers.keys())
                                header_status = [1 if headers[h]['present'] else 0 for h in header_names]
                                
                                fig = px.bar(
                                    x=[h.replace('-', ' ').title() for h in header_names],
                                    y=header_status,
                                    title="Security Headers Status",
                                    labels={'x': 'Security Header', 'y': 'Present (1) / Missing (0)'},
                                    color=header_status,
                                    color_continuous_scale=['red', 'green']
                                )
                                st.plotly_chart(fig, use_container_width=True)
                                
                                # Header details
                                st.markdown("### Header Details")
                                for header_name, header_info in headers.items():
                                    status = "✅ Present" if header_info['present'] else "❌ Missing"
                                    risk = header_info['risk']
                                    
                                    with st.expander(f"{header_name.upper()} - {status} ({risk} Risk)"):
                                        st.write(f"**Description:** {header_info['description']}")
                                        st.write(f"**Risk Level:** {risk}")
                                        if header_info['present']:
                                            st.write(f"**Value:** `{header_info['value']}`")
                                        else:
                                            st.warning(f"This header is missing and poses a {risk.lower()} security risk.")
                    
                    with tab5:
                        st.subheader("🔐 SSL/TLS Analysis")
                        
                        if 'ssl_analysis' in scanner.results:
                            ssl_data = scanner.results['ssl_analysis']
                            
                            if 'error' not in ssl_data:
                                col1, col2 = st.columns(2)
                                
                                with col1:
                                    st.markdown("### Certificate Information")
                                    st.write(f"**Subject:** {ssl_data.get('subject', {}).get('commonName', 'N/A')}")
                                    st.write(f"**Issuer:** {ssl_data.get('issuer', {}).get('organizationName', 'N/A')}")
                                    st.write(f"**Version:** {ssl_data.get('version', 'N/A')}")
                                    st.write(f"**Serial Number:** {ssl_data.get('serial_number', 'N/A')}")
                                
                                with col2:
                                    st.markdown("### Connection Details")
                                    st.write(f"**TLS Version:** {ssl_data.get('tls_version', 'N/A')}")
                                    if 'cipher' in ssl_data and ssl_data['cipher']:
                                        cipher_info = ssl_data['cipher']
                                        st.write(f"**Cipher Suite:** {cipher_info[0] if len(cipher_info) > 0 else 'N/A'}")
                                        st.write(f"**Key Length:** {cipher_info[2] if len(cipher_info) > 2 else 'N/A'} bits")
                                
                                # Certificate validity timeline
                                try:
                                    not_before = datetime.strptime(ssl_data['not_before'], '%b %d %H:%M:%S %Y %Z')
                                    not_after = datetime.strptime(ssl_data['not_after'], '%b %d %H:%M:%S %Y %Z')
                                    current_time = datetime.now()
                                    
                                    fig = go.Figure()
                                    fig.add_trace(go.Scatter(
                                        x=[not_before, current_time, not_after],
                                        y=[1, 1, 1],
                                        mode='markers+lines',
                                        marker=dict(size=[10, 15, 10], color=['green', 'blue', 'red']),
                                        name='Certificate Validity',
                                        text=['Valid From', 'Current Time', 'Valid Until'],
                                        textposition='top center'
                                    ))
                                    
                                    fig.update_layout(
                                        title='SSL Certificate Validity Timeline',
                                        xaxis_title='Date',
                                        yaxis=dict(visible=False),
                                        showlegend=False,
                                        height=300
                                    )
                                    
                                    st.plotly_chart(fig, use_container_width=True)
                                except:
                                    st.write("Certificate timeline could not be generated")
                            else:
                                st.error(f"SSL Analysis Error: {ssl_data['error']}")
                    
                    with tab6:
                        st.subheader("🌐 DNS Enumeration Results")
                        
                        if 'dns_enumeration' in scanner.results:
                            dns_data = scanner.results['dns_enumeration']
                            
                            if 'error' not in dns_data:
                                col1, col2 = st.columns(2)
                                
                                with col1:
                                    st.metric("🌐 Subdomains Found", len(dns_data.get('subdomains', [])))
                                    if dns_data.get('subdomains'):
                                        st.markdown("### Discovered Subdomains")
                                        for subdomain in dns_data['subdomains']:
                                            st.write(f"• {subdomain}")
                                    
                                    if dns_data.get('ipv4_addresses'):
                                        st.markdown("### IPv4 Addresses")
                                        for ip in set(dns_data['ipv4_addresses']):
                                            st.write(f"• {ip}")
                                
                                with col2:
                                    if dns_data.get('mx_records'):
                                        st.markdown("### Mail Servers (MX)")
                                        for mx in dns_data['mx_records']:
                                            st.write(f"• {mx}")
                                    
                                    if dns_data.get('ns_records'):
                                        st.markdown("### Name Servers (NS)")
                                        for ns in dns_data['ns_records']:
                                            st.write(f"• {ns}")
                                    
                                    if dns_data.get('txt_records'):
                                        st.markdown("### TXT Records")
                                        for txt in dns_data['txt_records']:
                                            st.code(txt, language="text")
                            else:
                                st.error(f"DNS Enumeration Error: {dns_data['error']}")
                    
                    with tab7:
                        st.subheader("📦 Technology Stack Detection")
                        
                        if 'technologies' in scanner.results:
                            tech_data = scanner.results['technologies']
                            
                            # Create a visual representation
                            tech_categories = [
                                ('CMS', tech_data.get('cms', []), '🏢'),
                                ('Frameworks', tech_data.get('frameworks', []), '🔧'),
                                ('Servers', tech_data.get('servers', []), '🖥️'),
                                ('Languages', tech_data.get('languages', []), '💻'),
                                ('JavaScript Libraries', tech_data.get('javascript', []), '📁'),
                                ('Analytics', tech_data.get('analytics', []), '📊'),
                                ('CDN', tech_data.get('cdn', []), '🌐'),
                                ('Security', tech_data.get('security', []), '🔒')
                            ]
                            
                            # Display technologies in a grid
                            cols = st.columns(4)
                            for idx, (category, items, icon) in enumerate(tech_categories):
                                with cols[idx % 4]:
                                    if items:
                                        st.markdown(f"### {icon} {category}")
                                        for item in items:
                                            st.write(f"• {item}")
                            
                            # Technology insights
                            st.markdown("### 💡 Technology Insights")
                            all_techs = []
                            for cat, items, _ in tech_categories:
                                all_techs.extend(items)
                            
                            if all_techs:
                                st.info(f"Total technologies detected: {len(set(all_techs))}")
                                
                                # Security recommendations based on detected tech
                                if 'WordPress' in tech_data.get('cms', []):
                                    st.warning("🔔 WordPress detected: Ensure plugins are updated and use security plugins")
                                if 'PHP' in tech_data.get('languages', []):
                                    st.info("💻 PHP detected: Check for outdated versions and known vulnerabilities")
                                if not tech_data.get('security'):
                                    st.warning("⚠️ No security products detected (WAF, CDN security, etc.)")
                            else:
                                st.info("No technologies could be reliably detected")
                    
                    with tab8:
                        st.subheader("📊 Security Report")
                        
                        # Summary metrics
                        col1, col2, col3 = st.columns(3)
                        with col1:
                            st.metric("Total Checks Performed", scanner.total_checks)
                        with col2:
                            st.metric("Issues Found", len(scanner.vulnerabilities))
                        with col3:
                            compliance_score = max(0, 100 - (len(scanner.vulnerabilities) * 5))
                            st.metric("Security Score", f"{compliance_score}%")
                        
                        # Recommendations
                        st.markdown("### 💡 Security Recommendations")
                        recommendations = final_report['recommendations']
                        for i, rec in enumerate(recommendations, 1):
                            st.write(f"{i}. {rec}")
                        
                        # Export options
                        st.markdown("### 📥 Export Report")
                        
                        col1, col2, col3 = st.columns(3)
                        
                        with col1:
                            # JSON export
                            json_report = json.dumps(final_report, indent=2, default=str)
                            st.download_button(
                                label="📄 Download JSON Report",
                                data=json_report,
                                file_name=f"{scanner.hostname}_security_report.json",
                                mime="application/json"
                            )
                        
                        with col2:
                            # CSV export for vulnerabilities
                            if scanner.vulnerabilities:
                                vuln_df = pd.DataFrame({
                                    'Vulnerability': scanner.vulnerabilities,
                                    'Severity': ['High' if any(kw in v.lower() for kw in ['sql injection', 'xss', 'rce']) else 
                                               'Medium' if any(kw in v.lower() for kw in ['header', 'cipher', 'csrf']) else 'Low' 
                                               for v in scanner.vulnerabilities]
                                })
                                csv_data = vuln_df.to_csv(index=False)
                                st.download_button(
                                    label="📊 Download CSV Report",
                                    data=csv_data,
                                    file_name=f"{scanner.hostname}_vulnerabilities.csv",
                                    mime="text/csv"
                                )
                        
                        with col3:
                            # Text report
                            text_report = f"""
SECURITY SCAN REPORT
===================

Target: {final_report['target']}
Scan Date: {final_report['scan_date']}
Total Vulnerabilities: {final_report['vulnerability_count']}
Risk Score: {final_report['risk_score']['score']}/30 ({final_report['risk_score']['level']})

VULNERABILITIES:
===============
"""
                            for i, vuln in enumerate(scanner.vulnerabilities, 1):
                                text_report += f"{i}. {vuln}\n"
                            
                            text_report += "\nRECOMMENDations:\n===============\n"
                            for i, rec in enumerate(recommendations, 1):
                                text_report += f"{i}. {rec}\n"
                            
                            st.download_button(
                                label="📝 Download Text Report",
                                data=text_report,
                                file_name=f"{scanner.hostname}_security_report.txt",
                                mime="text/plain"
                            )
                        
                        # Executive summary
                        st.markdown("### 📋 Executive Summary")
                        risk_level = final_report['risk_score']['level']
                        
                        if risk_level == "HIGH":
                            st.error(f"🚨 **HIGH RISK DETECTED**: {len(scanner.vulnerabilities)} security issues found. Immediate attention required.")
                        elif risk_level == "MEDIUM":
                            st.warning(f"⚠️ **MEDIUM RISK**: {len(scanner.vulnerabilities)} security issues found. Recommend addressing these issues.")
                        else:
                            st.success(f"✅ **LOW RISK**: {len(scanner.vulnerabilities)} minor issues found. Overall security posture is good.")
                        
                        st.info("""
                        **Disclaimer:** This automated scan provides a basic security assessment. 
                        For comprehensive security evaluation, consider professional penetration testing 
                        and security audits. Always ensure you have proper authorization before scanning any system.
                        """)
                
                except Exception as e:
                    st.error(f"❌ Error during scan: {str(e)}")
                    logger.error(f"Scan error: {e}")
    
    else:
        # Welcome screen
        st.markdown("""
        ## 🚀 Welcome to Advanced Bug Bounty Scanner
        
        This comprehensive security assessment tool helps identify vulnerabilities and security 
        misconfigurations in web applications and services.
        
        ### 🔍 What We Scan:
        - **Port Scanning**: Identify open ports and services
        - **Security Headers**: Analyze HTTP security headers
        - **SSL/TLS Configuration**: Check certificate and encryption settings  
        - **Web Vulnerabilities**: Test for SQL injection, XSS, CSRF, and more
        - **DNS Enumeration**: Discover subdomains and DNS records
        
        ### 🎯 Features:
        - Real-time scanning progress
        - Interactive vulnerability reports
        - Risk scoring and categorization
        - Multiple export formats (JSON, CSV, TXT)
        - Visual charts and graphs
        - Security recommendations
        
        ### ⚡ Getting Started:
        1. Enter a target URL in the sidebar
        2. Configure your scan options
        3. Click "Start Security Scan"
        4. Review results and export reports
        
        ---
        
        **⚠️ Legal Notice:** Only scan systems you own or have explicit permission to test. 
        Unauthorized scanning may violate laws and terms of service.
        """)
        
        # Sample scan results demo
        with st.expander("👀 View Sample Scan Results"):
            st.markdown("""
            ### Sample Vulnerability Report
            
            **Target:** example-vulnerable-site.com  
            **Risk Score:** 18/30 (HIGH)  
            **Vulnerabilities Found:** 6
            
            #### High Risk Issues:
            - 🚨 SQL Injection vulnerability in parameter: id
            - 🚨 XSS vulnerability in parameter: search  
            - 🚨 Outdated TLS version: TLSv1.1
            
            #### Medium Risk Issues:
            - ⚠️ Missing Security Header: CONTENT-SECURITY-POLICY
            - ⚠️ Missing Security Header: STRICT-TRANSPORT-SECURITY
            - ⚠️ Forms without CSRF protection detected
            """)

# Additional utility functions
def create_sample_data():
    """Create sample data for demonstration"""
    return {
        'vulnerabilities': [
            'SQL Injection vulnerability in parameter: id',
            'XSS vulnerability in parameter: search',
            'Missing Security Header: CONTENT-SECURITY-POLICY',
            'Outdated TLS version: TLSv1.1',
            'Forms without CSRF protection detected'
        ],
        'ports': [
            {'port': 80, 'service': 'HTTP', 'risk_level': 'LOW'},
            {'port': 443, 'service': 'HTTPS', 'risk_level': 'LOW'},
            {'port': 3389, 'service': 'RDP', 'risk_level': 'HIGH'}
        ]
    }

if __name__ == "__main__":
    main()