Advanced Bug Bounty Vulnerability Scanner
This project is an advanced, comprehensive web application security scanner built with Python and the Streamlit framework. It's designed to help security researchers, developers, and bug bounty hunters identify common vulnerabilities and security misconfigurations in web applications and network services. This project was developed as part of the CodeAlpha Internship program.

🚀 Features
The scanner performs a variety of checks to provide a detailed security assessment:

Port Scanning: Identifies open ports and services running on the target host. It includes enhanced service detection and banner grabbing for fingerprinting, along with an initial risk assessment for each open port.

Security Headers Analysis: Evaluates HTTP security headers (e.g., Content-Security-Policy, HSTS, X-Frame-Options) to check for missing or misconfigured protections against common attacks like XSS and clickjacking.

SSL/TLS Configuration Analysis: Analyzes the SSL/TLS certificate, including its version, key length, and expiration. It flags outdated TLS versions and weak cipher suites.

Web Vulnerability Testing: Actively tests for several common web vulnerabilities, including:

SQL Injection: Uses a list of common payloads to check for SQL error messages.

Cross-Site Scripting (XSS): Checks for payload reflection in the response.

Directory Traversal: Tests for a path traversal vulnerability that could lead to information disclosure.

CSRF Protection: Analyzes forms to detect the presence of CSRF tokens.

Clickjacking: Checks for the presence of X-Frame-Options and Content-Security-Policy headers.

DNS Enumeration: Performs reconnaissance to discover subdomains, MX records, and TXT records.

📊 Reports & Visualizations
The application provides a user-friendly and interactive interface to display scan results:

Real-time Progress Bar: Tracks the progress of the scan.

Detailed Vulnerability Reports: Categorizes identified issues by risk level (High, Medium, Low).

Interactive Charts: Includes visualizations such as a pie chart for vulnerability distribution and a bar chart for open ports by risk level.

Comprehensive Recommendations: Provides a list of actionable security recommendations based on the scan findings.

Exportable Reports: Allows users to download a full report in JSON, CSV, or plain text format.

💻 Installation and Setup
Prerequisites
Python 3.7+

pip (Python package installer)

Steps
Clone the repository:

git clone [https://github.com/your-username/your-repo-name.git](https://github.com/your-username/your-repo-name.git)
cd your-repo-name

Create a virtual environment (recommended):

python -m venv venv
source venv/bin/activate  # On Windows, use `venv\Scripts\activate`

Install the required dependencies:

pip install -r requirements.txt

Note: The requirements.txt file is not in the provided code, but you can generate one using pip freeze > requirements.txt after installing the necessary libraries mentioned in the main.py file, such as streamlit, requests, pandas, plotly, dns. The file should contain at least these libraries.

⚙️ Usage
To run the web application, execute the following command from the project directory:

streamlit run main.py

This will start a local web server and open the application in your default web browser.

Disclaimer: This tool is intended for educational purposes and for use on systems that you own or have explicit, written permission to test. Unauthorized scanning of websites is illegal and unethical. The developer assumes no liability for any misuse of this tool.