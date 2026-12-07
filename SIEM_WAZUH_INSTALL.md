# Wazuh SIEM Installation & Configuration Manual v2.0.0

## Professional Step-by-Step Installation & Configuration

This manual provides comprehensive, production-grade instructions for installing and configuring Wazuh SIEM for SOC (Security Operations Center) and NOC (Network Operations Center) environments. Designed for security professionals and enterprise deployments.

**Version**: 2.0.0  
**Audience**: SOC Analysts, NOC Engineers, IT Security Administrators  
**Estimated Time**: 45-60 minutes for full setup  
**Security Level**: Enterprise-grade with best practices

---

## Table of Configuration Variables

The following environment variables control PurpleFlow's behavior. All are **optional** - the system operates in secure demo mode when none are provided.

| Variable | Description | Required |
|----------|-------------|----------|
| `VT_API_KEY` | VirusTotal API key | Optional |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | Optional |
| `SHODAN_API_KEY` | Shodan API key | Optional |
| `GREYNOISE_API_KEY` | GreyNoise API key | Optional |
| `WAZUH_API_URL` | Wazuh server URL | Optional |
| `WAZUH_API_KEY` | Wazuh server key | Optional |
| `SPLUNK_HEC_URL` | Splunk HEC URL | Optional |
| `SPLUNK_HEC_TOKEN` | Splunk HEC token | Optional |
| `VALID_API_TOKENS` | Comma-separated API tokens | Optional (empty = demo mode) |
| `SMTP_HOST` | SMTP server for reports | Optional |
| `SMTP_PORT` | SMTP port (default: 587) | Optional |
| `SMTP_USER` | SMTP username | Optional |
| `SMTP_PASS` | SMTP password | Optional |
| `WEEKLY_REPORTS_ENABLED` | Enable weekly reports | Optional (false) |
| `AUDIT_DB_PATH` | SQLite history path | Optional (metrics/audit.db) |
| `AUDIT_RETENTION_DAYS` | History retention days | Optional (30) |
| `THRESHOLD_HALF_LIFE_HOURS` | Adaptive thresholds half-life | Optional (24) |
| `RECIPIENT_EMAIL` | Email for weekly reports | Optional |

---

## Professional Security Best Practices

### 1. Credential Management
- **Never hardcode API keys** in scripts or source code
- Use environment variables (`.env` file) - **never commit to version control**
- Rotate API keys regularly (VirusTotal, AbuseIPDB every 90 days)
- Use separate keys for production vs. development/testing
- Enable key usage monitoring through provider dashboards

### 2. Network Security
- Bind Wazuh Manager to internal network interfaces only
- Use firewall rules to restrict port 1515 (Wazuh API) to authorized IPs
- Enable TLS/SSL for all external connections
- Implement network segmentation between management and agent subnets
- Use VPN for remote agent deployment

### 3. Access Control
- Change default `admin`/`wazuh` credentials immediately
- Implement role-based access control (RBAC) for team members
- Use strong passwords (minimum 12 characters, mixed types)
- Enable two-factor authentication for web console access
- Audit login attempts regularly

### 4. Data Protection
- Encrypt SQLite database at rest (`AUDIT_DB_PATH`)
- Enable log encryption for sensitive data
- Set appropriate file permissions (`chmod 600` on config files)
- Implement log retention policies (`AUDIT_RETENTION_DAYS`)
- Secure backup procedures for all data directories

### 5. Network Security
- Close unnecessary ports after initial setup
- Use intrusion detection alongside Wazuh
- Implement network segmentation
- Monitor outbound connections from agents
- Validate all external API connections (VirusTotal, AbuseIPDB, etc.)

---

## Part 1: Production Prerequisites

### Hardware & System Requirements

| Component | Minimum | Recommended | Production |
|-----------|---------|-------------|------------|
| **CPU** | 2 cores | 4 cores | 8+ cores |
| **RAM** | 2 GB | 4 GB | 8+ GB |
| **Disk Space** | 10 GB | 20 GB | 50+ GB (with retention) |
| **OS** | Ubuntu 22.04 / CentOS 8 | Ubuntu 22.04 / RHEL 9 | Ubuntu 22.04 / RHEL 9 |
| **Network** | 1 Gbps port | 10 Gbps port | 10+ Gbps port |

### Software Prerequisites

```bash
# Update system before installation
sudo apt update && sudo apt upgrade -y
# OR
sudo yum update -y

# Install required packages
sudo apt install -y wget curl gnupg2 apt-transport-https
# OR
sudo yum install -y wget curl gnupg2

# Install Docker (if using Docker deployment)
sudo apt install -y docker.io
# OR
sudo yum install -y docker
```

### Network Architecture Diagram

```
       +----------------------+
       |   External Services |
       |  VirusTotal, AbuseIPDB, Shodan, GreyNoise |
       +----------------------+
                |
                | API Calls
                v
       +----------------------+
       |   PurpleFlow Server  |
       |  (API: 8000, Dashboard: 8501) |
       +----------------------+
                |
                | Webhooks / API
                v
       +----------------------+
       |   Wazuh Manager      |
       |  (Port 1515 API, 5500 UI) |
       +----------------------+
                |
                | Syslog/Beats
                v
       +----------------------+
       |   Managed Endpoints  |
       |  (Agents on ports 1514/514) |
       +----------------------+
```

---

## Part 1: Initial System Hardening

### Before Installing Any Software

```bash
# 1. Update all packages to latest security versions
sudo apt update && sudo apt upgrade -y
# OR
sudo yum update -y

# 2. Create dedicated user for PurpleFlow (not root)
sudo useradd -m -s /bin/bash purpleflow
sudo passwd purpleflow

# 3. Configure firewall (ufw example)
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 5500/tcp  # Wazuh Manager UI
sudo ufw allow 1515/tcp  # Wazuh Manager API
sudo ufw allow 8000/tcp  # PurpleFlow API
sudo ufw allow 8501/tcp  # PurpleFlow Dashboard
sudo ufw enable

# 4. Secure SSH configuration
sudo nano /etc/ssh/sshd_config
# Set: PermitRootLogin no
# Set: PasswordAuthentication no
# Set: PubkeyAuthentication yes
# Restart SSH: sudo systemctl restart ssh

# 5. Install fail2ban to protect against brute force
sudo apt install -y fail2ban
# OR
sudo yum install -y fail2ban
```

---

## Part 2: Wazuh Manager Installation (Production Hardening)

### Step 1: Manager Installation

```bash
# Download and add Wazuh GPG key
wget -qO - https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor | sudo tee /usr/share/keyrings/wazuh.gpg > /dev/null

# Add Wazuh repository
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list

# Install Manager
sudo apt update
sudo apt install -y wazuh-manager
```

### Step 2: Configure Manager Security

Edit `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <auth>
    <!-- Change default credentials immediately -->
    <default_root_user>admin</default_root_user>
    <default_admin_password>ChangeThisPassword123!</default_admin_password>
  </auth>
  
  <logging>
    <!-- Limit log size to prevent disk fill-up -->
    <log_rotation_maxsize>100M</log_rotation_maxsize>
    <log_rotation_maxkeep>10</log_rotation_maxsize>
  </logging>
  
  <global>
    <!-- Enable active response with limitations -->
    <command_autodisable_time>86400</command_autodisable_time>
    <disabled_command_autodisable_time>86400</disabled_command_autodisable_time>
  </global>
  
  <wodle name="syscollector">
    <interval>900</interval>
    <disable>no</disable>
  </wodle>
</ossec_config>
```

### Step 3: Manager Network Configuration

```bash
# Bind to specific IP, not all interfaces
sudo nano /var/ossec/etc/ossec.conf
# Add within <ossec_config>:
<client>
  <buffered>yes</buffered>
  <disable>no</disable>
</client>

# Restart Manager
sudo systemctl restart wazuh-manager
```

### Step 4: FIPS 140-2 Compliance (Optional)

```bash
# For governments requiring FIPS compliance
sudo apt install -y crypto-utils
# Or enable during OS installation
# Ensure all cryptographic operations use FIPS-validated modules
```

---

## Part 3: Wazuh Agent Deployment (Enterprise Scale)

### Step 1: Agent Installation per System

```bash
# Ubuntu/Debian agent
wget -qO - https://packages.wazuh.com/key/GPG-KEY-WAZUH | apt-key add -
echo "deb https://packages.wazuh.com/4.x/apt stable main" | tee -a /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo apt install -y wazuh-agent

# CentOS/RHEL agent
sudo rpm -ivh https://packages.wazuh.com/4.x/centos/wazuh-4.x-1.noarch.rpm
sudo yum install -y wazuh-agent
```

### Step 2: Agent Registration (Multiple Methods)

**Method 1: Interactive Registration**

```bash
sudo /var/ossec/bin/agent-auth -m <MANAGER_IP> -A <AGENT_NAME>
# Example: sudo /var/ossec/bin/agent-auth -m 192.168.1.100 -A server01
```

**Method 2: Silent/Unattended Installation**

```bash
# Download agent installer
wget https://packages.wazuh.com/4.x/agent/wazuh-agent_4.x.x.deb

# Install with registration
sudo dpkg -i wazuh-agent_4.x.x.deb

# During install, provide:
# - Manager IP
# - Agent name
# - Join key (from manager)
```

**Method 3: Deployment Tools**
- Ansible: `ansible.builtin.package: name: wazuh-agent state: present`
- Puppet/Chef: Similar resource definitions
- Docker: `docker run -d -e WAZUH_MANAGER=<ip> wazuh/agentevent:4.x`

### Step 2: Agent Configuration Hardening

Edit `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <rules>
    <!-- Disable default rules not needed for your environment -->
    <rule>
      <id>1000</id>
      <frequency>3600</frequency>
      <timeout>3600</timeout>
    </rule>
  </rules>
  
  <remote>
    <!-- Limit remote connections -->
    <connection>select</connection>
  </remote>
  
  <syscollector>
    <!-- Limit collected data -->
    <check_tcpconnect>yes</check_tcpconnect>
    <check_tcpport>yes</check_tcpport>
    <check_sshconnect>yes</check_sshconnect>
  </syscollector>
</ossec_config>
```

### Step 3: Agent Verification

```bash
# Check agent status on Manager
sudo /var/ossec/bin/manage_agents -l

# Expected output format:
# The following agents are configured:
# - agent001: "server01" (group: agents, status: white)
# - agent002: "workstation-01" (group: agents, status: white)

# Verify specific agent
sudo /var/ossec/bin/manage_agents -A <AGENT_NAME> -k <JOIN_KEY>
```

---

## Part 4: Professional SOC/NOC Rule Configuration

### Rule Prioritization Strategy

| Priority | Level | Purpose | Daily Alerts Expected |
|----------|-------|---------|---------------------|
| Critical | 7-10 | Immediate response required | 5-15 |
| Important | 4-6 | Review and categorize | 15-50 |
| Informational | 1-3 | Log only, no action | 50+ |

### Essential SOC Rule Categories

**1. Initial Access Detection**
- SSH brute force (level 7-8)
- VPN authentication failures (level 6)
- Web application login failures (level 5-6)
- External RDP connections (level 7)

**2. Execution Detection**
- Malware execution (level 7-8)
- Suspicious PowerShell (level 6-7)
- Unusual process creation (level 5-6)
- Command and control patterns (level 7)

**3. Persistence Detection**
- Scheduled task creation (level 6)
- Registry modifications (level 6-7)
- Startup folder changes (level 5-6)
- Browser extension modifications (level 5)

**4. Privilege Escalation**
- Sudo command execution (level 7)
- Kernel module loading (level 7-8)
- Service modification (level 6-7)
- DLL hijacking detection (level 7)

**5. Defense Evasion Detection**
- Disabled security tools (level 7-8)
- Registry permission changes (level 5-6)
- Log clearing attempts (level 6-7)
- Certificate trust modifications (level 7)

### Custom Rule Creation Example

```xml
<rule id="100301" level="7">
  <description>Critical security event detected</description>
  <group>security,critical</group>
  <filter>
    <field name="mitre.technique.id">T1059</field>
    <field name="mitre.technique.id">T1068</field>
    <field name="mitre.technique.id">T1059</field>
  </filter>
  <if_sid>100001</if_sid>
  <if_sid>100002</if_sid>
  <timeout>300</timeout>
  <description>Critical: Multiple attack techniques detected</description>
  <group>security,critical,soc-alert</group>
</rule>
```

### MITRE ATT&CK Mapping

Ensure all rules map to MITRE ATT&CK techniques:

| Rule ID | MITRE Technique | Tactics | Action |
|---------|-----------------|---------|--------|
| 100001 | T1110 | Credential Access | Alert on brute force |
| 100002 | T1059 | Execution | Monitor PowerShell |
| 100003 | T1059 | Execution | Monitor command line |
| 100004 | T1082 | Discovery | Monitor network scanning |
| 100005 | T1048 | Exfiltration | Monitor data transfer |

---

## Part 5: PurpleFlow Integration Configuration

### Step 1: Complete .env Configuration

```env
# === ENRICHMENT KEYS (Enable All) ===
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
SHODAN_API_KEY=your_shodan_key
GREYNOISE_API_KEY=your_greynoise_key

# === WAZUH INTEGRATION ===
WAZUH_API_URL=https://your-wazuh-manager:5500
WAZUH_API_KEY=your_wazuh_manager_key

# === SPLUNK INTEGRATION (Optional) ===
SPLUNK_HEC_URL=https://your-splunk:8088
SPLUNK_HEC_TOKEN=your_splunk_hec_token

# === AUTHENTICATION ===
VALID_API_TOKENS=token1,token2,token3  # Or leave empty for demo mode

# === EMAIL REPORTS (Optional) ===
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your.email@gmail.com
SMTP_PASS=your_app_password
WEEKLY_REPORTS_ENABLED=true
RECIPIENT_EMAIL=security-team@your-organization.com

# === DATABASE & THRESHOLDS ===
AUDIT_DB_PATH=metrics/audit.db
AUDIT_RETENTION_DAYS=90
THRESHOLD_HALF_LIFE_HOURS=24
RECIPIENT_EMAIL=security-team@your-organization.com
```

### Step 2: Validate Configuration

```bash
# Test each component
make up

# Verify API connectivity
curl http://localhost:8000/health
# Should return: {"status": "ok"}

# Test Wazuh integration
curl http://localhost:8000/wazuh/alerts?limit=3

# Test Splunk HEC (if configured)
curl -X POST http://localhost:8000/splunk/hec \
     -H "Content-Type: application/json" \
     -d '{"test": "connection"}'

# Test validation
curl -X POST http://localhost:8000/validate/ip -H "Content-Type: application/json" -d '{"ip_str": "8.8.8.8"}'

# Check dashboard
# Open: http://localhost:8501
```

### Step 3: Verify All Features

```bash
# 1. Health check
curl http://localhost:8000/health

# 2. Metrics (Prometheus format)
curl http://localhost:8000/metrics

# 3. Wazuh alerts
curl http://localhost:8000/wazuh/alerts?limit=5

# 4. Authentication test
curl -X POST http://localhost:8000/webhook/alert \
     -H "Content-Type: application/json" \
     -d '{"alert_id": "test", "source": "test", "rule_description": "test", "src_ip": "8.8.8.8"}'

# 4. Authentication with token (if configured)
curl -X POST http://localhost:8000/webhook/alert \
     -H "X-API-Key: your-token" \
     -H "Content-Type: application/json" \
     -d '{"alert_id": "test", "source": "test", "rule_description": "test", "src_ip": "8.8.8.8"}'
```

---

## Part 5: SMTP Configuration for Weekly Reports

### Email Server Prerequisites

| Provider | Host | Port | Authentication | Notes |
|----------|------|------|----------------|-------|
| Gmail | smtp.gmail.com | 587 | App Password | Requires 2FA disabled or App Password |
| Outlook/Office 365 | smtp.office365.com | 587 | Modern Auth | Requires Modern Auth setup |
| Custom SMTP | your-server.com | 25/587/465 | Varies | Check with IT department |
| Mailgun | mailgun.org | 587 | API Key | Transactional email service |
| SendGrid | sendgrid.com | 587 | API Key | Transactional email service |

### Configuration Steps

```bash
# 1. Edit .env with your credentials
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your.email@gmail.com
SMTP_PASS=your_gmail_app_password

# 2. Enable weekly reports
WEEKLY_REPORTS_ENABLED=true

# 2. Set recipient
RECIPIENT_EMAIL=security-team@your-organization.com

# 3. Restart PurpleFlow
make down
make up

# 4. Test manually
curl -X POST http://localhost:8000/report/daily/email \
     -H "Content-Type: application/json" \
     -d '{"recipient": "security-team@your-organization.com"}'

# 5. Verify email receipt
# Check spam/junk folders if not in inbox
```

### SMTP Troubleshooting

| Issue | Cause | Solution |
|-------|-------|----------|
| Email goes to spam | Sender reputation | Use authenticated SMTP, set up DKIM/SPF |
| Connection refused | Port blocked | Use port 587 (TLS) or 465 (SSL) |
| Authentication failed | Wrong credentials | Verify SMTP_USER/SMTP_PASS |
| Timeout exceeded | Firewall/Network | Check firewall rules, network connectivity |
| Rate limiting | Too many emails | Implement throttling, use transactional service |

---

## Part 6: Maintenance & Monitoring

### Daily Operations

```bash
# Check dashboard status
make status

# Review critical alerts
make logs --tail=50 | grep -i "critical\|high"

# Verify Wazuh connectivity
curl -s http://localhost:8000/wazuh/alerts?limit=3 | jq .

# Check PurpleFlow health
curl http://localhost:8000/health

# Verify SQLite database
ls -lh metrics/audit.db
```

### Weekly Maintenance

```bash
# Generate and send weekly report
make report-weekly

# Review rule effectiveness
# - Check false positive rate
# - Update rule levels if needed
# - Add new rules for new threats
# - Remove obsolete rules

# Verify database retention
du -sh metrics/audit.db
# Clean up if too large:
# sqlite3 metrics/audit.db "DELETE FROM events WHERE timestamp < date('now','-90 days');"
```

### Monthly Maintenance

```bash
# Full security review
# - Review all custom rules
# - Update threat intelligence feeds
# - Rotate API keys (VirusTotal, AbuseIPDB)
# - Update rule severity levels based on false positives
# - Review user access and permissions
# - Check disk space and rotate logs
# - Review and update MITRE ATT&CK mappings

# Backup strategy
# - Backup SQLite database
# - Backup PurpleFlow configuration
# - Test backup restoration
# - Offsite backup copy
```

### Monthly Maintenance Script

```bash
#!/bin/bash
# Monthly Wazuh + PurpleFlow maintenance

# 1. Update system
sudo apt update && sudo apt upgrade -y

# 2. Rotate logs
sudo logrotate -f /etc/logrotate.d/wazuh

# 3. Clean old alerts (keep 90 days)
sqlite3 metrics/audit.db "DELETE FROM events WHERE timestamp < date('now','-90 days');"

# 3. Check API key validity
# (Manual - check VirusTotal/AbuseIPDB dashboards)

# 4. Review rule effectiveness
# - Manual review required

# 5. Backup database
cp metrics/audit.db metrics/audit.db.backup_$(date +%Y%m%d).sqlite

# 6. Restart services
make restart
```

---

## Part 7: Compliance & Auditing

### PCI-DSS Compliance Checklist

- [ ] **Requirement 1**: Install and maintain firewall configuration
  - Wazuh firewall rules documented
  - Ports 1514, 1515, 5500 only exposed as needed
  
- [ ] **Requirement 2**: Do not use default passwords
  - Changed `admin`/`wazuh` immediately after installation
  - All accounts have unique credentials
  
- [ ] **Requirement 10**: Track and monitor all access to network resources and cardholder data
  - Wazuh audit logs configured
  - Alert review process documented
  - Regular audit trail reviews
  
- [ ] **Requirement 12**: Maintain a policy that addresses information security
  - SOC/NOC procedures documented
  - Regular rule reviews scheduled
  - Incident response plan established

### ISO27001 Controls

- **A.5.1**: Information security policies - Documented in this manual
- **A.6.1.2**: User access rights - Managed through Wazuh groups and PurpleFlow authentication
- **A.9.1**: Security policies - Documented and enforced
- **A.12.4**: Event logging - Wazuh + PurpleFlow comprehensive logging
- **A.12.6.1**: Technical vulnerability management - Regular rule updates
- **A.12.6.2**: Malware protection - Integrated with VirusTotal/AbuseIPDB

### HIPAA Security Rule

- **164.312(b)**: Audit controls - Wazuh comprehensive logging
- **164.312(c)**: Encoding and decryption - Not directly applicable
- **164.314(a)(2)(ii)**: Retention of audit reports - `AUDIT_RETENTION_DAYS` configuration
- **164.308(a)(1)(ii)i**: Risk analysis - Regular rule reviews and threat assessments
- **164.308(a)(1)(ii)ii**: Security management process - Documented in this manual

---

## Part 7: PurpleFlow + Wazuh Integration Best Practices

### Configuration Checklist

```bash
# Pre-integration verification
- [ ] Wazuh Manager running and accessible
- [ ] Wazuh API credentials configured in .env
- [ ] At least 1 agent registered and sending alerts
- [ ] PurpleFlow services running (`make up`)
- [ ] Health check passes (`/health` returns OK)

# Integration verification
- [ ] Pull alerts from Wazuh API (`/wazuh/alerts`)
- [ ] Enrich with threat intelligence (`/threat/intel`)
- [ ] Map to MITRE ATT&CK (`/report/generate`)
- [ ] Display on dashboard (`/dashboard/simple`)
- [ ] Send alerts via email (if configured)
- [ ] Store in SQLite database (`/db/events`)

# Post-integration monitoring
- [ ] Monitor alert volume and types
- [ ] Verify enrichment services responding
- [ ] Check MITRE mappings are correct
- [ ] Verify dashboard displaying correctly
- [ ] Test alert response procedures
- [ ] Document any issues or custom configurations
```

### Common Integration Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| No alerts from Wazuh | Wrong API URL/key | Verify `WAZUH_API_URL` and `WAZUH_API_KEY` in .env |
| Enrichment fails | Missing API keys | Add VT/AbuseIPDB/Shodan keys to .env |
| Dashboard not displaying | CSS/JS issues | Clear browser cache, refresh page |
| Email not sending | SMTP misconfiguration | Verify SMTP credentials and settings |
| Authentication blocked | Invalid API tokens | Check `VALID_API_TOKENS` format or leave empty for demo |
| Integration timeout | Network issues | Verify firewall rules and connectivity |

---

## Part 8: Emergency Procedures

### If Wazuh Manager Compromised

1. Immediately isolate the Manager server from the network
2. Backup all Wazuh data (`/var/ossec/`)
3. Reinstall Wazuh Manager from clean installation
4. Re-register all agents with new Manager
5. Rotate all credentials (API keys, admin passwords)
6. Investigate breach timeline and scope
7. Report incident according to organizational policy

### If PurpleFlow Compromised

1. Disable API access (`VALID_API_TOKENS=` empty)
2. Restart PurpleFlow services (`make down` then `make up`)
3. Rotate any API keys configured
4. Review alert logs for suspicious activity
5. Change all passwords and credentials
6. Restore from last known good backup
7. Investigate breach scope and impact

### Incident Response Contacts

- **Internal**: SOC Team Lead, IT Security Manager
- **External**: CERT/CC, national cybersecurity authority
- **Vendor**: Wazuh support, PurpleFlow support channel

---

## Frequently Asked Questions

### Q: How many agents can PurpleFlow handle?
**A**: Depends on hardware. With 4 GB RAM and 2 CPU cores: ~100-150 agents. With 8 GB RAM and 4 CPU cores: ~300-500 agents. Production deployments typically use distributed architecture.

### Q: Can I use PurpleFlow without API keys?
**A**: Yes - set `VALID_API_TOKENS=` (empty) for demo mode. Enrichment services (VirusTotal, AbuseIPDB) will return controlled errors but the system continues functioning.

### Q: Can I run PurpleFlow without Wazuh?
**A**: Yes - PurpleFlow can ingest alerts from other sources (HTTP webhook, file uploads). The Wazuh integration is optional.

### Q: How many agents can I monitor with Wazuh?
**A**: Depends on hardware. Typical production: 1,000-5,000 agents with proper hardware (8+ CPU cores, 16+ GB RAM). See Wazuh documentation for scaling guidelines.

### Q: Can I use PurpleFlow without a dashboard?
**A**: Yes - the API functions independently. The dashboard (Streamlit) is optional and can be disabled via configuration.

---

## Document Information

- **Document**: SIEM_WAZUH_INSTALL.md
- **Version**: 2.0.0
- **Language**: English (technical documentation standard)
- **Last Updated**: [Current Date]
- **Maintainer**: ZeroTrace-tech/crispy-giggle
- **License**: MIT (see LICENSE file)
- **Support**: Repository issues page

---

*Wazuh SIEM Installation & Configuration Manual v2.0.0 - Professional Guide for SOC/NOC Deployment*

