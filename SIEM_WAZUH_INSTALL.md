# Wazuh SIEM Installation & Configuration Manual v2.0.0

## Introduction

This manual guides you through installing and configuring Wazuh SIEM for SOC (Security Operations Center) and NOC (Network Operations Center) environments at a professional level. Wazuh is an open-source security monitoring platform that provides log analysis, integrity monitoring, incident detection, and response.

**Version**: 2.0.0  
**Target Audience**: SOC Analysts, NOC Engineers, IT Administrators  
**Estimated Time**: 30-45 minutes for basic setup

---

## Part 1: Prerequisites

### System Requirements
- **Operating System**: Linux (Ubuntu 22.04, CentOS 8, Debian 12 recommended)
- **RAM**: Minimum 2 GB (4 GB recommended for production)
- **Disk Space**: Minimum 10 GB free space
- **CPU**: 2+ cores
- **Network**: Internet access for package download

### Required Access
- Root/sudo privileges on target server
- SSH access enabled
- Firewall allowing ports 1514 (Wazuh Agent), 1515 (Wazuh Manager), 5500 (Wazuh API)

### Network Architecture
```
[Wazuh Manager] <----> [Wazuh Agents] <----> [Endpoints/Devices]
     1515 TCP            1514 TCP               514 UDP/TCP
```

---

## Part 2: Wazuh Manager Installation

### Step 1: Update System

```bash
# Ubuntu/Debian
sudo apt update && sudo apt upgrade -y

# CentOS/RHEL
sudo yum update -y
sudo yum install -y wget curl gnupg2
```

### Step 2: Add Wazuh Repository

```bash
# For Ubuntu/Debian
wget -qO - https://packages.wazuh.com/key/GPG-KEY-WAZUH | apt-key add -
echo "deb https://packages.wazuh.com/4.x/apt stable main" | tee -a /etc/apt/sources.list.d/wazuh.list

# For CentOS/RHEL
sudo rpm -ivh https://packages.wazuh.com/4.x/centos/wazuh-4.x-1.noarch.rpm
```

### Step 3: Install Wazuh Manager

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y wazuh-manager

# CentOS/RHEL
sudo yum install -y wazuh-manager
```

### Step 4: Start and Enable Wazuh Manager

```bash
# System V init
sudo systemctl enable wazuh-manager
sudo systemctl start wazuh-manager

# Systemd (newer systems)
sudo systemctl enable wazuh-manager.service
sudo systemctl start wazuh-manager.service
```

### Step 5: Verify Installation

```bash
sudo systemctl status wazuh-manager
# Should show: active (running)

# Check listening ports
sudo netstat -tlnp | grep 1515
# Should show: wazuh-manager listening on 1515
```

---

## Part 3: Wazuh Agent Installation

### Step 1: Install Wazuh Agent on Each Device

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y wazuh-agent

# CentOS/RHEL
sudo yum install -y wazuh-agent
```

### Step 2: Register Agent with Manager

```bash
# During installation, you'll be prompted for:
# - Manager IP address (your Wazuh Manager IP)
# - Agent name (e.g., "server01", "workstation-01")
# - Join key (auto-generated during manager installation)

# Or use the registration command:
sudo /var/ossec/bin/agent-auth -m <MANAGER_IP> -A <AGENT_NAME>
```

### Step 2: Configure Agent

Edit the agent configuration:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

**Important settings**:
- Set `<name>` to identify the device
- Set `<location>` for physical/geographic location
- Configure `<logcollector>` to enable log collection
- Set `<syscollector>` to enable system monitoring

### Step 2: Restart Agent

```bash
sudo systemctl restart wazuh-agent
# Or on systems without systemd:
sudo /var/ossec/bin/ossec-control restart
```

### Step 2: Verify Agent Registration

```bash
# On Wazuh Manager
sudo /var/ossec/bin/manage_agents -l

# Should list registered agents
# Or via API
curl http://localhost:5500/agents
```

---

## Part 4: SOC/NOC Rule Configuration

### Step 1: Access Wazuh Dashboard

Open `http://<MANAGER_IP>:5500` in your web browser  
Login with default credentials (change immediately):
- Username: `admin`
- Password: `wazuh`

### Step 2: Access Rules Configuration

1. Navigate to **Rules** in the left menu
2. Click on **Rule editor**
3. You'll see over 10,000 pre-built rules for common security events

### Step 2: Configure SOC/NOC Junior Rules

#### For SOC Analysts (Security Focus):

**Critical Security Events to Monitor**:
- **Brute Force Detection**: Rules for multiple failed login attempts
- **Malware Detection**: Rules for known malware signatures
- **Privilege Escalation**: Rules for sudo commands, privilege changes
- **Data Exfiltration**: Rules for large data transfers, unusual downloads

**Example: Create a Custom Rule**

1. In Rule editor, click **Add rule**
2. Configure:

| Field | Value |
|-------|-------|
| **Rule ID** | 100001 (avoid conflicts with existing) |
| **Level** | 7 (High severity) |
| **Group** | `syslog,auth` |
| **Decoder** | `json` or `firewall` |
| **Frequency** | `5` (trigger after 5 events) |
| **Timeout** | `300` (in seconds) |
| **Description** | "Multiple failed SSH login attempts detected" |
| **Command** | `firewall-block` (or custom response) |

3. Click **Add** and **Save**

**Example: SSH Brute Force Rule (Simplified)**

```xml
<group name="syslog,ssh,auth">
  <rule id="100101" level="7">
    <if_sid>100001</if_sid>
    <match>sshd.*Failed.*password</match>
    <match>sshd.*from</match>
    <match>(([0-9]{1,3}\.){3}[0-9]{1,3}).*3</match>
    <description>Multiple SSH login failures from %ip%</description>
    <group>bruteforce,ssh</group>
  </rule>
</group>
```

### Step 2: NOC Analyst Configuration

**Network Focus Rules**:

| Focus Area | Rule ID | Level | Description |
|------------|---------|-------|-------------|
| Port Scanning | 100201 | 6 | Multiple connection attempts to different ports |
| Firewall Violations | 100202 | 5 | Traffic blocked by firewall rules |
| VPN Authentication Failures | 100203 | 5 | Multiple failed VPN login attempts |
| DNS Tunneling | 100204 | 7 | Unusual DNS query patterns |
| Network Segment Scans | 100205 | 6 | Scanning across multiple subnets |

**Example: Port Scan Detection**

```xml
<rule id="100201" level="6">
  <if_matched>pkt.collect</if_matched>
  <if_matched>pkt.tcp.flags.S</if_matched>
  <frequency>10</frequency>
  <timeout>120</timeout>
  <description>Port scan detected from %ip%</description>
  <group>network,scan</group>
</rule>
```

---

## Part 5: Recommended SOC/NOC Configuration

### Essential Rules to Enable

**Critical (Level 7-10)**:
- 100001 - Wazuh internal authentication failures
- 4014 - Malware detection
- 5507 - Rootkit detection
- 9008 - Wazuh integrity monitoring changes

**Important (Level 4-6)**:
- 100001 - SSH brute force detection
- 100002 - Wazuh agent registration/deregistration
- 4013 - VirusTotal detection
- 5505 - Rootkit detection change

### Recommended Alert Levels

| Analyst Level | Alert Level | Action |
|-------------|-------------|--------|
| Junior | 4-6 | Review and categorize |
| Senior | 7-10 | Immediate response required |
| Critical | 8-10 | Emergency response protocol |

### Recommended Groups

Enable these rule groups for comprehensive coverage:

```xml
<group name="syslog">
  <!-- System log events -->
</group>

<group name="auth">
  <!-- Authentication events -->
</group>

<group name="firewall">
  <!-- Firewall events -->
</group>

<group name>malware</group>
  <!-- Malware detection events -->
</group>

<group name>bruteforce</group>
  <!-- Brute force detection -->
</group>
```

---

## Part 5: Best Practices

### 1. Rule Maintenance

- **Review rules monthly** - Remove obsolete rules, add new threats
- **Adjust levels** based on your environment's false positive rate
- **Test new rules** in a lab environment before production deployment
- **Document all custom rules** for team knowledge transfer

### 2. Alert Fatigue Prevention

- Set appropriate **frequency** and **timeout** values
- Use **groups** to correlate related events
- Implement **silence periods** for repeated events from trusted sources
- Configure **email notifications** only for level 7+ alerts initially

### 3. Data Collection Optimization

- **Enable only necessary log sources** to reduce overhead
- **Configure log rotation** to manage disk space
- **Monitor Wazuh Manager resources** (CPU, memory, disk)
- **Set up external logging** if managing many agents (>100)

### 4. Integration with PurpleFlow

If using PurpleFlow with Wazuh:

```bash
# Ensure these are in .env
WAZUH_API_URL=http://<wazuh-manager>:5500
WAZUH_API_KEY=<your-key>

# PurpleFlow will automatically:
# - Pull alerts from Wazuh API
# - Enrich with VirusTotal/AbuseIPDB
# - Map to MITRE ATT&CK
# - Display on dashboard
# - Send weekly reports (if configured)
```

### 5. Maintenance Schedule

| Frequency | Task |
|-----------|------|
| Daily | Check dashboard, review critical alerts |
| Weekly | Review rule effectiveness, update configurations |
| Monthly | Review and update rules, clean old alerts |
| Quarterly | Major rule set review, evaluate new threats |
| Annually | Full architecture assessment, plan upgrades |

---

## Part 6: Troubleshooting

### Common Issues

| Problem | Solution |
|---------|----------|
| Agents not connecting | Verify Manager IP, firewall rules, agent version compatibility |
| Too many false positives | Adjust rule levels, enable frequency/timeout settings |
| Manager performance issues | Reduce log sources, enable log rotation, check disk space |
| Alerts not appearing | Check agent status, verify rule enablement, check decoder syntax |
| Integration issues (PurpleFlow) | Verify API credentials, network connectivity, service status |

### Log Locations

- **Wazuh Manager logs**: `/var/ossec/logs/`
- **Wazuh Agent logs**: `/var/ossec/logs/agent/`
- **PurpleFlow logs**: Check `make logs` or `/var/log/purpleflow/`

---

## Part 7: Quick Start Checklist

### ✅ Minimum Viable Setup

- [ ] Wazuh Manager installed and running
- [ ] At least 1 agent registered and connecting
- [ ] Basic ruleset enabled (pre-installed rules)
- [ ] Dashboard accessible at `http://<IP>:5500`
- [ ] Basic alert receiving working

### ✅ Production-Ready Checklist

- [ ] Custom rules configured for your environment
- [ ] Alert notification settings configured (email, Slack, etc.)
- [ ] Alert correlation groups enabled
- [ ] Log retention policy configured
- [ ] Backup strategy for Wazuh data
- [ ] Integration with other tools (PurpleFlow, SIEM, etc.)
- [ ] Documentation updated for your specific configuration
- [ ] Team trained on alert response procedures

---

## Need Further Assistance?

- **Wazuh Documentation**: https://documentation.wazuh.com/
- **Wazuh Community Forum**: https://community.wazuh.com/
- **PurpleFlow Support**: Check repository issues
- **SOC/NOC Training**: Consider professional certification courses

---

*Wazuh SIEM Installation & Configuration Manual v2.0.0*  
*For SOC and NOC Junior/Analyst level deployment*

