# Snort-IDS-Wazuh-SIEM-BitTorrent-Traffic-Detection-Lab


A home lab project simulating how real security platforms detect BitTorrent traffic the same methodology used by antipiracy firms and ISPs for DMCA enforcement.

Table of Contents
	∙	Project Overview
	∙	Why BitTorrent?
	∙	How BitTorrent Works
	∙	How Anti-Piracy Detection Works in the Real World
	∙	Lab Architecture
	∙	What Was Built
	∙	Detection Rules Explained
	∙	Traffic Simulation Explained
	∙	Results
	∙	Key Takeaways

  Project Overview
This lab builds a fully functional IDS/SIEM pipeline that detects BitTorrent traffic signatures on a local network. The stack uses:
	∙	Snort 2.9 as the Intrusion Detection System
	∙	Wazuh 4.x as the SIEM platform
	∙	Python + Scapy as the traffic generator
	∙	VMware Workstation as the hypervisor
	∙	Ubuntu Server 22.04 as the IDS node
	∙	Wazuh OVA as the SIEM manager
The goal was to understand how packet-level detection works, how IDS alerts flow into a SIEM, and how this architecture mirrors real-world anti-piracy monitoring systems.

Why BitTorrent?
BitTorrent is one of the most identifiable protocols on the internet. Unlike encrypted HTTPS traffic where payload inspection is difficult, BitTorrent has well-known, consistent signatures:
	∙	The protocol handshake literally begins with the ASCII string BitTorrent protocol
	∙	DHT (Distributed Hash Table) traffic runs predictably on ports 6881-6889
	∙	Tracker requests contain info_hash parameters in plain HTTP GET requests
	∙	The info_hash is a SHA1 hash uniquely identifying a specific torrent meaning it identifies the exact file being shared
These properties make BitTorrent traffic unusually easy to detect with signaturebased IDS rules, which is exactly why it’s used in this lab as a learning vehicle.
How BitTorrent Works
BitTorrent is a peer-to-peer (P2P) file transfer protocol. Instead of downloading a file from a single server, BitTorrent splits the file into pieces and downloads different pieces from multiple peers simultaneously.
Key components:
Torrent file / Magnet link — contains metadata about the file and the info_hash that uniquely identifies it.
Tracker — a server that keeps track of which peers have which pieces. Clients send HTTP requests to trackers containing their info_hash to announce themselves and get a list of peers.
DHT (Distributed Hash Table)  a decentralized alternative to trackers. Peers find each other by querying a distributed network of nodes using UDP on ports 6881-6889.
Handshake — when two BitTorrent peers connect via TCP, the first message sent is a protocol handshake: a 68-byte message beginning with \x13BitTorrent protocol.
Why it’s used for piracy:
BitTorrent itself is neutral technology — it’s used for legitimate distribution of Linux ISOs, open source software, and legal content. However, because it enables fast, decentralized distribution without central servers, it became the dominant method for sharing copyrighted content. The protocol doesn’t distinguish between legal and illegal files  it just transfers whatever the torrent points to.
How AntiPiracy Detection Works in the Real World
Organizations like the RIAA (Recording Industry Association of America), MPAA (Motion Picture Association), and specialist anti-piracy firms (e.g., Rightscorp, MarkMonitor) monitor BitTorrent networks to identify copyright infringement.
The process works like this:
	1.	Join the swarm : Antipiracy bots join the BitTorrent swarm for a specific torrent (identified by its info_hash corresponding to a copyrighted work).
	2.	Log peer IPs: When peers connect to share pieces, their IP addresses are logged along with timestamps and the info_hash they’re sharing.
	3.	ISP subpoenas / DMCA notices : The logged IP addresses are submitted to ISPs via DMCA takedown notices. ISPs are legally required to forward these to the account holder or face liability themselves.
	4.	Network monitoring : ISPs themselves also use deep packet inspection (DPI) and flow analysis to detect BitTorrent traffic patterns for traffic shaping or compliance purposes.
The Snort rules in this lab mirror step 1 and 2 — they detect the same protocol signatures that anti-piracy systems look for, just at the network perimeter level rather than inside the swarm itself.

┌─────────────────────────────────────────────────────┐
│              VMware Workstation (Windows Host)       │
│                                                     │
│  ┌──────────────────┐    ┌──────────────────────┐   │
│  │   Ubuntu Server  │    │    Wazuh Manager     │   │
│  │   (king-server)  │    │   (wazuh-server)     │   │
│  │                  │    │                      │   │
│  │  Snort IDS       │    │  Wazuh Dashboard     │   │
│  │  Wazuh Agent     │───▶│  OpenSearch          │   │
│  │  Python/Scapy    │    │  Alert Visualization │   │
│  │                  │    │                      │   │
│  │  ens33: NAT      │    │  eth0: Host-Only     │   │
│  │  ens37: Host-Only│    │  192.168.100.101     │   │
│  │  192.168.100.102 │    │                      │   │
│  └──────────────────┘    └──────────────────────┘   │
│                                                     │
│         VMnet1: Host-Only (192.168.100.0/24)        │
│         VMnet8: NAT (192.168.176.0/24)              │
└─────────────────────────────────────────────────────┘

Network design decision: Ubuntu has two adapters  NAT for internet access (package downloads) and HostOnly for lab communication. Wazuh runs on Host-Only only. This isolates lab traffic completely while still allowing Ubuntu to reach the internet for updates.
What Was Built
1. Custom Snort Detection Rules
Five rules targeting real BitTorrent protocol signatures, written in /etc/snort/rules/local.rules

alert udp any any -> any 6881:6889 (msg:"BitTorrent DHT Traffic Detected"; sid:1000001; rev:1;)
alert tcp any any -> any 6881:6889 (msg:"BitTorrent TCP Handshake Detected"; sid:1000002; rev:1;)
alert tcp any any -> any any (msg:"BitTorrent Protocol Header"; content:"BitTorrent protocol"; sid:1000003; rev:1;)
alert tcp any any -> any any (msg:"BitTorrent Client Detected"; content:"info_hash"; sid:1000004; rev:1;)
alert tcp any any -> any 80 (msg:"BitTorrent Tracker HTTP Request"; content:"GET"; content:"info_hash="; sid:1000005; rev:1;)


2. Wazuh Agent Integration
The Wazuh agent on Ubuntu was configured to read Snort’s fast-alert log format and forward alerts to the Wazuh Manager in real time

3. BitTorrent Traffic Generator
A Python/Scapy script that crafts and sends packets mimicking real BitTorrent protocol behavior:
	∙	TCP packets with \x13BitTorrent protocol payload to port 6881
	∙	UDP DHT packets with bencode ping format to port 6881
	∙	HTTP GET requests containing info_hash= parameters to port 80
4. Wazuh Dashboard Visualizations
Four custom visualizations built in OpenSearch Dashboards:
	∙	Pie chart : breakdown of alert types by Snort rule ID
	∙	Line chart : alert volume over time (showing the traffic generation burst)
	∙	Data table :rule ID, source IP, and alert count per rule
	∙	Metric :total alert count (264 alerts in one session)

Detection Rules Explained
Rule 1  DHT UDP Traffic:
alert udp any any -> any 6881:6889

Catches any UDP traffic to BitTorrent’s standard port range. DHT uses UDP for peer discovery. No content matching needed the port range alone is a strong indicator.


Rule 2  TCP to BitTorrent Ports
alert tcp any any -> any 6881:6889

Catches TCP connections to the same port range. BitTorrent peer connections use TCP on these ports.

Rule 3  Protocol Header:
content:"BitTorrent protocol"

The BitTorrent handshake spec requires this exact string. Any TCP stream containing it is definitively a BitTorrent connection regardless of port.

Rule 4 info_hash Parameter:
content:"info_hash"

The info_hash appears in DHT messages and tracker communications. Its presence indicates active torrent participation.

Rule 5  Tracker HTTP Request:
content:"GET"; content:"info_hash=";

Matches HTTP GET requests to trackers. Tracker announces always include info_hash as a URL parameter  this catches unencrypted tracker communication.


Traffic Simulation Explained
Scapy was used because it allows crafting packets at the raw socket level bypassing the OS network stack and constructing packets with arbitrary payloads. This means we can send packets that look exactly like BitTorrent traffic without running an actual BitTorrent client.
The script sends traffic to the broadcast address (192.168.100.255) on the HostOnly interface (ens37), ensuring packets traverse the network segment that Snort is monitoring.
Each cycle sends:
	1.	A TCP SYN packet to port 6881 with \x13BitTorrent protocol in the payload
	2.	A UDP packet to port 6881 with DHT bencode ping (d1:q4:pinge)
	3.	A TCP packet to port 80 with a fake tracker HTTP GET containing info_hash=


  Results
	∙	264 total IDS alerts generated in a single traffic generation session
	∙	All 5 custom rules fired successfully
	∙	Wazuh decoded alerts using its built-in snort-fast decoder (rule 20101, group: ids)
	∙	Full pipeline verified: Scapy → Snort → alert log → Wazuh agent → Wazuh Manager → Dashboard


  Key Takeaways
On the technology:
	∙	Signature based IDS like Snort is highly effective against protocols with known, consistent patterns
	∙	SIEM integration (Wazuh) transforms raw IDS alerts into queryable, visualized security data
	∙	The snort fast log format is natively understood by Wazuh no custom decoder needed for basic detection
On BitTorrent specifically:
	∙	The protocol’s identifiability is a deliberate design tradeoff efficiency over obfuscation
	∙	Encrypted torrents (BitTorrent v2 with encryption) are harder to detect by payload inspection port based and flow based detection becomes more important
	∙	Real antipiracy monitoring operates at the swarm level (tracking info_hash across peers) rather than just the network perimeter
On the learning path:
This project required understanding networking fundamentals (subnets, adapters, routing), Linux system administration, IDS rule syntax, SIEM log forwarding, and Python packet crafting  all in one project. Building end to end rather than studying components in isolation accelerates practical understanding significantly.

Built as a self-directed cybersecurity learning project. All traffic was generated within an isolated VMware HostOnly network. No actual copyrighted content was involved.
