#!/usr/bin/env python3
"""
Meghdoot Tech Support Analyzer  (avi_techsupport_analyzer.py, v1)

Reads Avi tech support bundles and explains what happened, in time order:
  VS tech support      show tech-support virtualservice <name>
  SE tech support      show tech-support serviceengine <name>
  Debug logs           show tech-support debuglogs   (controller nodes)
Single log files (se_mgr.INFO, res_mgr.INFO, syslog ...) work as well.

It works offline on the file. It never contacts a controller or an SE.

  python3 avi_techsupport_analyzer.py --vs vs_bundle.tar.gz
  python3 avi_techsupport_analyzer.py --se se_bundle.tar.gz --debug debuglogs.tar.gz
  python3 avi_techsupport_analyzer.py --debug debuglogs.tar.gz --from "2026-12-24 14:00" --to "2026-12-24 15:00"
  python3 avi_techsupport_analyzer.py --se se.tar.gz --name portal-vs

WHAT IT LOOKS FOR
  process crashes and core files (with known Broadcom defects that match the stack),
  out of memory, full disk, stalled CPU, hung SE agent, host failure, reboots, lost
  heartbeats, SE down or partitioned, interface and gateway problems, packet buffer and
  connection memory pressure, VS placement failures, servers failing the health
  monitor and why, controller cluster and database problems, vCenter / NSX errors,
  certificates, clock changes, upgrades, and configuration changes.
  It groups them into incidents, puts each incident in time order, lists objects that
  were down when the bundle was taken, and the most repeated errors.

HOW IT READS A BUNDLE
  Archives are read as a stream: nothing is unpacked to disk, and archives inside
  archives are followed. Core dumps and other binary files are listed, not decoded.

TIMES
  Avi writes its logs in UTC unless a line carries its own zone. Change that with
  --log-tz. The report shows IST (--tz). Lines without a year or a date take it from
  the file itself.

PRIVACY
  Passwords, tokens, cookies, authorization values and keys are masked in every line
  that is shown. The bundle itself is never copied into the output.

OUTPUT (folder, --out)
  bundle_report.html / .txt   the report
  bundle_timeline.csv         every event found, in time order
  bundle_findings.csv         one line per finding
  bundle_objects.csv          state of VS, pools, servers and SEs in the bundle
  bundle_files.csv            every file read, with the period it covers

Python 3.6+ standard library only. Needs avi_vslog_analyzer.py in the same folder.
"""

import argparse
import bz2
import datetime
import io
import json
import lzma
import os
import re
import sys
import tarfile
import tempfile
import zipfile
import zlib
from collections import Counter, OrderedDict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import avi_vslog_analyzer as vl
except ImportError:
    sys.exit("avi_vslog_analyzer.py must be in the same folder as avi_techsupport_analyzer.py.")

NAME = "Meghdoot Tech Support Analyzer"
UTC = datetime.timezone.utc
MAX_TOTAL = 40 * 1024 ** 3          # most bytes read from all bundles after unpacking
MAX_JSON = 120 * 1024 ** 2
MAX_LINE = 1 << 16
MAX_HITS = 300000
MAX_DEPTH = 6
EPISODE_GAP = 15 * 60
TYPES = OrderedDict([("vs", "VS tech support"), ("se", "SE tech support"), ("debug", "Debug logs")])

# ================================================================== knowledge
# tier 0 = can be the cause on its own, 1 = infrastructure failing, 2 = effect on services, 3 = supporting detail, 4 = information
F = OrderedDict()


def add(key, tier, title, why, checks, events="", rx=None):
    F[key] = {"tier": tier, "title": title, "why": why, "checks": checks, "events": events.split(), "rx": rx}


add("crash", 0, "A process crashed",
    "A process ended by itself. When se_dp or se_agent crashes on a Service Engine, every VS on that SE is interrupted until "
    "it restarts or another SE takes over.",
    ["Crash Reports in the Avi UI (Administration > Support) at this time, and the process name below",
     "The known defects listed below, against your exact Avi version",
     "If none fits: a Broadcom support case with this bundle including the core archives"],
    "SE_PROCESS_CRASHED SE_FATAL_ERROR CONTROLLER_PROCESS_STOPPED CONTROLLER_PROCESS_STOPPED_MEMORY_VIOLATION",
    r"segfault at|SIGSEGV|SIGABRT|SIGBUS|segmentation fault|core dumped|terminated with signal|\*\*\* Check failure|Check failed:")
add("oom", 0, "Out of memory: the system killed a process",
    "The machine ran out of memory and Linux stopped a process to survive.",
    ["Memory size of the SE or controller against what it hosts", "Which process was using the memory in the lines below",
     "Whether usage grew slowly (a leak) or jumped (traffic)"],
    "", r"out of memory: kill|oom-killer|oom_reaper|killed process \d+")
add("disk", 0, "Disk full",
    "Writes failed because a partition had no space. Logging, configuration updates and upgrades fail in this state.",
    ["Which partition is full (see Disk and memory below)", "Large traffic logs, old core files and old tech support bundles on that machine"],
    "SE_DISK_HIGH CONTROLLER_DISK_HIGH METRICS_DB_DISK_FULL", r"no space left on device")
add("storage", 0, "Storage errors",
    "The disk returned errors or became read-only. On a VM this normally comes from the datastore or the storage path of the host.",
    ["Datastore latency and events for this VM in vCenter at this time", "Storage path and array alarms"],
    "", r"buffer i/o error|blk_update_request|remounting filesystem read-only|ext4-fs error|i/o error, dev")
add("stall", 0, "CPU stalled",
    "The machine did not get CPU for several seconds. Heartbeats are missed while this lasts, so an SE can be declared down "
    "although it is running.",
    ["CPU ready and co-stop for this VM in vCenter at this time", "vMotion, snapshot or backup of the VM at this time",
     "CPU reservation on the SE group"],
    "", r"soft lockup|blocked for more than \d+ seconds|rcu_\w* ?(?:detected|self-detected)? ?stall|hrtimer: interrupt took|clocksource.*unstable")
add("sehung", 0, "SE agent hung",
    "The SE agent stopped responding. The VS can look healthy on the controller while traffic does not pass on this SE.",
    ["CPU available to the SE at this time", "Whether it began right after an upgrade or an SE failover",
     "Restarting the affected SE in a window, after moving its VSes"],
    "", r"SE Agent hung for more than")
add("host", 0, "ESXi host or SE VM went away",
    "The virtual infrastructure reported the host or the SE virtual machine as failed, powered off or deleted.",
    ["vCenter events for the SE VM and its host at this time", "vSphere HA and DRS actions"],
    "VSPHERE_HA_HOST_FAILURE ESX_HOST_POWERED_DOWN ESX_HOST_UNREACHABLE SE_POWERED_DOWN SE_VM_DELETED SE_VM_PURGED")
add("heartbeat", 1, "Heartbeats lost",
    "Heartbeats between the controller and an SE, or between two SEs, were not answered. The SE was down, too busy, or not "
    "reachable on that network.",
    ["Whether the SE restarted or stalled just before (see the order of events)",
     "Management network between SE and controller: firewall or DFW rule, MTU, duplicate IP",
     "Data network between the SEs, for SE to SE heartbeats"],
    "SE_HEARTBEAT_FAILURE SE_DP_HB_FAILED",
    r"(?:heart ?-?beat|\bHB\b)[^\n]{0,60}(?:fail|miss|lost|time[sd]? ?-?out|expired|not received)|(?:fail|miss|lost)\w*[^\n]{0,30}heart ?-?beat")
add("sedown", 1, "Service Engine down",
    "The controller marked the SE down or partitioned. Its VSes move to another SE if the group has room; otherwise they go down.",
    ["What happened on that SE just before (see the order of events)", "An SE tech support for this SE, if this bundle is from the controller",
     "Whether its VSes came up on another SE"],
    "SE_DOWN SE_MARKED_DOWN SE_HEALTH_CHECK_FAIL", r"OPER_PARTITIONED")
add("reboot", 1, "Machine or Service Engine restarted",
    "The operating system or the SE started again.",
    ["Who or what restarted it: a user, vSphere HA, an upgrade or a crash (see the lines just before)"],
    "SE_REBOOTED REBOOT_SE CONTROLLER_WARM_REBOOT CONTROLLER_NODE_SHUTDOWN", r"kernel:.*Linux version \d|\] Linux version \d")
add("nic", 1, "Network interface problem",
    "An interface went down or stopped sending.",
    ["Port group, NSX segment and connected state of this vNIC in vCenter", "Uplink and switch port events on the host"],
    "SE_VNIC_DOWN_EVENT SE_VNIC_TX_QUEUE_STALL SE_VNIC_DHCP_IP_ALLOC_FAILURE ADD_NW_FAIL",
    r"nic link is down|link is down|link is not ready|tx (?:unit )?hang|netdev watchdog|carrier lost")
add("gateway", 1, "Gateway not reachable from the SE",
    "The SE lost its monitored gateway, so traffic that leaves through it fails.",
    ["Gateway health, ARP and the VLAN between the SE and the gateway", "Firewall or NSX edge failover at this time"],
    "SE_GATEWAY_HEARTBEAT_FAILED SE_INTERNAL_GATEWAY_HEARTBEAT_FAILED")
add("dupip", 1, "Duplicate IP address",
    "Another machine answers for an address the SE uses. Traffic goes to the wrong place at times.",
    ["The MAC address in the line below, to find the other machine", "Static IP pool of the network against addresses used elsewhere"],
    "SE_VNIC_DUPLICATE_IP SE_IP6_DAD_FAILED", r"duplicate (?:ip|address)[^\n]{0,40}detect|duplicate ip")
add("bgp", 1, "BGP peer down", "The SE lost its BGP session, so the VIPs it advertises can be withdrawn.",
    ["BGP state and logs on the router for this peer", "BFD / hold timers on both sides"], "SE_BGP_PEER_DOWN")
add("resources", 1, "Service Engine short of memory, buffers or CPU",
    "The SE passed a resource limit. With CONN_DROP or PKT_DROP events it was refusing or dropping traffic.",
    ["SE CPU, memory and packet buffers on the SE Analytics page at this time", "Which VS grew: connections, throughput, slow clients",
     "SE size and number of VSes on it"],
    "CONN_DROP_MAX_SYN_TBL CONN_DROP_MAX_FLOW_TBL CONN_DROP_MAX_PERSIST_TBL CONN_DROP_NO_CONN_MEM CONN_DROP_NO_PKT_BUFF "
    "PKT_DROP_NO_PKT_BUFF PKT_BUFF_ALLOC_FAIL CACHE_OBJ_ALLOC_FAIL CONN_THROTTLED_MEMFAIL_FLOW_TBL SE_CPU_HIGH SE_MEM_HIGH "
    "SE_PKT_BUFF_HIGH SE_PERSIST_TBL_HIGH SE_CONN_MEM_HIGH SE_FLOW_TBL_HIGH SE_SYN_TBL_HIGH SE_SYN_CACHE_USAGE_HIGH "
    "SE_VS_PKT_BUFF_HIGH SE_SHM_MEM_HIGH SE_HIGH_INGRESS_PROC_LATENCY SE_HIGH_EGRESS_PROC_LATENCY SE_LICENSED_BANDWIDTH_EXCEEDED "
    "VS_CONN_LIMIT VS_THROUGHPUT_LIMIT",
    r"Starting admission control|mbuf[^\n]{0,30}(?:exhaust|alloc\w* fail)")
add("cluster", 1, "Controller cluster problem",
    "A controller node left, the leader changed or a controller service failed. Running VSes normally keep working, but changes, "
    "SE creation and failover decisions can be delayed.",
    ["Cluster nodes page: which node, and whether it is back", "Network and latency between the controller nodes",
     "CPU, memory and disk of the node that left"],
    "CONTROLLER_NODE_LEFT CONTROLLER_LEADER_FAILOVER CONTROLLER_SERVICE_FAILURE CONTROLLER_SERVICE_CRITICAL_FAILURE "
    "CLUSTER_CONFIG_FAILED SYSTEM_CONFIG_SYNC_FAILURE", r"(?:lost|no|without) quorum|quorum (?:lost|not )")
add("db", 1, "Controller database problem",
    "The controller database or its replication between nodes failed.",
    ["Cluster state: a node stuck in Starting", "Disk space and latency on the controller nodes"],
    "CONTROLLER_NODE_DB_REPLICATION_FAILED POSTGRES_REPLICATION_FAILED CONTROLLER_DB_ERROR POSTGRES_MAX_CONN_LIMIT_BREACHED "
    "METRICS_DB_QUEUE_FULL METRICS_DBSYNC_FAILURE",
    r"could not connect to the primary server|replication terminated|too many (?:clients|connections)|database system is (?:shut down|in recovery)")
add("placement", 2, "VS could not be placed on a Service Engine",
    "The controller had no SE to put the VS on, or could not create or connect one.",
    ["SE group: Max Number of Service Engines against the scale per VS and the number of VSes",
     "Free IPs in the management and data networks, and host resources", "vCenter or NSX errors at the same time"],
    "VS_INITIAL_PLACEMENT_FAILED VS_AWAITING_SE VS_SCALEOUT_FAILED VS_SCALEOUT_ERR VS_MIGRATE_FAILED VS_MIGRATE_SCALEOUT_ERROR "
    "VS_SWITCHOVER_FAIL VS_SE_IP_FAIL VS_SE_BOOTUP_FAIL CREATE_SE_FAIL CREATE_SE_TIMEOUT NO_HOST_AVAIL VIP_SCALEOUT_FAILED "
    "SE_SCALEOUT_READY_TIMEDOUT SE_READY_ON_CREATE_TIMEDOUT MODIFY_NW_FAIL CC_ATTACH_IP_FAILURE VS_SE_HA_COMPROMISED",
    r"SYSERR_RM_\w+|SE reached max|Reached configured maximum limit|no suitable (?:host|service engine)")
add("rpc", 2, "Configuration did not reach the Service Engine",
    "The controller could not deliver a VS update to the SE, so the SE may still run the old configuration.",
    ["Connection between the SE and the controller at this time", "Whether the VS shows the expected configuration on the SE"],
    "VS_RPC_TO_SE_FAILED_EVENT VS_RPC_TO_RESMGR_FAILED_EVENT VS_RPC_FAILED_EVENT VS_FSM_UNEXPECTED_EVENT "
    "VS_CONFIG_SE_DATASTORE_DOWNLOAD_FAILED SE_CONFIG_SE_DATASTORE_DOWNLOAD_FAILED")
add("vsdown", 2, "Virtual service or VIP down",
    "The VS or its VIP was reported down.",
    ["The cause just before it in the order of events: pool down, SE down or a configuration change"],
    "VS_DOWN VIP_DOWN VS_FAULT SE_EV_VS_DOWN")
add("serverdown", 2, "Backend servers marked down by the health monitor",
    "The SE stopped sending traffic to these servers because the health monitor failed.",
    ["{hm}", "Whether the server was failing for every SE or for one only: one only points to the network or a firewall rule"],
    "SERVER_DOWN POOL_DOWN SE_EV_SERVER_DOWN SE_EV_POOL_DOWN SE_HM_EVENT_SHM_DOWN SERVER_DOWN_HA_COMPROMISED SE_CLF_SERVER_DOWN SE_CLF_POOL_DOWN")
add("cloud", 2, "vCenter, NSX or cloud connector problem",
    "Avi could not reach or log in to the infrastructure manager. Existing VSes keep running; creating and moving SEs fails.",
    ["Service account password and role in vCenter / NSX", "Reachability from every controller node on port 443"],
    "VCENTER_ADDRESS_ERROR VCENTER_BAD_CREDENTIALS VCENTER_CONNECTIVITY_FAIL VINFRA_DISC_FAILURE VCENTER_ACCESS_SLOW NSXT_ACCESS_FAIL "
    "NSXT_IMAGE_UPLOAD_FAILURE NSXT_DFW_GROUP_UPDATE_FAILURE CC_VNIC_ADDITION_FAILURE",
    r"Cannot complete login|InvalidLogin|incorrect user name or password|Image object not found")
add("cert", 2, "Certificate expired, revoked or not accepted",
    "A certificate was not valid at this time.",
    ["Which certificate: VS, pool, controller or LDAP", "Whether it is still attached to a VS or pool"],
    "SSL_CERT_EXPIRED SSL_CERT_REVOKED SSL_CERT_RENEW_FAILED", r"certificate has expired|certificate verify failed|CERT_HAS_EXPIRED")
add("dos", 2, "Attack or traffic flood detected",
    "The SE recognised a flood or attack pattern.",
    ["Client IPs in the VS Security tab at this time", "Whether a scan or load test was running"], "SYN_ATTACK DOS_ATTACK SE_DOS_ATTACK")
add("upgrade", 2, "Upgrade or patch did not finish",
    "An upgrade, rollback or file copy was aborted or suspended.",
    ["Upgrade status page for the failed step", "Free disk space on the node or SE"],
    "SYSTEM_UPGRADE_ABORTED SYSTEM_ROLLBACK_ABORTED UPGRADE_SE_SUSPENDED UPGRADE_SE_GROUP_SUSPENDED UPGRADE_CONTROLLER_ABORTED "
    "UPGRADE_FILECOPY_FAILED UPGRADE_SE_VS_DISRUPTED SE_VERSION_CHECK_FAILED", r"Unable to complete task \w+")
add("time", 2, "Clock changed or NTP failed",
    "The clock jumped or is not synchronised. Timers, heartbeats, certificates and log order depend on it.",
    ["NTP servers reachable from this machine", "Host time and VMware Tools time sync"],
    "SE_DISCONTINUOUS_TIME_CHANGE CONTROLLER_DISCONTINUOUS_TIME_CHANGE SE_NTP_SYNCHRONIZATION_FAILED")
add("license", 2, "License limit or expiry", "A license limit was reached or a license expired.",
    ["Licensing page: used and available Service Units"],
    "LICENSE_EXPIRED LICENSE_LIMIT_SERVERS LICENSE_LIMIT_SE_VCPUS LICENSE_LIMIT_THROUGHPUT LICENSE_LIMIT_VS LICENSE_LIMIT_SE_SERVICE_CORES "
    "LICENSE_SUPERVISOR_GROUP_FREE_LICENSE_CAPACITY_EXHAUSTED")
add("auth", 3, "Processes could not authenticate to each other",
    "An internal connection was refused as not authenticated, for example between cluster nodes.",
    ["Clock difference between the nodes", "Whether a node was replaced or its certificates changed"],
    "", r"StatusCode\.UNAUTHENTICATED|rpc error: code = Unauthenticated")
add("grpc", 3, "Connections between SE and controller dropped or refused",
    "Internal connections failed. A few are normal during restarts; a steady stream means the other side is not reachable.",
    ["Management path between the SE and every controller node (TCP 22 and 8443)", "Whether it lines up in time with a restart or leader change"],
    "SE_REDIS_CONNECTION_DOWN SE_OBJSYNC_PEER_DOWN",
    r"upstream connect error|StatusCode\.UNAVAILABLE|code = Unavailable|failed to connect to all addresses|connection termination")
add("network", 3, "Network destination not reachable",
    "A process had no route to a destination or could not resolve its name.",
    ["Routes and default gateway on this machine", "DNS servers"],
    "DNS_QUERY_ERROR", r"no route to host|network is unreachable|host is unreachable|name or service not known|temporary failure in name resolution")
add("cleanup", 3, "Controller deleting logs to free disk space",
    "Log storage passed its limit, so older logs are being removed.",
    ["Virtual services with Non-significant Logs or Log All Headers left on"], "LOG_FREQUENT_DISK_CLEANUP")
add("expire", 3, "Certificate close to expiry", "Avi warned that a certificate is about to expire.",
    ["Renew and attach the new version before the date"], "SSL_CERT_EXPIRE LICENSE_EXPIRY")
add("move", 4, "VS moved or scaled", "A VS changed Service Engine.", [],
    "VS_SWITCHOVER VS_MIGRATE_STARTED VS_MIGRATE_COMPLETE VS_SCALEOUT_COMPLETE VS_SCALEIN_COMPLETE VS_REMOVED_SE VS_ADD_SE VIP_SCALEOUT VIP_SCALEIN")
add("config", 4, "Configuration changed", "Someone or something changed the configuration.", [], "CONFIG_CREATE CONFIG_UPDATE CONFIG_DELETE")
add("upgradeinfo", 4, "Upgrade activity", "An upgrade step started or finished.", [],
    "SYSTEM_UPGRADE_STARTED SYSTEM_UPGRADE_COMPLETE UPGRADE_SE_START UPGRADE_SE_DONE UPGRADE_CONTROLLER_STARTED UPGRADE_CONTROLLER_COMPLETE")
add("recover", 4, "Recovered", "The object came back.", [],
    "SE_UP VS_UP VIP_UP POOL_UP SERVER_UP SE_EV_SERVER_UP SE_EV_POOL_UP SE_EV_VS_UP SE_HM_EVENT_SHM_UP SE_DP_HB_RECOVERED "
    "SE_GATEWAY_HEARTBEAT_SUCCESS SE_VNIC_UP_EVENT CONTROLLER_NODE_JOINED CONTROLLER_NODE_STARTED CONTROLLER_SERVICE_RESTORED "
    "VCENTER_CONNECTIVITY_SUCCESS CREATED_SE")

EVENT = dict((e, k) for k, v in F.items() for e in v["events"])
RX = [(k, re.compile(v["rx"], re.I)) for k, v in F.items() if v["rx"]]
CONFIG_NOISE = re.compile(r"alertconfig|alert_rule|event_match|sys_event_filter", re.I)
GOOD_WORDS = re.compile(r"recover|success|restored|heartbeat_(?:interval|timeout)\b|misses? *[:=] *0\b", re.I)

# what the health monitor's failure code means (Avi: Reasons Servers Marked Down)
HM = {
    "ARP_UNRESOLVED": "the SE got no ARP answer for the server or its next hop: server off, wrong VLAN / segment, or wrong IP",
    "CONNECTION_REFUSED": "the server refused the connection: nothing is listening on the monitored port",
    "CONNECTION_TIMEOUT": "no answer to the connection: server down, or a firewall / DFW rule drops the SE's traffic",
    "CONNECTION_RESET": "the server or a device in between reset the health check connection",
    "RESPONSE_CODE_MISMATCH": "the server answered with a response code the monitor does not accept",
    "PAYLOAD_CONTENT_MISMATCH": "the answer does not contain the text the monitor expects, often because of a redirect",
    "PAYLOAD_TIMEOUT": "the server connected but did not finish its answer within the receive timeout",
    "NO_RESPONSE": "the server did not answer the health check in time",
    "SERVER_UNREACHABLE": "no route or path from the SE to the server",
    "HOST_ERROR": "the server's host was reported unreachable",
    "PORT_UNREACHABLE": "the server answered that the UDP port is closed",
    "SSL_ERROR": "the TLS handshake of the health check failed: TLS version, cipher or SNI",
    "SSL_CERT_ERROR": "the server certificate was not accepted by the health check",
    "NO_RESOURCES": "the SE itself was short of memory or sockets for the health check, so look at the SE and not at the server",
    "SCRIPT_ERROR": "the external health monitor script failed",
    "SERVER_DISABLED": "the server was disabled by configuration",
}

# (pattern, where it must appear, title, article, note). Shown as possible matches only.
KNOWN = [
    (r"bio_write_intern|boost::asio::ssl::detail::engine::put_input", "se_log_agent crash while streaming logs over TLS", "428277",
     "Article lists 30.2.1 to 30.2.6 as affected, fixed in 30.2.7 and 31.2.2."),
    (r"Core was generated by [`'][^'\n]*se_log_agent", "se_log_agent crash restarts the SE", "396717",
     "Article lists fixes in 22.1.7-2p5, 30.2.2-2p3, 30.2.3 and 31.1.1-2p1."),
    (r"lj_debug_(?:frame|shortname|getinfo|line)", "se_dp crash with avi.pool.select() in a DataScript during a VS update", "396425",
     "Article lists 22.1.1 to 22.1.4 builds as affected, fixed in 22.1.5-2p6, 22.1.7, 30.2.1-2p1, 30.2.2 and 31.1.1."),
    (r"\btcp_output_full\b", "se_dp crash on large DNS over TCP answers when packets are lost", "394861",
     "Article lists 22.1.x, 30.1.x, 30.2.1 to 30.2.3 and 31.1.1 as affected, fixed in 30.2.4, 31.1.2 and 31.2.1."),
    (r"ipstk_dns_tcp_read_client_so", "se_agent memory leak after DoS detection", "413358", "Article says it is fixed in the latest 22.1.x and 30.2.x."),
    (r"se_ag_vserver_read_se_list_pre", "se_agent hung with a shared pool or pool group during an SE switchover", "422548",
     "Article lists 31.1.1."),
    (r"SE Agent hung for more than", "SE agent hung, traffic fails while the VS looks healthy", "433735",
     "Also see article 422548 if it follows an SE failover with a shared pool."),
    (r"SYSERR_RM_MAX_SE_IN_GRP", "VS needs more SEs than the SE group allows", "426548",
     "Raise Max Number of Service Engines, or scale in VSes that still ask for the old number."),
    (r"SE reached max\W*\d*\W*consumers", "SE reached its maximum number of VSes", "413263", "Check Virtual Services per SE in the SE group."),
    (r"(?:OPER_PARTITIONED|PARTITIONED state)", "SE stuck partitioned after a heartbeat failure (gRPC / Envoy)", "405354",
     "Applies when the SE is running but cannot register again."),
    (r"failed to get clustify info[^\n]*|clustify[^\n]{0,200}UNAUTHENTICATED", "Controller follower node stuck in Starting", "425095", ""),
    (r"Unable to complete task migrate_config", "Controller upgrade stops at migrate_config", "405416", "The article is about OpenStack clouds."),
    (r"Image object not found", "SE creation fails because the SE image is missing", "384310", ""),
    (r"LOG_FREQUENT_DISK_CLEANUP", "Controller log disk above its limit", "406820", ""),
    (r"CONN_DROP_NO_CONN_MEM|CONN_THROTTLED_MEMFAIL_FLOW_TBL|CONN_DROP_NO_PKT_BUFF", "SE memory used up by vmtoolsd", "312807",
     "One possible reason on 22.1.x. Check vmtoolsd memory on the SE first."),
]
KNOWN = [(re.compile(a), b, c, d) for a, b, c, d in KNOWN]

# Plain text looked for in whole blocks of a file, so that only lines holding one of these are parsed in full
WORDS = [w.encode() for w in (
    "segfault|sigsegv|sigabrt|sigbus|segmentation fault|core dumped|terminated with signal|check fail|out of memory|oom-killer|oom_reaper|"
    "killed process|no space left|i/o error|blk_update_request|read-only|ext4-fs error|soft lockup|blocked for more|rcu_|hrtimer: int|clocksource|"
    "agent hung|heartbeat|heart beat|heart-beat| hb |[hb|partitioned|linux version|link is |tx hang|unit hang|netdev watchdog|carrier lost|"
    "duplicate ip|duplicate address|admission control|mbuf|quorum|primary server|replication terminated|too many c|database system is|syserr_rm|"
    "reached max|reached configured|no suitable|complete login|invalidlogin|incorrect user name|image object not|certificate has|"
    "certificate verify|cert_has_expired|unable to complete task|unauthenticated|upstream connect|unavailable|all addresses|connection termination|"
    "route to host|is unreachable|service not known|name resolution|clustify|bio_write|put_input|core was generated|lj_debug|tcp_output_full|"
    "ipstk_dns|se_ag_vserver").split("|")]
DIGITS = re.compile(rb"[0-9]+")
TOKEN = re.compile(rb"[A-Z]{2,}[A-Z0-9]*_[A-Z0-9_]{2,}")
EVENT_RX = re.compile(r"(?<![A-Z0-9_])(?:%s)(?![A-Z0-9_])" % "|".join(sorted(EVENT, key=len, reverse=True)))
EVENT_B = frozenset(x.encode() for x in EVENT)
BLOCK = 1 << 22
STAMPY = re.compile(rb"^\W{0,4}(?:[A-Z]\d{3,8} |\d{4}[-/]\d\d|[A-Z][a-z]{2} [ \d]\d \d\d:|C\d+ \d\d:)")
LEVEL = re.compile(rb"^(?:.{0,70}?\b(?:ERROR|CRITICAL|FATAL|PANIC|SEVERE)\b|\S+\s+[EF]\s+\d)")

SECRET = [
    (re.compile(r"(?i)((?:password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|session_?id|csrf\w*|private_key|credential)\w*"
                r"[\"']?\s*[:=]\s*(?:(?:basic|bearer|token)\s+)?)(\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"), r"\1***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    (re.compile(r"-----BEGIN[^-]*-----.*"), "*** key or certificate removed ***"),
    (re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}"), "***"),
]


def mask(s):
    s = re.sub(r"\x1b\[[0-9;]*m|\^\[\[[0-9;]*m", "", s)
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", s)
    for rx, to in SECRET:
        s = rx.sub(to, s)
    return s.strip()


# ================================================================ time stamps
MON = dict((m, i + 1) for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()))
T_GLOG = re.compile(r"^\W{0,3}([IWEFD])(\d{4})?(\d\d)(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?")
T_ISO = re.compile(r"(\d{4})[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))?\s?(Z|UTC|GMT|[+-]\d\d:?\d\d)?")
T_SYS = re.compile(r"^\W{0,3}([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?")
T_TRACE = re.compile(r"^C\d+ (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?")
CREATED = re.compile(rb"Log file created at: (\d{4})[/-](\d\d)[/-](\d\d)")


class Clock(object):
    """Turns the time stamps of one file into full times."""

    def __init__(self, mtime, tz):
        self.tz = tz
        self.ref = datetime.datetime.fromtimestamp(mtime, UTC).astimezone(tz) if mtime and mtime > 1e9 else None
        self.created = None
        self.last = None

    def mk(self, y, mo, d, hh, mi, ss, us, zone=None):
        try:
            return datetime.datetime(y, mo, d, hh, mi, min(ss, 59), int((us or "0").ljust(6, "0")[:6]), zone or self.tz)
        except ValueError:
            return None

    def year(self, mo, d):
        """A log without a year: the newest year that does not put the line after the file's last change."""
        ref = self.ref or self.last
        if self.created and not self.ref:
            return self.created.year + (1 if mo < self.created.month else 0)
        if ref is None:
            ref = datetime.datetime.now(self.tz)
        return ref.year - (1 if (mo, d) > ((ref + datetime.timedelta(days=2)).month, (ref + datetime.timedelta(days=2)).day)
                           and (ref + datetime.timedelta(days=2)).year == ref.year else 0)

    def read(self, s):
        m = T_GLOG.match(s)
        if m:
            mo, d = int(m.group(3)), int(m.group(4))
            t = self.mk(int(m.group(2)) if m.group(2) else self.year(mo, d), mo, d, int(m.group(5)), int(m.group(6)), int(m.group(7)), m.group(8))
        else:
            m = T_ISO.search(s[:120])
            if m:
                zone = vl.parse_zone(m.group(8)) if m.group(8) else None
                t = self.mk(*[int(x) for x in m.groups()[:6]], us=m.group(7), zone=zone)
            else:
                m = T_SYS.match(s)
                if m and m.group(1) in MON:
                    mo, d = MON[m.group(1)], int(m.group(2))
                    t = self.mk(self.year(mo, d), mo, d, int(m.group(3)), int(m.group(4)), int(m.group(5)), m.group(6))
                else:
                    m = T_TRACE.match(s)
                    base = self.last or self.ref
                    if not m or base is None:
                        return None
                    t = self.mk(base.year, base.month, base.day, int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4))
                    if t and self.last is None and t > base + datetime.timedelta(minutes=5):
                        t -= datetime.timedelta(days=1)        # time only, file last changed earlier that day
                    elif t and self.last is not None and t < self.last - datetime.timedelta(hours=12):
                        t += datetime.timedelta(days=1)
        if t is not None:
            self.last = t
        return t


# =================================================================== collected
class Hit(object):
    __slots__ = ("t", "key", "obj", "text", "file", "src", "event", "near", "extra", "host")


class Bag(object):
    def __init__(self, args):
        self.args = args
        self.hits, self.dropped, self.seen = [], 0, set()
        self.files, self.skipped = [], Counter()
        self.objects = OrderedDict()
        self.errors, self.errseen = {}, set()
        self.known = OrderedDict()
        self.disks, self.mem, self.nics, self.versions = OrderedDict(), OrderedDict(), OrderedDict(), Counter()
        self.cores, self.notes = [], []
        self.total = self.lines = 0
        self.stop = self.cut = False
        self.src = ""
        self.hosts = Counter()
        self.components = {}
        self.focus_dropped = 0

    def note(self, s):
        if s not in self.notes:
            self.notes.append(s)

    def hit(self, key, t, text, name, obj="", event="", near=False, extra=None, dedupe=None):
        text = mask(text)[:420]
        if key == "crash":
            obj = re.sub(r"^(se_dp)\d+$", r"\1", obj)
        k = hash(dedupe or (key, str(t), obj, text))
        if k in self.seen:                       # glog copies each line into the files of the lower levels too
            return
        self.seen.add(k)
        if self.args.name and F[key]["tier"] in (2, 4) and self.args.name.lower() not in (obj + " " + text).lower():
            self.focus_dropped += 1
            return
        if len(self.hits) >= MAX_HITS:
            self.dropped += 1
            return
        h = Hit()
        h.t, h.key, h.obj, h.text, h.file, h.src, h.event, h.near, h.extra = t, key, obj, text, name, self.src, event, near, extra or {}
        h.host = host_of(name)
        self.hits.append(h)


def short(name):
    """Path inside the bundle without the outer archive names."""
    return name.split("!")[-1].lstrip("./") or name


def host_of(name):
    for part in re.split(r"[/!]", name):
        m = re.search(r"(?i)(?:node[-_]?\d[\w.-]*|[\w.-]*-se-[a-z0-9]{4,}|controller[-_]?\d?[\w.-]*|\d{1,3}(?:[._-]\d{1,3}){3})", part)
        if m and not re.search(r"\.(?:INFO|log|gz|json|txt)$", part):
            return m.group(0)[:60]
    return ""


def component(name):
    b = os.path.basename(short(name))
    b = re.sub(r"(?i)\.(gz|xz|bz2|\d+|log|txt|INFO|WARNING|ERROR|FATAL)(?=\.|$)", "", b)
    return re.sub(r"[._-]?\d{6,}.*$", "", b)[:40] or b[:40]


# =================================================================== reading
class Limited(io.RawIOBase):
    """Counts what is unpacked, so a tiny archive cannot expand without end."""

    def __init__(self, raw, bag):
        io.RawIOBase.__init__(self)
        self.raw_, self.bag = raw, bag

    def readable(self):
        return True

    def readinto(self, b):
        try:
            d = self.raw_.read(min(len(b), 65536))
        except BROKEN:
            self.bag.cut = True
            d = b""
        n = len(d)
        b[:n] = d
        self.bag.total += n
        if self.bag.total > MAX_TOTAL:
            self.bag.stop = True
            return 0
        return n


class Gunzip(io.RawIOBase):
    """gzip reader that hands over everything before the point where a file is cut off."""

    def __init__(self, src, bag):
        io.RawIOBase.__init__(self)
        self.src, self.bag, self.d, self.buf, self.end = src, bag, zlib.decompressobj(31), b"", False

    def readable(self):
        return True

    def readinto(self, b):
        while not self.buf and not self.end:
            try:
                if self.d.eof:
                    data = self.d.unused_data or self.src.read(65536)
                    if data[:2] != b"\x1f\x8b":          # end, or padding after the last member
                        self.end = True
                        break
                    self.d = zlib.decompressobj(31)
                else:
                    data = self.d.unconsumed_tail or self.src.read(65536)
                    if not data:
                        self.bag.cut = self.end = True
                        break
                self.buf = self.d.decompress(data, 1 << 20)
            except zlib.error:
                self.bag.cut = self.end = True
        k = min(len(b), len(self.buf))
        b[:k], self.buf = self.buf[:k], self.buf[k:]
        return k


BROKEN = (EOFError, OSError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile, ValueError, RuntimeError)


def walk(name, raw, size, mtime, bag, depth=0):
    """Read one file or archive from a stream."""
    if bag.stop:
        return
    f = io.BufferedReader(Limited(raw, bag), 1 << 18)
    head = f.peek(600)[:600]
    base = os.path.basename(short(name))
    if not head:
        bag.skipped["empty"] += 1
        return
    if depth < MAX_DEPTH:
        opener = Gunzip if head[:2] == b"\x1f\x8b" else bz2.BZ2File if head[:3] == b"BZh" and len(head) > 10 else \
            lzma.LZMAFile if head[:6] == b"\xfd7zXZ\x00" else None
        if opener:
            inner = re.sub(r"(?i)\.(gz|xz|bz2)$", "", re.sub(r"(?i)\.tgz$", ".tar", name))
            with (Gunzip(f, bag) if opener is Gunzip else opener(f)) as g:
                return walk(inner, g, None, mtime, bag, depth + 1)
        if head[257:262] == b"ustar":
            with tarfile.open(fileobj=f, mode="r|", ignore_zeros=True) as tar:
                for m in tar:
                    if bag.stop:
                        return
                    if m.isfile():
                        try:
                            walk(name + "!" + m.name, tar.extractfile(m), m.size, m.mtime, bag, depth + 1)
                        except BROKEN as x:
                            bag.note("%s could not be read to the end (%s)." % (short(name + "!" + m.name), str(x)[:80] or "damaged"))
            return
        if head[:4] == b"PK\x03\x04":
            with tempfile.TemporaryFile() as tmp:
                while True:
                    b = f.read(1 << 20)
                    if not b:
                        break
                    tmp.write(b)
                with zipfile.ZipFile(tmp) as z:
                    for i in z.infolist():
                        if not i.filename.endswith("/"):
                            with z.open(i) as g:
                                walk(name + "!" + i.filename, g, i.file_size, datetime.datetime(*i.date_time, tzinfo=UTC).timestamp(), bag, depth + 1)
            return
    if re.search(r"(?i)(^|[._-])core([._-]|$)|\.core\b|\.dmp$", base) and (b"\x7fELF" == head[:4] or b"\0" in head):
        bag.cores.append((short(name), size, mtime))
        t = datetime.datetime.fromtimestamp(mtime, UTC) if mtime and mtime > 1e9 else None
        proc = re.sub(r"(?i)^core[._-]?|[._-]?core$", "", base)
        m = re.search(r"se_dp\w*|se_agent|se_log_agent|[a-z]+_mgr|[a-z_]{4,}", proc)
        bag.hit("crash", t, "Core file %s (time of the file)" % short(name), name, obj=m.group(0) if m else "", dedupe=("core", short(name)))
        drain(f)
        return
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        bag.skipped["packet capture (use the Packet captures tab)"] += 1
        return
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        f = io.BufferedReader(io.BytesIO(f.read(MAX_JSON).decode("utf-16", "replace").encode()))
        head = f.peek(600)[:600]
    if b"\0" in head or sum(1 for c in head if c > 126 or c < 9) > 0.3 * len(head):
        bag.skipped["binary"] += 1
        return
    read_text(name, f, head, size, mtime, bag)


def drain(f):
    while f.read(1 << 20):
        pass


def read_text(name, f, head, size, mtime, bag):
    top = head.split(b"\n", 1)[0].lower()
    if b"report_timestamp" in top and b"client_ip" in top and top.count(b",") > 5:
        bag.skipped["VS export log (use the VS export logs field)"] += 1
        return
    info = {"file": name, "src": bag.src, "lines": 0, "first": None, "last": None, "errors": 0, "hits": 0}
    bag.files.append(info)
    before = len(bag.hits)
    s = head.lstrip()
    if s[:1] in (b"{", b"[") and not re.match(rb"^\[\d{4}-|^\[ *\d+\.\d+\]|^\[[A-Z]", s):
        data = f.read(MAX_JSON + 1)
        if len(data) <= MAX_JSON:
            doc = None
            try:
                doc = json.loads(data.decode("utf-8", "replace"))
            except ValueError:
                pass
            except RecursionError:
                pass
            if doc is not None:
                info["lines"] = data.count(b"\n") + 1
                bag.lines += info["lines"]
                json_walk(doc, name, bag)
                finish_info(info, bag, before)
                return
        f = io.BufferedReader(Chain(data, f), 1 << 18)
    Text(name, mtime, bag, info).run(f)
    finish_info(info, bag, before)


def finish_info(info, bag, before):
    info["hits"] = len(bag.hits) - before
    ts = [h.t for h in bag.hits[before:] if h.t and not h.near]
    if ts and info["first"] is None:
        info["first"], info["last"] = min(ts), max(ts)


class Chain(io.RawIOBase):
    def __init__(self, a, b):
        io.RawIOBase.__init__(self)
        self.a, self.b = io.BytesIO(a), b

    def readable(self):
        return True

    def readinto(self, buf):
        d = self.a.read(len(buf)) or self.b.read(len(buf))
        buf[:len(d)] = d
        return len(d)


OBJ = [re.compile(p) for p in (
    r"\[vs-name:([^\]]+?)(?::\d+)?\]", r"(?i)\bobj_name[\"']?\s*[:=]\s*[\"']?([^\"',}\s]+)", r"(?i)\bvirtual ?service '([^']+)'",
    r"(?i)\b(?:se|vs|pool|server|vip)[_ -]?name[\"']?\s*[:=\[]\s*[\"']?([\w.:-]+)", r"(?i)\bService Engine ([\w.-]*-se-\w+|[\w.-]*\d[\w.-]*)",
    r"\b([\w.-]*-se-[a-z0-9]{4,})\b")]
NORM = [(re.compile(p), r) for p, r in (
    (r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{13,}\b", "<uuid>"), (r"0x[0-9a-fA-F]+", "<hex>"), (r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "<ip>"),
    (r"\b[0-9a-fA-F]{16,}\b", "<hex>"), (r"\d+(?:\.\d+)?", "#"))]


class Text(object):
    """Line logs, command output and CLI tables."""

    def __init__(self, name, mtime, bag, info):
        self.name, self.bag, self.info = name, bag, info
        self.clock = Clock(mtime, bag.args.log_tz)
        self.prev = b""                 # newest line that starts with a time
        self.ev = None                  # event record being read from key / value output
        self.table = None
        self.stack = []
        self.cmd = ""
        self.core_proc = ""
        self.comp, self.quick = component(name), {}

    def run(self, f):
        n, bag, info = 0, self.bag, self.info
        first = last = None
        rest = b""
        while True:
            data = f.read(BLOCK)
            if not data and not rest:
                break
            if data:
                cut = data.rfind(b"\n")
                if cut < 0 and len(rest) < 8 * BLOCK:
                    rest += data
                    continue
                block, rest = rest + data[:cut + 1], data[cut + 1:]
            else:
                block, rest = rest, b""
            hot = self.hot(block)
            off = 0
            for line in block.splitlines(True) if b"\r" not in block else block.replace(b"\r", b" ").splitlines(True):
                start, off = off, off + len(line)
                n += 1
                if len(line) > MAX_LINE:
                    line = line[:MAX_LINE]
                stampy = STAMPY.match(line)
                if stampy:
                    if first is None:
                        first = line
                    last = line
                if start in hot:
                    self.interesting(line, stampy)
                if stampy:
                    self.prev = line
                    c = line[:1]
                    if c in b"EF" if c.isalpha() and line[1:5].isdigit() else LEVEL.match(line):
                        info["errors"] += 1
                        self.count_error(line)
                else:
                    c = line[:1]
                    if c in b"|+":
                        self.cli(line)
                    elif b"%" in line or b":" in line or b"X packets" in line or b" dropped" in line or c in b"$#>":
                        self.plain(line)
        self.close_event()
        info["lines"] = n
        bag.lines += n
        if first is not None:
            c = Clock(0, bag.args.log_tz)
            c.ref, c.created = self.clock.ref, self.clock.created
            info["first"] = c.read(text_of(first))
            info["last"] = c.read(text_of(last))

    @staticmethod
    def hot(block):
        """Start positions of the lines worth reading in full."""
        out, low = set(), block.lower()
        for word in WORDS:
            i = low.find(word)
            while i >= 0:
                out.add(low.rfind(b"\n", 0, i) + 1)
                e = low.find(b"\n", i)
                i = low.find(word, e) if e >= 0 else -1
        for m in TOKEN.finditer(block):
            if m.group(0) in EVENT_B:
                out.add(block.rfind(b"\n", 0, m.start()) + 1)
        return out

    def when(self, line, stampy):
        """(time, is it only the time of a line nearby)"""
        t = self.clock.read(text_of(line))
        if t is not None:
            return t, False
        if self.prev:
            t = self.clock.read(text_of(self.prev))
            if t is not None:
                return t, True
        return None, True

    def interesting(self, line, stampy):
        s = text_of(line).rstrip()
        bag = self.bag
        if CONFIG_NOISE.search(s):
            return
        for rx, title, kb, note in KNOWN:
            m = rx.search(s)
            if m:
                t, _ = self.when(line, stampy)
                k = bag.known.setdefault(kb, {"title": title, "note": note, "n": 0, "first": t, "last": t, "file": self.name, "text": mask(s)[:300]})
                k["n"] += 1
                k["last"] = t or k["last"]
        m = re.search(r"Core was generated by [`']([^\s']+)", s)
        if m:
            self.core_proc = os.path.basename(m.group(1))
        ev = EVENT_RX.search(s)
        if ev and not s.startswith("|") and not re.match(r"^\s*\"?event_id", s):
            e = ev.group(0)
            if stampy or T_ISO.search(s[:120]):
                t, near = self.when(line, stampy)
                bag.hit(EVENT[e], t, s, self.name, obj=find_obj(s), event=e, near=near, extra=hm_of(s), dedupe=(e, str(t), s[-200:]))
                return
        if re.match(r"^\W*\"?event_id", s):
            return
        good = GOOD_WORDS.search(s)
        for key, rx in RX:
            if not rx.search(s):
                continue
            if good and key in ("heartbeat", "sedown", "cluster", "db", "nic", "network", "grpc"):
                continue
            if key == "crash" and re.search(r"(?i)handler|ignoring|sigaction|catch", s):
                continue
            t, near = self.when(line, stampy)
            obj = find_obj(s)
            if key == "crash":
                mm = re.search(r"([\w-]+)\[\d+\]: segfault", s)
                obj = mm.group(1) if mm else self.core_proc or obj
            if key == "oom":
                mm = re.search(r"(?i)killed process \d+,? \(?([\w./-]+)", s)
                obj = mm.group(1) if mm else obj
            if key == "reboot":
                obj = obj or host_of(self.name)
            bag.hit(key, t, s, self.name, obj=obj, near=near, dedupe=(key, s) if stampy else None)
            return

    def count_error(self, line):
        h = hash(line)
        if h in self.bag.errseen:                    # same line in .INFO, .WARNING and .ERROR
            return
        if len(self.bag.errseen) < 3000000:
            self.bag.errseen.add(h)
        quick = (self.comp, DIGITS.sub(b"", line[:150]))
        e = self.quick.get(quick)
        if e is not None:
            e["n"] += 1
            e["tail"][id(self)] = (self.clock, line)
            return
        s = text_of(line)
        body = re.sub(r"^\W{0,3}(?:[A-Z]\d{4,8} [\d:.]+ +\d+ |\[?[\d/-]+[T ][\d:.,]+Z?\]?\s*|[A-Z][a-z]{2} +\d+ [\d:.]+ )", "", s).strip()
        body = mask(body)[:260]
        k = body
        for rx, r in NORM:
            k = rx.sub(r, k)
        k = k[:170]
        key = (self.comp, k)
        e = self.bag.errors.get(key)
        if e is None:
            if len(self.bag.errors) > 60000:
                return
            e = self.bag.errors[key] = {"n": 0, "text": body, "file": self.name, "tfirst": None, "tail": {}}
        if len(self.quick) < 200000:
            self.quick[quick] = e
        e["n"] += 1
        t = self.clock.read(s)
        if t is not None:
            e["tfirst"] = min(t, e["tfirst"] or t)
        e["tail"][id(self)] = (self.clock, line)

    # ---- command output
    def plain(self, line):
        s = text_of(line).rstrip("\r\n")
        m = CREATED.search(line)
        if m:
            self.clock.created = datetime.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=self.clock.tz)
            return
        m = re.match(r"^(?:\[?[\w.@:~ -]*\]?:?\s*[$#>]+|={2,}|-{3,}|Command:|Executing:?)\s*(.{3,120}?)\s*=*-*$", s)
        if m:
            self.cmd = m.group(1)
        m = re.match(r"^(\S+)\s+([\d.]+[KMGTP]?i?)\s+([\d.]+[KMGTP]?i?)\s+([\d.]+[KMGTP]?i?)\s+(\d{1,3})%\s+(/\S*)\s*$", s)
        if m and not re.match(r"^(?:/dev/loop|squashfs|overlay|shm|tmpfs|udev|devtmpfs)", m.group(1)):
            self.bag.disks[(self.bag.src, host_of(self.name), m.group(6))] = (int(m.group(5)), m.group(2), m.group(4), self.name)
            return
        m = re.match(r"^Mem:\s+(\d+[KMGT]?i?)\s+(\d+[KMGT]?i?)\s+(\d+[KMGT]?i?)\s+(\d+[KMGT]?i?)\s+(\d+[KMGT]?i?)\s+(\d+[KMGT]?i?)", s)
        if m:
            tot, avail = num(m.group(1)), num(m.group(6))
            if tot:
                self.bag.mem[(self.bag.src, host_of(self.name))] = (100.0 * (tot - avail) / tot, m.group(1), m.group(6), self.name)
            return
        m = re.match(r"^(?:\d+: )?([\w.@-]+?)(?:@\w+)?: (?:flags=|<)", s)
        if m:
            self.nic = m.group(1)
            self.rx = None
            return
        m = re.match(r"^\s+([RT]X) packets[: ]+(\d+)", s)
        if m:
            self.rx = (m.group(1), int(m.group(2)))
            return
        m = re.match(r"^\s+([RT]X) errors[: ]+(\d+)\s+dropped[: ]+(\d+)\s+overruns?[: ]+(\d+)", s)
        if m and getattr(self, "nic", "") and getattr(self, "rx", None):
            self.bag.nics[(self.bag.src, host_of(self.name), self.nic, m.group(1))] = (
                self.rx[1], int(m.group(2)), int(m.group(3)), int(m.group(4)), self.name)
            return
        m = re.match(r"^\W*\"?(?:tag|version|product_version|sw_version|image_version)\"?\s*[:=|]\s*\"?(\d\d\.\d\.\d+(?:[-.\w()]*)?)", s, re.I)
        if m:
            self.bag.versions[m.group(1)[:40]] += 1
            return
        m = re.match(r"^\s*\"?(\w+)\"?\s*:\s*\"?(.*?)\"?,?\s*$", s)
        if m:
            self.field(m.group(1), m.group(2))

    def field(self, k, v):
        """key: value output (protobuf text or pretty JSON that did not parse)"""
        if k == "event_id":
            self.close_event()
            if v in EVENT:
                self.ev = {"event_id": v}
        elif self.ev is not None and len(self.ev) < 60:
            self.ev.setdefault(k, v)

    def close_event(self):
        e, self.ev = self.ev, None
        if e and e.get("report_timestamp"):
            event_hit(e, self.name, self.bag)

    def cli(self, line):
        """Tables printed by the Avi shell."""
        s = text_of(line).rstrip()
        if s.startswith("+"):
            self.table_rows = getattr(self, "table_rows", 0)
            if self.table is None or self.table_rows:
                self.table = "head" if self.table is None else self.table
            return
        cells = [c for c in s.strip("|\r\n").split("|")]
        vals = [c.strip() for c in cells]
        if len(cells) == 2:
            k = cells[0].rstrip()
            ind = len(k) - len(k.lstrip()) - 1
            k = k.strip()
            v = vals[1]
            if k == "Field" and v == "Value":
                self.stack = []
                self.cols = None
                self.cur = {}
                self.close_event()
                return
            if k in ("event_id",):
                self.field(k, v)
                return
            if self.ev is not None:
                self.field(k, v)
            while self.stack and self.stack[-1][0] >= ind:
                self.stack.pop()
            k0 = re.sub(r"\[\d+\]$", "", k)
            if not v:
                self.stack.append((ind, k0, {}))
                return
            if k0 in ("name", "uuid", "hostname", "addr", "port", "ip"):
                (self.stack[-1][2] if self.stack else self.__dict__.setdefault("cur", {})).setdefault(k0, v)
            if k0 in ("version", "sw_version", "product_version") and re.match(r"\d\d\.\d", v):
                self.bag.versions[v[:40]] += 1
            if k0 == "state" and v.startswith("OPER_") and self.stack:
                self.pend = self.obj_of(v)
            elif k0 in ("reason", "reason_code_string", "reason_code") and getattr(self, "pend", None) and not v.isdigit():
                set_object(self.bag, self.pend[0], self.pend[1], self.pend[2], v, self.name)
            return
        if len(cells) > 2:
            low = [v.lower() for v in vals]
            if any(x in ("state", "oper state", "oper_state", "oper status", "status") for x in low) and "name" in low[0] + low[min(1, len(low) - 1)]:
                self.cols = low
                return
            cols = getattr(self, "cols", None)
            if cols and len(cols) == len(vals):
                r = dict(zip(cols, vals))
                st = next((r[x] for x in ("oper state", "oper_state", "oper status", "state", "status") if r.get(x)), "")
                if re.match(r"^OPER_\w+$|^(?:UP|DOWN)$", st):
                    st = st if st.startswith("OPER_") else "OPER_" + st
                    kind = kind_from(self.cmd + " " + short(self.name), r)
                    set_object(self.bag, kind, r.get("name") or vals[0], st, r.get("reason", ""), self.name)

    def obj_of(self, state):
        ids = {}
        for _, _, d in self.stack:
            ids.update(d)
        cur = dict(getattr(self, "cur", {}))
        nm = ids.get("name") or ids.get("hostname") or ""
        ip = ids.get("addr") or ids.get("ip") or ""
        path = " ".join(k for _, k, _ in self.stack)
        if ip and "server" in path.lower():
            kind, nm = "Server", "%s%s" % (ip, ":" + ids["port"] if ids.get("port") else "")
        else:
            nm = nm or cur.get("name") or cur.get("uuid") or os.path.basename(short(self.name))
            kind = kind_from(path + " " + (ids.get("uuid") or cur.get("uuid") or "") + " " + self.cmd + " " + short(self.name), {})
        set_object(self.bag, kind, nm, state, "", self.name)
        return kind, nm, state


def kind_from(s, row):
    s = s.lower()
    for rx, k in ((r"virtualservice|virtual service|\bvs\b|^vs[_ -]|[/_ -]vs[_ .-]", "Virtual service"), (r"poolgroup", "Pool group"), (r"\bpool|[/_-]pool", "Pool"),
                  (r"\bserver\b", "Server"), (r"serviceengine|service engine|\bse[-_ ]", "Service Engine"), (r"vsvip|\bvip\b", "VIP"),
                  (r"cluster|node", "Controller node"), (r"cloud", "Cloud")):
        if re.search(rx, s):
            return k
    return "Object"


def text_of(b):
    return b.decode("utf-8", "replace")


def num(s):
    m = re.match(r"^([\d.]+)([KMGT]?)", s)
    return float(m.group(1)) * {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[m.group(2)] if m else 0


def find_obj(s):
    for rx in OBJ:
        m = rx.search(s)
        if m:
            return m.group(1)[:80]
    return ""


def hm_of(s):
    m = re.search(r"\b(%s)\b" % "|".join(HM), s)
    out = {"hm": m.group(1)} if m else {}
    m = re.search(r"(?i)(?:server|addr)\W{1,6}(\d{1,3}(?:\.\d{1,3}){3})(?:\W{1,12}(?:port\W{1,5})?(\d{2,5}))?", s)
    if m:
        out["server"] = m.group(1) + (":" + m.group(2) if m.group(2) else "")
    return out


def event_hit(e, name, bag):
    t, zoned = vl.to_time(e.get("report_timestamp"))
    if t is None:
        return
    if not zoned:
        t = t.replace(tzinfo=bag.args.log_tz)
    ev = str(e["event_id"])
    flat = json.dumps(e, default=str) if any(isinstance(v, (dict, list)) for v in e.values()) else " ".join("%s=%s" % x for x in e.items())
    extra = hm_of(flat)
    srv = find_server(e.get("event_details") or e)
    if srv:
        extra["server"] = srv
    desc = str(e.get("event_description") or e.get("details_summary") or "")[:260]
    obj = str(e.get("obj_name") or "")[:80]
    for k in ("se_name", "pool", "virtual_service"):
        m = re.search(r"\"?%s\"?[:=]\s*\"?([\w./:#-]+)" % k, flat)
        if m:
            extra[k] = m.group(1).rsplit("#", 1)[-1]
    bits = [ev, desc] + (["failure: %s" % extra["hm"]] if extra.get("hm") and extra["hm"] not in desc else []) + \
        (["server: %s" % extra["server"]] if extra.get("server") and extra["server"] not in desc else []) + \
        (["SE: %s" % extra["se_name"]] if extra.get("se_name") else [])
    bag.hit(EVENT[ev], t, ". ".join(b for b in bits if b), name, obj=obj or extra.get("se_name", ""), event=ev, extra=extra,
            dedupe=(ev, str(t), obj, extra.get("server")))


def find_server(d, depth=0):
    if depth > 8:
        return ""
    if isinstance(d, dict):
        ip = d.get("ip") if isinstance(d.get("ip"), dict) else d.get("ip_addr") if isinstance(d.get("ip_addr"), dict) else None
        if ip and ip.get("addr"):
            return "%s%s" % (ip["addr"], ":%s" % d["port"] if d.get("port") else "")
        d = list(d.values())
    if isinstance(d, list):
        for v in d:
            if isinstance(v, (dict, list)):
                r = find_server(v, depth + 1)
                if r:
                    return r
    return ""


def json_walk(doc, name, bag, ctx=None, depth=0):
    if depth > 60:
        return
    if isinstance(doc, list):
        for x in doc:
            if isinstance(x, (dict, list)):
                json_walk(x, name, bag, ctx, depth + 1)
        return
    if not isinstance(doc, dict):
        return
    if doc.get("event_id") and doc.get("report_timestamp"):
        if doc["event_id"] in EVENT:
            event_hit(doc, name, bag)
        return
    ctx = dict(ctx or {})
    ip = doc.get("ip_addr") or doc.get("ip")
    if isinstance(doc.get("name"), str):
        ctx["name"] = doc["name"]
    cfg = doc.get("config") if isinstance(doc.get("config"), dict) else {}
    if isinstance(cfg.get("name"), str):
        ctx["name"] = cfg["name"]
    uuid = str(doc.get("uuid") or cfg.get("uuid") or "")
    if uuid:
        ctx["uuid"] = uuid
    st = doc.get("oper_status")
    if isinstance(st, dict) and st.get("state"):
        reason = st.get("reason") or st.get("reason_code_string") or ""
        reason = "; ".join(str(x) for x in reason) if isinstance(reason, list) else str(reason)
        if isinstance(ip, dict) and ip.get("addr") and not uuid:
            set_object(bag, "Server", "%s%s" % (ip["addr"], ":%s" % doc["port"] if doc.get("port") else ""), st["state"], reason, name)
        else:
            set_object(bag, kind_from((ctx.get("uuid") or "") + " " + short(name), {}), ctx.get("name") or ctx.get("uuid") or os.path.basename(short(name)),
                       str(st["state"]), reason, name)
    obj = dict(cfg or doc)
    u = str(obj.get("uuid") or "")
    nm = str(obj.get("name") or u)
    if u.startswith("virtualservice-"):
        if obj.get("enabled") is False:
            set_object(bag, "Virtual service", nm, "DISABLED", "Disabled in the configuration", name)
        elif obj.get("traffic_enabled") is False:
            set_object(bag, "Virtual service", nm, "NO TRAFFIC", "Traffic is disabled in the configuration", name)
    if u.startswith("pool-") and isinstance(obj.get("servers"), list):
        on = [s for s in obj["servers"] if isinstance(s, dict) and s.get("enabled", True)]
        if not on:
            set_object(bag, "Pool", nm, "NO SERVER", "No enabled server in the pool", name)
        elif not obj.get("health_monitor_refs") and obj.get("enabled", True) and "health_monitor_refs" in obj:
            set_object(bag, "Pool", nm, "NO MONITOR", "No health monitor assigned", name)
    for k in ("version", "sw_version", "product_version", "Version"):
        if isinstance(doc.get(k), str) and re.match(r"^\d\d\.\d\.\d", doc[k]):
            bag.versions[doc[k][:40]] += 1
    for v in doc.values():
        if isinstance(v, (dict, list)):
            json_walk(v, name, bag, ctx, depth + 1)


def set_object(bag, kind, nm, state, reason, name):
    nm = mask(str(nm))[:100]
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$", nm) and kind != "VIP":
        kind = "Server"
    k = (kind, nm)
    o = bag.objects.setdefault(k, {"kind": kind, "name": nm, "states": Counter(), "reason": "", "file": name, "src": bag.src})
    if not reason or state not in o["states"]:
        o["states"][state] += 1
    if reason and (not o["reason"] or state != "OPER_UP"):
        o["reason"] = mask(str(reason))[:260]
    o["file"] = name


# =================================================================== the story
class Res(object):
    pass


BADSTATE = {"OPER_DOWN": 0, "OPER_FAILED": 0, "OPER_UNAVAIL": 0, "OPER_PARTITIONED": 0, "OPER_AGGREGATE_DOWN": 0, "NO SERVER": 0, "OPER_ERROR_DISABLED": 0,
            "OPER_RESOURCES": 0, "OPER_CREATING": 1, "OPER_INITIALIZING": 1, "OPER_PROCESSING": 1, "OPER_SE_PROCESSING": 1,
            "OPER_AWAIT_MANUAL_PLACEMENT": 1, "OPER_INACTIVE": 1, "OPER_UNKNOWN": 1, "OPER_DISABLED": 2, "DISABLED": 2, "NO TRAFFIC": 2, "NO MONITOR": 2,
            "OPER_DISABLING": 2, "OPER_UPGRADING": 1}


def build(bag, args, vslogs):
    R = Res()
    R.bag = bag
    hits = [h for h in bag.hits]
    for v in vslogs:                                # findings of the VS log analyzer join the same timeline
        t, _ = vl.to_time(v["first"])
        if t:
            h = Hit()
            h.t, h.key, h.obj, h.file, h.src, h.event, h.near, h.host = t, "vslog", v.get("server", ""), "VS export logs", "VS export logs", "", False, ""
            h.text, h.extra = "%s (%d entries%s)" % (v["title"], v["n"], ", until " + args.fmt(vl.to_time(v["last"])[0]) if v.get("last") else ""), {"last": v.get("last")}
            hits.append(h)
    R.outside = 0
    if args.t_from or args.t_to:
        keep = [h for h in hits if h.t and (not args.t_from or h.t >= args.t_from) and (not args.t_to or h.t <= args.t_to)]
        R.outside = len(hits) - len(keep)
        hits = keep
    R.untimed = [h for h in hits if h.t is None]
    R.hits = sorted((h for h in hits if h.t), key=lambda h: h.t)
    cov = [(i["first"], i["last"]) for i in bag.files if i["first"] and i["last"] and i["lines"] > 5]
    edge = [x for c in cov for x in c] + [h.t for h in bag.hits if h.t and not h.near and not h.text.startswith("Core file")]
    R.cover = (min(edge), max(edge)) if edge else None
    groups = OrderedDict()
    for h in R.hits + R.untimed:
        groups.setdefault(h.key, []).append(h)
    R.findings = []
    for k, g in groups.items():
        if k == "vslog" or F[k]["tier"] == 4:
            continue
        R.findings.append(finding(k, g))
    R.episodes = episodes(R.hits)
    R.main = max(R.episodes, key=lambda e: (e["score"], e["last"])) if R.episodes else None
    inmain = set(id(h) for h in R.main["hits"]) if R.main else set()
    for f in R.findings:
        f["inmain"] = sum(1 for h in f["hits"] if id(h) in inmain)
    R.findings.sort(key=lambda f: (f["tier"] == 3, not f["inmain"], f["tier"], -f["n"]))
    R.objects = []
    for o in bag.objects.values():
        bad = [(BADSTATE[s], s) for s in o["states"] if s in BADSTATE]
        if bad:
            o["level"], o["state"] = min(bad)
            o["mixed"] = "OPER_UP" in o["states"] and o["level"] == 0
            if not args.name or args.name.lower() in o["name"].lower() or o["kind"] in ("Service Engine", "Controller node", "Server", "Pool"):
                R.objects.append(o)
    R.objects.sort(key=lambda o: (o["level"], o["kind"], o["name"]))
    R.up = sum(1 for o in bag.objects.values() if set(o["states"]) == {"OPER_UP"})
    er = []
    for (comp, k), e in bag.errors.items():
        a = e["tfirst"]
        b = max([t for t in (c.read(text_of(x)) for c, x in e["tail"].values()) if t] or [a]) if a else None
        if (args.t_from and b and b < args.t_from) or (args.t_to and a and a > args.t_to):
            continue
        er.append({"comp": comp, "n": e["n"], "first": a, "last": b, "text": e["text"], "file": e["file"]})
    R.errors_total = sum(e["n"] for e in er)
    if R.main:                                       # errors that began with the incident are worth more than constant noise
        lo, hi = R.main["first"] - datetime.timedelta(minutes=5), R.main["last"] + datetime.timedelta(minutes=5)
        for e in er:
            e["new"] = bool(e["first"] and lo <= e["first"] <= hi)
    er.sort(key=lambda e: (not e.get("new"), -e["n"]))
    R.new_errors = [e for e in er if e.get("new")][:12]
    R.top_errors = sorted((e for e in er), key=lambda e: -e["n"])[:12]
    R.resources = resources(bag)
    R.headline, R.sub = headline(R, args)
    R.timeline = collapse([h for h in (R.main["around"] if R.main else R.hits)])[:80]
    R.notes = notes(R, bag, args)
    return R


def finding(k, g):
    d = F[k]
    objs = Counter(h.obj for h in g if h.obj)
    f = {"key": k, "tier": d["tier"], "title": d["title"], "why": d["why"], "n": len(g), "hits": g, "objs": objs,
         "events": Counter(h.event for h in g if h.event), "files": Counter(short(h.file) for h in g)}
    ts = [h.t for h in g if h.t]
    f["first"], f["last"] = (min(ts), max(ts)) if ts else (None, None)
    hm = Counter(h.extra.get("hm") for h in g if h.extra.get("hm"))
    f["servers"] = Counter(h.extra.get("server") for h in g if h.extra.get("server"))
    f["hm"] = ["%s (%d): %s" % (c.replace("_", " ").lower(), n, HM[c]) for c, n in hm.most_common(4)]
    f["ses"] = Counter(h.extra.get("se_name") for h in g if h.extra.get("se_name"))
    f["checks"] = [c.replace("{hm}", "The failure reason above, from the server side" if hm else
                             "The failure reason in pool Events: it is not in these lines") for c in d["checks"]]
    if k == "crash" and objs:
        f["title"] = "%s crashed" % vl.join_some([o for o, _ in objs.most_common()], 2)
    pick = [g[0]] + ([g[len(g) // 2]] if len(g) > 2 else []) + ([g[-1]] if len(g) > 1 else [])
    f["samples"] = pick
    return f


def episodes(hits):
    """Events close together in time belong to one incident."""
    core = [h for h in hits if h.key == "vslog" or F[h.key]["tier"] <= 2]
    eps, cur = [], []
    for h in core:
        if cur and (h.t - cur[-1].t).total_seconds() > EPISODE_GAP:
            eps.append(cur)
            cur = []
        cur.append(h)
    if cur:
        eps.append(cur)
    out = []
    for e in eps:
        keys = OrderedDict()
        for h in e:
            keys.setdefault(h.key, h)
        score = sum({0: 6, 1: 4, 2: 2}[F[k]["tier"]] if k != "vslog" else 3 for k in keys) + min(3, len(e) / 20.0)
        lo, hi = e[0].t - datetime.timedelta(minutes=10), e[-1].t + datetime.timedelta(minutes=5)
        out.append({"hits": e, "first": e[0].t, "last": e[-1].t, "keys": keys, "score": score,
                    "around": [h for h in hits if lo <= h.t <= hi and (h.key == "vslog" or F[h.key]["tier"] != 3)]})
    return out


def title_of(k):
    return "VS logs: problem seen by users" if k == "vslog" else F[k]["title"]


def collapse(hits):
    """Same thing on many objects within a minute becomes one line."""
    out = []
    for h in hits:
        for r in reversed(out[-12:]):
            if r["key"] == h.key and r["event"] == h.event and (h.t - r["first"]).total_seconds() <= 60 and h.key != "vslog":
                r["n"] += 1
                r["last"] = h.t
                if h.obj and h.obj not in r["objs"]:
                    r["objs"].append(h.obj)
                break
        else:
            out.append({"key": h.key, "event": h.event, "first": h.t, "last": h.t, "n": 1, "objs": [h.obj] if h.obj else [], "text": h.text, "src": h.src,
                        "file": h.file, "near": h.near})
    return out


def resources(bag):
    out = []
    for (src, host, mount), (pc, size, free, name) in bag.disks.items():
        if pc >= 80:
            out.append(("b" if pc >= 90 else "w", host or TYPES.get(src, src), "Disk %s is %d%% full (%s, %s free)" % (mount, pc, size, free), short(name)))
    for (src, host), (pc, tot, av, name) in bag.mem.items():
        if pc >= 85:
            out.append(("b" if pc >= 95 else "w", host or TYPES.get(src, src), "Memory %.0f%% used" % pc, short(name)))
    for (src, host, nic, d), (pk, er, dr, ov, name) in bag.nics.items():
        if pk > 1000 and (er + dr + ov) > 0.001 * pk:
            out.append(("w", host or TYPES.get(src, src), "%s %s: %s of %s packets dropped or with errors since start (%.2f%%)" % (
                nic, "receive" if d == "RX" else "send", "{:,}".format(er + dr + ov), "{:,}".format(pk), 100.0 * (er + dr + ov) / pk), short(name)))
    return sorted(out)


def headline(R, args):
    bad = [o for o in R.objects if o["level"] == 0]
    if not R.main:
        weak = [f for f in R.findings]
        if bad:
            return ("%s down when the bundle was taken, no cause found in the logs" % vl.join_some(["%s %s" % (o["kind"], o["name"]) for o in bad], 2),
                    ["The logs in this bundle may not reach back to the time it went down."])
        if weak:
            return "No failure found, only minor messages", ["See the findings below for what was logged."]
        return "No known problem found in these logs", [
            "That is not proof that nothing happened: see which period the files cover, and the most repeated errors below."]
    e = R.main
    keys = list(e["keys"].items())
    low = min(F[k]["tier"] for k, _ in keys if k != "vslog") if any(k != "vslog" for k, _ in keys) else 2
    lead = next(k for k, _ in keys if k != "vslog" and F[k]["tier"] == low) if any(k != "vslog" for k, _ in keys) else keys[0][0]
    f = next((f for f in R.findings if f["key"] == lead), None)
    ttl = f["title"] if f else title_of(lead)
    obj = next((h.obj for h in e["hits"] if h.key == lead and h.obj), "")
    if obj and obj not in ttl:
        ttl += ": " + obj
    sub = ["Incident from %s to %s." % (args.fmt(e["first"], True), args.fmt(e["last"])) if e["last"] > e["first"] else
           "At %s." % args.fmt(e["first"], True)]
    if len(keys) > 1:
        sub.append("In order: " + "; ".join("%s %s" % (args.fmt(h.t), title_of(k)) for k, h in keys[:7]) + ".")
        lt = e["keys"][lead].t
        if lt > e["first"] + datetime.timedelta(seconds=60):
            sub.append("It is named first because it is the kind of event that causes the others, although it was logged %s after the first sign." %
                       vl.span_text((lt - e["first"]).total_seconds()))
    sub.append("This is the order in time. It points to where to look first; it does not prove the cause.")
    if len(R.episodes) > 1:
        sub.append("%s in these logs. This one has the most serious events; the others are listed below." % vl.plural(len(R.episodes), "incident"))
    return ttl, sub


def notes(R, bag, args):
    out = []
    if R.cover:
        out.append("The logs cover %s to %s %s." % (args.fmt(R.cover[0], True), args.fmt(R.cover[1], True), args.zone_label))
        for t, w in ((args.t_from, "start"), (args.t_to, "end")):
            if t and not R.cover[0] <= t <= R.cover[1]:
                out.append("The %s time you gave, %s, is outside that period. The logs for it were probably rotated out before the bundle was taken."
                           % (w, args.fmt(t, True)))
    if R.outside:
        out.append("%s outside the chosen time left out." % vl.plural(R.outside, "event"))
    out.append("Lines without a time zone were read as %s, which is what Avi writes. If times look shifted, tell the analyzer with --log-tz." % vl.zone_name(args.log_tz))
    if bag.cores:
        out.append("%s in the bundle. Core dumps are not decoded here: that needs Broadcom's symbols." % vl.plural(len(bag.cores), "core file"))
    if bag.skipped:
        out.append("Files not read: %s." % ", ".join("%d %s" % (n, k) for k, n in bag.skipped.most_common()))
    near = sum(1 for h in R.hits if h.near)
    if near:
        out.append("%s no time of its own and took the time of the line before it (marked ~)." % vl.plural(near, "event has", "events have"))
    if args.name:
        out.append("Only VS, pool and server events that mention \"%s\" are shown (%d others left out). SE and controller problems are always shown." % (
            args.name, bag.focus_dropped))
    if bag.dropped:
        out.append("More than %s events were found; the rest were not kept. Choose a time range." % "{:,}".format(MAX_HITS))
    if bag.stop:
        out.append("Reading stopped at %s of unpacked data." % human(MAX_TOTAL))
    for s in wrong_type(bag):
        out.append(s)
    return out + bag.notes[:10]


def wrong_type(bag):
    """A bundle dropped on the wrong upload field is still read, but say so."""
    for src in TYPES:
        names = " ".join(os.path.basename(short(i["file"])) for i in bag.files if i["src"] == src).lower()
        if not names:
            continue
        ctl = bool(re.search(r"cluster_manager|res_mgr|se_mgr|vs_mgr|portal", names))
        if src == "se" and ctl and not re.search(r"se_agent|se_dp|se_trace|se_supervisor", names):
            yield "The file uploaded as SE tech support holds controller logs and no SE logs, so it is probably a debug logs bundle."
        if src == "debug" and not ctl and re.search(r"se_agent|se_dp|se_trace", names):
            yield "The file uploaded as Debug logs holds only SE logs, so it is probably an SE tech support."


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024.0


# =================================================================== output
def span(a, b, args):
    if not a:
        return "time not in the line"
    return args.fmt(a, True) + (" to " + args.fmt(b, True) if b and (b - a).total_seconds() >= 1 else "")


def other(R, f):
    return " (a different incident from the one described above)" if R.main and not f["inmain"] and f["tier"] <= 2 and f["first"] else ""


def tiles(R):
    b = R.bag
    down = sum(1 for o in R.objects if o["level"] == 0)
    return [("Files read", "{:,}".format(len(b.files)), "{:,} lines".format(b.lines)),
            ("Incidents", "{:,}".format(len(R.episodes)), "groups of events in time"),
            ("Serious findings", "{:,}".format(sum(1 for f in R.findings if f["tier"] <= 1)), "host, SE or controller"),
            ("Crashes", "{:,}".format(sum(f["n"] for f in R.findings if f["key"] == "crash")), "log lines and core files"),
            ("Objects not up", "{:,}".format(down), "when the bundle was taken"),
            ("Error lines", "{:,}".format(R.errors_total), "level error or fatal")]


def details(f):
    """(label, text) rows of a finding"""
    o = []
    if f["objs"]:
        o.append(("Seen on", vl.join_some(["%s (%d)" % x for x in f["objs"].most_common()], 6)))
    if f["servers"]:
        o.append(("Servers", vl.join_some(["%s (%d)" % x for x in f["servers"].most_common()], 8)))
    if f["hm"]:
        o.append(("Why", " | ".join(f["hm"])))
    if f["ses"] and f["key"] in ("serverdown", "vsdown"):
        o.append(("Reported by SE", vl.join_some(["%s (%d)" % x for x in f["ses"].most_common()], 5) +
                  (". Only one SE reported it." if len(f["ses"]) == 1 and f["n"] > 1 else "")))
    if f["events"]:
        o.append(("Avi events", ", ".join("%s (%d)" % x for x in f["events"].most_common(5))))
    return o


def render_text(R, args):
    L = []
    w = L.append
    b = R.bag
    w("=" * 100)
    w(NAME)
    w("=" * 100)
    for src, label in TYPES.items():
        up = [os.path.basename(p) for s, p in args.inputs if s == src]
        if up:
            w("%-16s: %s" % (label, ", ".join(up)))
    w("%-16s: %s" % ("Avi version seen", version_text(b)))
    if R.cover:
        w("%-16s: %s to %s %s" % ("Logs cover", args.fmt(R.cover[0], True), args.fmt(R.cover[1], True), args.zone_label))
    w("")
    w("SUMMARY")
    w("  " + R.headline)
    for s in R.sub:
        w("  - " + s)
    w("")
    w("  " + "   ".join("%s: %s" % (a, c) for a, c, _ in tiles(R)))
    if R.timeline:
        w("")
        w("ORDER OF EVENTS")
        for r in R.timeline:
            w("  %s%s  %-46s %s" % (args.fmt(r["first"], True), "~" if r["near"] else " ", title_of(r["key"]) + (" x%d" % r["n"] if r["n"] > 1 else ""),
                                    vl.join_some(r["objs"], 3)))
            w("      %s" % r["text"][:230])
    w("")
    w("FINDINGS")
    if not R.findings:
        w("  None.")
    for i, f in enumerate(R.findings, 1):
        w("")
        w("%d. %s  -  %s" % (i, f["title"], vl.plural(f["n"], "event")))
        w("   When     : %s%s" % (span(f["first"], f["last"], args), other(R, f)))
        w("   Meaning  : %s" % f["why"])
        for a, t in details(f):
            w("   %s: %s" % (a, t))
        if f["checks"]:
            w("   Check next:")
            for c in f["checks"]:
                w("     - %s" % c)
        w("   Lines:")
        for h in f["samples"]:
            w("     [%s] %s" % (short(h.file), h.text))
    if b.known:
        w("")
        w("KNOWN BROADCOM ARTICLES THAT MAY APPLY (compare with your version)")
        for kb, k in b.known.items():
            w("  KB %s  %s (%s). %s" % (kb, k["title"], vl.plural(k["n"], "line"), k["note"]))
    if R.objects:
        w("")
        w("OBJECTS NOT FULLY UP IN THE BUNDLE (%d others up)" % R.up)
        for o in R.objects[:100]:
            w("  %-16s %-45s %-24s %s" % (o["kind"], o["name"], state_text(o), o["reason"]))
    if R.resources:
        w("")
        w("DISK, MEMORY AND INTERFACES")
        for _, host, t, name in R.resources[:40]:
            w("  %-28s %s   [%s]" % (host, t, name))
    for title, rows in (("ERRORS THAT STARTED WITH THE INCIDENT", R.new_errors), ("MOST REPEATED ERRORS", R.top_errors)):
        if rows:
            w("")
            w(title)
            for x in rows:
                w("  %7d  %-20s %s" % (x["n"], x["comp"], x["text"][:200]))
    if len(R.episodes) > 1:
        w("")
        w("ALL INCIDENTS")
        for x in sorted(R.episodes, key=lambda x: x["first"])[-40:]:
            w("  %s   %s%s" % (span(x["first"], x["last"], args), ", ".join(title_of(k) for k in x["keys"]), "   <- described above" if x is R.main else ""))
    w("")
    w("ABOUT THIS BUNDLE")
    for n in R.notes:
        w("  - " + n)
    return "\n".join(L) + "\n"


def state_text(o):
    s = o["state"].replace("OPER_", "").replace("_", " ").lower()
    return s + (" (up on another SE)" if o["mixed"] else "")


def version_text(b):
    return b.versions.most_common(1)[0][0] if b.versions else "not found"


CSS = """
.vl .tl td:first-child{white-space:nowrap}.vl .tl td:nth-child(3){min-width:130px}.vl .ln{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:var(--bg2);border-radius:6px;
padding:8px 10px;margin:6px 0;overflow-wrap:anywhere}.vl .ln span{display:block;color:var(--mu);font-family:system-ui,sans-serif}
.vl .d{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px;background:var(--mu)}
.vl .d.b{background:var(--bd)}.vl .d.w{background:var(--c2)}.vl .d.g{background:var(--gd)}.vl .d.u{background:var(--c1)}
.vl .any{overflow-wrap:anywhere}
"""


def dot(k):
    c = "u" if k == "vslog" else "g" if k == "recover" else {0: "b", 1: "b", 2: "w"}.get(F[k]["tier"], "")
    return '<i class="d %s"></i>' % c


def render_fragment(R, args):
    e, b = vl.e, R.bag
    o = ['<div class="vl"><style>%s%s</style>' % (vl.STYLE, CSS)]
    w = o.append
    src = " + ".join(label for s, label in TYPES.items() if any(x == s for x, _ in args.inputs))
    w('<div class="c"><p class="mu">%s &middot; Avi version seen: %s%s</p><div class="head">%s</div>' % (
        e(src), e(version_text(b)), " &middot; logs cover %s to %s %s" % (e(args.fmt(R.cover[0], True)), e(args.fmt(R.cover[1], True)), e(args.zone_label))
        if R.cover else "", e(R.headline)))
    w("".join("<p>%s</p>" % e(s) for s in R.sub))
    w('<div class="tiles">%s</div></div>' % "".join("<div><span>%s</span><b>%s</b><span>%s</span></div>" % (e(x), e(y), e(z)) for x, y, z in tiles(R)))
    if R.timeline:
        w('<div class="c"><h2>Order of events</h2><p class="mu">%s. Repeats within a minute are one row.</p><div class="lg">'
          '<span><i class="d b"></i>Host, SE or controller failing</span><span><i class="d w"></i>Effect on services</span>'
          '<span><i class="d u"></i>From the VS logs</span><span><i class="d g"></i>Recovered</span><span><i class="d"></i>Change or move</span></div><div class="tl">%s</div></div>' % (
              "Times in " + e(args.zone_label), vl.table(("Time", "What", "On", "Log line"), [
                  (e(args.fmt(r["first"], True)) + ("~" if r["near"] else ""), dot(r["key"]) + e(title_of(r["key"])) + (" &times;%d" % r["n"] if r["n"] > 1 else ""),
                   '<span class="any">%s</span>' % (e(vl.join_some(r["objs"], 3)) or "-"), '<span class="any">%s</span>' % e(r["text"][:240])) for r in R.timeline])))
    w("<!--DETAILS-->")
    if not R.findings:
        w('<div class="c"><h2>Findings</h2><p>None of the known failure patterns is in these logs.</p></div>')
    for i, f in enumerate(R.findings, 1):
        w('<div class="c"><div class="fh"><h3>%d. %s</h3><span class="%s">%s</span></div><p>%s</p><div class="kv"><div>When</div><div>%s</div>' % (
            i, e(f["title"]), "b" if f["tier"] <= 1 else "w" if f["tier"] == 2 else "mu", e(vl.plural(f["n"], "event")), e(f["why"]), e(span(f["first"], f["last"], args) + other(R, f))))
        for a, t in details(f):
            w("<div>%s</div><div>%s</div>" % (e(a), "<br>".join(e(x) for x in t.split(" | ")) if a == "Why" else e(t)))
        if f["checks"]:
            w("<div>Check next</div><div><ul>%s</ul></div>" % "".join("<li>%s</li>" % e(c) for c in f["checks"]))
        w('</div><details%s><summary>Log lines</summary>' % (" open" if i == 1 else ""))
        for h in f["samples"]:
            w('<div class="ln"><span>%s</span>%s</div>' % (e(short(h.file)), e(h.text)))
        w("</details></div>")
    if b.known:
        w('<div class="c"><h2>Known Broadcom articles that may apply</h2><p class="mu">Matched on text in the logs. Compare the article with your version before acting.</p>%s</div>' % vl.table(
            ("Article", "Problem", "Lines", "Note"), [('<a href="https://knowledge.broadcom.com/external/article/%s" rel="noreferrer">KB %s</a>' % (kb, kb), e(k["title"]),
                                                      "{:,}".format(k["n"]), e(k["note"])) for kb, k in b.known.items()], (2,)))
    if R.objects:
        w('<div class="c"><h2>Objects not fully up</h2><p class="mu">State stored in the bundle when it was taken. %s up.</p>%s</div>' % (
            vl.plural(R.up, "other is", "others are"), vl.table(("Type", "Name", "State", "Reason Avi gives"), [
                (e(x["kind"]), '<span class="any">%s</span>' % e(x["name"]), '<span class="%s">%s</span>' % (("b", "w", "mu")[x["level"]], e(state_text(x))),
                 e(x["reason"]) or "-") for x in R.objects[:100]])))
    if R.resources:
        w('<div class="c"><h2>Disk, memory and interfaces</h2>%s</div>' % vl.table(("On", "Reading", "File"), [
            (e(h), '<span class="%s">%s</span>' % (c, e(t)), '<span class="any">%s</span>' % e(n)) for c, h, t, n in R.resources[:40]]))
    for title, sub, rows in (("Errors that started with the incident", "Not seen before it, so more useful than constant noise.", R.new_errors),
                             ("Most repeated errors", "Many Avi processes log errors all the time. A high count alone is not a fault.", R.top_errors)):
        if rows:
            w('<div class="c"><h2>%s</h2><p class="mu">%s</p>%s</div>' % (title, sub, vl.table(("Times", "Log", "First", "Message"), [
                ("{:,}".format(x["n"]), e(x["comp"]), e(args.fmt(x["first"], True)) if x["first"] else "-", '<span class="any">%s</span>' % e(x["text"][:240]))
                for x in rows], (0,))))
    if len(R.episodes) > 1:
        w('<div class="c"><h2>All incidents</h2><p class="mu">To look at another one, run the analysis again with its time in From and To.</p>%s</div>' % vl.table(
            ("When", "What happened, in order"), [(e(span(x["first"], x["last"], args)) + (" <b>(described above)</b>" if x is R.main else ""),
                                                  e(", ".join(title_of(k) for k in x["keys"]))) for x in sorted(R.episodes, key=lambda x: x["first"])[-40:]]))
    w('<div class="c"><h2>About this bundle</h2><ul>%s</ul></div></div>' % "".join("<li>%s</li>" % e(n) for n in R.notes))
    return "".join(o)


def write_all(R, args, out):
    os.makedirs(out, exist_ok=True)
    text = render_text(R, args)
    with open(os.path.join(out, "bundle_report.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    with open(os.path.join(out, "bundle_report.html"), "w", encoding="utf-8") as fh:
        fh.write(vl.page_html(NAME, render_fragment(R, args)))
    fm = lambda t: args.fmt(t, True) if t else ""
    vl.write_csv(os.path.join(out, "bundle_timeline.csv"), ["time", "what", "avi_event", "object", "server", "failure_code", "from", "file", "line"],
                 ([fm(h.t), title_of(h.key), h.event, h.obj, h.extra.get("server"), h.extra.get("hm"), TYPES.get(h.src, h.src), short(h.file), h.text]
                  for h in R.hits + R.untimed))
    vl.write_csv(os.path.join(out, "bundle_findings.csv"), ["finding", "events", "first", "last", "objects", "meaning"],
                 ([f["title"], f["n"], fm(f["first"]), fm(f["last"]), " ".join(x for x, _ in f["objs"].most_common(20)), f["why"]] for f in R.findings))
    vl.write_csv(os.path.join(out, "bundle_objects.csv"), ["type", "name", "states", "reason", "file"],
                 ([o["kind"], o["name"], " ".join(o["states"]), o["reason"], short(o["file"])] for o in R.bag.objects.values()))
    vl.write_csv(os.path.join(out, "bundle_files.csv"), ["from", "file", "lines", "first_time", "last_time", "error_lines", "events_found"],
                 ([TYPES.get(i["src"], i["src"]), short(i["file"]), i["lines"], fm(i["first"]), fm(i["last"]), i["errors"], i["hits"]] for i in R.bag.files))
    return text


def main():
    ap = argparse.ArgumentParser(description="Explains Avi tech support bundles and debug logs: what failed, in which order, and what to check.")
    ap.add_argument("--vs", action="append", default=[], metavar="FILE", help="VS tech support (repeat for several)")
    ap.add_argument("--se", action="append", default=[], metavar="FILE", help="SE tech support")
    ap.add_argument("--debug", action="append", default=[], metavar="FILE", help="debug logs bundle, or single log files")
    ap.add_argument("--vslogs", help="summary.json of avi_vslog_analyzer.py, to put its findings on the same timeline")
    ap.add_argument("--from", dest="tfrom", help="start time 'YYYY-MM-DD HH:MM'")
    ap.add_argument("--to", dest="tto", help="end time 'YYYY-MM-DD HH:MM'")
    ap.add_argument("--name", help="only VS, pool and server events that mention this name")
    ap.add_argument("--tz", default="IST", help="time zone of the report and of --from/--to (default IST)")
    ap.add_argument("--log-tz", default="UTC", help="zone of log lines that do not name one (default UTC)")
    ap.add_argument("--out", help="output folder (default bundle_report_<time>)")
    a = ap.parse_args()
    a.inputs = [(s, p) for s in TYPES for p in getattr(a, s)]
    if not a.inputs:
        ap.error("give at least one file with --vs, --se or --debug")
    try:
        a.tz, a.log_tz = vl.parse_zone(a.tz), vl.parse_zone(a.log_tz)
    except ValueError:
        sys.exit("Time zones: use IST, UTC or an offset such as +05:30.")
    a.zone_label = vl.zone_name(a.tz)
    for s, p in a.inputs:
        if not os.path.isfile(p):
            sys.exit("File not found: %s" % p)
    a.t_from = a.t_to = None
    for name, val in (("t_from", a.tfrom), ("t_to", a.tto)):
        if val:
            t, _ = vl.to_time(val)
            if t is None:
                sys.exit("Time not understood: %s. Write it as 2026-12-24 14:30." % val)
            t = t.replace(tzinfo=a.tz)
            if name == "t_to" and re.match(r"^\S+\s+\d\d:\d\d$", val.strip()):
                t += datetime.timedelta(seconds=59, microseconds=999999)
            setattr(a, name, t)
    if a.t_from and a.t_to and a.t_from >= a.t_to:
        sys.exit("The start time is not before the end time.")
    a.fmt = lambda t, date=False: t.astimezone(a.tz).strftime("%Y-%m-%d %H:%M:%S" if date else "%H:%M:%S")
    bag = Bag(a)
    for s, p in a.inputs:
        bag.src, bag.cut = s, False
        n = len(bag.files) + sum(bag.skipped.values()) + len(bag.cores)
        try:
            with open(p, "rb") as fh:
                walk(os.path.basename(p), fh, os.path.getsize(p), os.path.getmtime(p), bag)
        except BROKEN as x:
            bag.note("%s is damaged or incomplete (%s). What could be read before that point is used." % (os.path.basename(p), str(x)[:100] or type(x).__name__))
        if bag.cut:
            bag.note("%s is cut off or damaged, for example by an unfinished download. Everything before that point was used." % os.path.basename(p))
        if len(bag.files) + sum(bag.skipped.values()) + len(bag.cores) == n:
            bag.note("Nothing could be read from %s." % os.path.basename(p))
    if not bag.files and not bag.cores:
        sys.exit("No readable log file was found. %s" % (" ".join(bag.notes) or "Files skipped: %s." % ", ".join(bag.skipped)))
    vs = []
    if a.vslogs:
        try:
            with open(a.vslogs, encoding="utf-8") as fh:
                vs = json.load(fh).get("findings", [])
        except (OSError, ValueError):
            bag.note("The VS log findings could not be added to the timeline.")
    R = build(bag, a, vs)
    out = a.out or "bundle_report_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    sys.stdout.write(write_all(R, a, out))
    print("Report folder: %s   (open bundle_report.html in a browser)" % out)


if __name__ == "__main__":
    main()
