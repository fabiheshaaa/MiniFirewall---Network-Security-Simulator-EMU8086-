# MiniFirewall

A rule-based firewall simulator written in 8086 assembly language for EMU8086.

You define firewall rules, enter simulated network traffic, and the program decides whether each record is allowed or blocked. It can also detect port scans, search the traffic log and produce a summary report.

> This is a learning project. It does not connect to, monitor or protect a real network.

## Features

- **Rule management:** add, view, edit and delete rules by source IP, protocol, destination port and action.
- **Duplicate and conflict detection:** rejects repeated or contradictory rules and warns about partial overlaps.
- **Traffic simulation:** validates IPv4 addresses, ports (0-65535) and protocols (TCP, UDP, ICMP) before storing a record.
- **Traffic filtering:** checks each record against the rules and shows which rule decided it.
- **Port-scan detection:** flags a source that tries many different destination ports.
- **Log search:** finds records by source IP, destination port, protocol or decision.
- **Statistics report:** shows totals, block rate, protocol counts and the most frequent sources.
- **Demo data:** loads 5 rules and 12 traffic records, including a port scan.

## Getting started

You need EMU8086 on Windows.

1. Download or clone this repository.
2. Open `FIREWALL.ASM` in EMU8086.
3. Click **Emulate**, then **Run**. Set the step delay to 0 ms for the best speed.
4. Press `7`, then `Y`, to load the demo data.

## Menu

```text
==================================================
    MiniFirewall - Network Security Simulator
==================================================
  1. Manage firewall rules
  2. Add simulated traffic
  3. Re-filter stored traffic with current rules
  4. Detect port scans
  5. Search traffic log
  6. Threat statistics report
  7. Load demo data
  0. Exit
```

## Sample output

These screens use the demo data.

**Firewall rules**

```text
 No  Source IP        Protocol  Port   Action
----------------------------------------------
 1   192.168.1.100    ANY       ANY    BLOCK
 2   ANY              TCP       80     ALLOW
 3   ANY              TCP       443    ALLOW
 4   ANY              UDP       53     ALLOW
 5   192.168.1.10     ICMP      -      ALLOW
```

**Port-scan detection**

```text
[SCAN] 203.0.113.9 tried 6 different ports:
       21 22 23 25 80 3389

Suspicious sources: 1
```

**Statistics report**

```text
Total traffic   : 12
Allowed         : 5
Blocked         : 7 (58%)
TCP records     : 9
UDP records     : 1
ICMP records    : 2
Port scanners   : 1

Most frequent sources:
  203.0.113.9       6 record(s), blocked 5
  192.168.1.10      4 record(s), blocked 0
  192.168.1.100     1 record(s), blocked 1
```

## How it works

### Filtering

Rules are tested in order, starting from rule 1. The first match decides. If no rule matches, the traffic is blocked.

In a rule, `*` means "any" and can be used for the IP, protocol or port. Port rules apply to the destination port. ICMP has no ports, so a rule with a specific port never matches ICMP traffic.

Changing a rule does not alter earlier log decisions until you choose option 3 to filter the stored traffic again.

### Rule checks

| Case | Meaning | Result |
|---|---|---|
| Duplicate | Same conditions, same action | Rejected |
| Conflict | Same conditions, opposite action | Rejected |
| Overlap | Some shared traffic, opposite action | Warning, then you choose |

### Port scans

A source is flagged when it tries at least 5 different destination ports. You can set this threshold from 2 to 50. Repeated ports count once, and ICMP is ignored.

### Data storage

Rules and traffic are stored in parallel arrays. Each IPv4 address is a 32-bit value held as four 8-bit octets.

## Code structure

Everything is in `FIREWALL.ASM`, divided into four parts:

| Part | Contents | Main procedures |
|---|---|---|
| A | Main menu, input, output and validation | `main`, `readLine`, `parseIP`, `parseNum` |
| B | Rule management and conflict detection | `addRule`, `editRule`, `delRule`, `checkRule` |
| C | Traffic simulation and filtering | `addTraffic`, `filter`, `refilter` |
| D | Port scans, log search and statistics | `scanReport`, `searchLog`, `statReport` |

## Limitations

- Holds up to 20 rules and 50 traffic records.
- Data is kept in memory only and is lost when the program exits.
- Supports IPv4 only.

## Team

| Member | Responsibility |
|---|---|
| Member 1 | Rule management, duplicate and conflict detection |
| Member 2 | Traffic simulation, validation and filtering |
| Member 3 | Port-scan detection, log search and statistics |
