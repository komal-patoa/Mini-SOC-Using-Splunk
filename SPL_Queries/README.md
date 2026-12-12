# SPL Queries – Mini SOC Using Splunk Enterprise

## 1. Introduction

This folder contains the Splunk Search Processing Language (SPL) queries used in the Mini SOC project.

These queries help analyze Windows Security Event Logs and Windows Firewall Logs using Splunk Enterprise.

## 2. Security Event Summary

**Purpose:** To display a summary of successful logins, failed logins, logoffs, and explicit credential usage.

**SPL Query:**

```spl
index=* source="WinEventLog:Security"
(EventCode=4624 OR EventCode=4625 OR EventCode=4634 OR EventCode=4648)
| eval Event_Type=case(
EventCode=4624,"Successful Login",
EventCode=4625,"Failed Login",
EventCode=4634,"Logoff",
EventCode=4648,"Explicit Credentials"
)
| stats count by Event_Type
```

**Explanation:**
- EventCode 4624: Successful login.
- EventCode 4625: Failed login.
- EventCode 4634: User logoff.
- EventCode 4648: Explicit credentials used.
- `eval` and `case()` classify events.
- `stats count` calculates the number of events in each category.

## 3. Failed Login Attempts Analysis

**Purpose:** To identify repeated failed login attempts for an account within five-minute time intervals.

**SPL Query:**

```spl
index=* source="WinEventLog:Security" EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time, Account_Name
| where Failed_Attempts >= 2
| table _time Account_Name Failed_Attempts
```

**Explanation:**
- EventCode 4625 filters failed login events.
- `bin _time span=5m` groups events into five-minute intervals.
- `stats count` counts failed attempts for each account.
- `where` displays groups with two or more failed attempts.
- `table` displays the selected fields.

## 4. Successful Login Event Details

**Purpose:** To display successful login event details.

**SPL Query (copied from Search History; needs verification):**

```spl
ex=* EventCode=4624
| table _time host EventCode user
| sort - _time
```

**Explanation:**
- EventCode 4624 filters successful login events.
- `table` displays time, host, event code, and user.
- `sort - _time` displays the newest events first.

**Note:** The original query begins with `ex=*`. Verify this prefix in Splunk before using this query as a final project example.

## 5. Failed Login Event Details

**Purpose:** To display failed login event details.

**SPL Query:**

```spl
index=* EventCode=4625
| table _time host EventCode user
| sort - _time
```

**Explanation:**
- EventCode 4625 filters failed login events.
- `table` displays the selected event details.
- `sort - _time` sorts events from newest to oldest.

## 6. Windows Firewall Multi-Port Activity Analysis

**Purpose:** To analyze firewall log activity involving multiple destination ports.

**SPL Query:**

```spl
index=main sourcetype=pfirewall "192.168.56.104"
| rex field=_raw "^(?<date>\d{4}-\d{2}-\d{2})\s+(?<time>\S+)\s+(?<action>\S+)\s+(?<protocol>\S+)\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<src_port>\d+)\s+(?<dest_port>\d+)"
| stats count as Attempts dc(dest_port) as Unique_Ports values(dest_port) as Targeted_Ports by src_ip dest_ip action
| where Unique_Ports >= 3
```

**Explanation:**
- `sourcetype=pfirewall` selects Windows Firewall logs.
- `rex` extracts information from raw firewall events.
- `stats count` calculates the number of attempts.
- `dc(dest_port)` counts unique destination ports.
- `values(dest_port)` lists the targeted ports.
- `where Unique_Ports >= 3` displays groups involving three or more unique destination ports
