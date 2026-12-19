# Packet Analyzer

A multithreaded C++ deep packet inspection engine for replaying captures and inspecting rule decisions. The question I tested: **does changing the worker count change which packets pass?** Fifty replays of one 77,000-record capture across five worker counts produced one decision digest. That is repeatability on a known fixture, not a production guarantee.

[Run the offline smoke test](#quick-start-offline-replay) · [See the release gates](./RELEASE_GATE_MATRIX.md) · [Cross-platform CI](https://github.com/namann5/Packet_analyzer/actions/runs/50255349521)

## Quick start: offline replay

With a C++17 compiler, Meson, and Ninja installed, run this from the repository root:

```sh
meson setup build -Dtests=true
meson compile -C build
meson test -C build engine_smoke --print-errorlogs
```

Expected: the `engine_smoke` test passes and writes the filtered capture to `build/output_test.pcap`. This uses the repository’s `test_dpi.pcap` fixture and needs no network interface or capture privileges. It is a smoke test, not the 50-run matrix. For the per-record decision regression, install Python 3 before configuring and run `meson test -C build replay_decisions --print-errorlogs`.

[Full build options](#10-building-and-running) · [Reading the output](#11-understanding-the-output)

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP / live NIC) → [DPI Engine] → Filtered Traffic
                                         ↓
                          - Identifies apps (YouTube, Facebook, etc.)
                          - Blocks based on rules
                          - Persistent JSON rules + CLI (Track A)
                          - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
│  OR live    │     │ - Classify  │     └─────────────┘
│  interface  │     │ - Block     │
│  (-i eth0)  │     │ - Report    │
└─────────────┘     └─────────────┘
```

### Build/Entry Points

The **modular engine** (`main_dpi.cpp` + `include/`+`src/`) is the one built by Meson.
The legacy standalone versions exist for reference only and are **not** built:

| Entry point | File | Use Case |
|---------|------|----------|
| Engine (multi-threaded, Track A) | `src/main_dpi.cpp` | Production — file replay + live capture, JSON rules |
| Rules CLI | `src/dpi_cli.cpp` | Persistent rule CRUD (add/del/list/enable/import/export) |
| Simple viewer (legacy) | `src/main_working.cpp` | Learning, small captures |
| Self-contained MT (legacy) | `src/dpi_mt.cpp` | Historical reference, not in the build |

---

## 4. File Structure

```
packet_analyzer/
├── include/                    # Header files (declarations)
│   ├── pcap_reader.h          # PCAP file reading
│   ├── packet_parser.h        # Network protocol parsing
│   ├── sni_extractor.h        # TLS/HTTP inspection
│   ├── types.h                # Data structures (FiveTuple, AppType, etc.)
│   ├── rule_manager.h         # Blocking rules (multi-threaded)
│   ├── rules_store.h          # Persistent JSON rules store (Track A)
│   ├── connection_tracker.h   # Flow tracking (multi-threaded)
│   ├── load_balancer.h        # LB thread (multi-threaded)
│   ├── fast_path.h            # FP thread (multi-threaded)
│   ├── thread_safe_queue.h    # Thread-safe queue
│   ├── capture_source.h       # FileCapture + LiveCapture (Track A)
│   └── dpi_engine.h           # Main orchestrator
│
├── src/                        # Implementation files
│   ├── pcap_reader.cpp        # PCAP file handling
│   ├── capture_source.cpp     # File/live capture abstraction (Track A)
│   ├── packet_parser.cpp      # Protocol parsing
│   ├── sni_extractor.cpp      # SNI/Host extraction
│   ├── types.cpp              # Helper functions
│   ├── rule_manager.cpp       # Rule enforcement
│   ├── rules_store.cpp        # JSON persistence (Track A)
│   ├── dpi_cli.cpp            # ★ dpi_cli — rules CRUD CLI (Track A) ★
│   ├── dpi_engine.cpp         # DPIEngine orchestrator
│   ├── main_dpi.cpp           # ★ BUILDABLE ENGINE MAIN ★
│   ├── main_working.cpp       # Legacy single-threaded version
│   ├── dpi_mt.cpp             # Legacy self-contained multi-threaded version
│   └── main.cpp               # Legacy packet viewer
│
├── meson.build                # Build system (Meson)
├── meson_options.txt          # Meson toggles (-Dlive_capture, -Dtests)
├── .github/workflows/         # CI (3-OS matrix + live-capture job)
├── generate_test_pcap.py      # Creates test data
├── test_dpi.pcap              # Sample capture with various traffic
└── README.md                  # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.cpp`:

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```cpp
while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.incl_len)
3. Return false when no more packets

### Step 3: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

**What happens (in packet_parser.cpp):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac  = "00:11:22:33:44:55"
parsed.dest_mac = "aa:bb:cc:dd:ee:ff"
parsed.src_ip   = "192.168.1.100"
parsed.dest_ip  = "172.217.14.206"
parsed.src_port = 54321
parsed.dest_port = 443
parsed.protocol = 6 (TCP)
parsed.has_tcp  = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```cpp
FiveTuple tuple;
tuple.src_ip = parseIP(parsed.src_ip);
tuple.dst_ip = parseIP(parsed.dest_ip);
tuple.src_port = parsed.src_port;
tuple.dst_port = parsed.dest_port;
tuple.protocol = parsed.protocol;

Flow& flow = flows[tuple];  // Get or create
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```cpp
// For HTTPS traffic (port 443)
if (pkt.tuple.dst_port == 443 && pkt.payload_length > 5) {
    auto sni = SNIExtractor::extract(payload, payload_length);
    if (sni) {
        flow.sni = *sni;                    // "www.youtube.com"
        flow.app_type = sniToAppType(*sni); // AppType::YOUTUBE
    }
}
```

**What happens (in sni_extractor.cpp):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```cpp
   // In types.cpp
   if (sni.find("youtube") != std::string::npos) {
       return AppType::YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```cpp
if (rules.isBlocked(tuple.src_ip, flow.app_type, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```cpp
// Check IP blacklist
if (blocked_ips.count(src_ip)) return true;

// Check app blacklist
if (blocked_apps.count(app)) return true;

// Check domain blacklist (substring match)
for (const auto& dom : blocked_domains) {
    if (sni.find(dom) != std::string::npos) return true;
}

return false;
```

### Step 7: Forward or Drop

```cpp
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet to output file
    output.write(packet_header);
    output.write(packet_data);
}
```

### Step 8: Generate Report

After processing all packets:
```cpp
// Count apps
for (const auto& [tuple, flow] : flows) {
    app_stats[flow.app_type]++;
}

// Print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`dpi_mt.cpp`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```cpp
// Main thread reads PCAP
while (reader.readNextPacket(raw)) {
    Packet pkt = createPacket(raw);
    
    // Hash to select Load Balancer
    size_t lb_idx = hash(pkt.tuple) % num_lbs;
    
    // Push to LB's queue
    lbs_[lb_idx]->queue().push(pkt);
}
```

#### Step 2: Load Balancer Thread

```cpp
void LoadBalancer::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Hash to select Fast Path
        size_t fp_idx = hash(pkt.tuple) % num_fps_;
        
        // Push to FP's queue
        fps_[fp_idx]->queue().push(pkt);
    }
}
```

#### Step 3: Fast Path Thread

```cpp
void FastPath::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Look up flow (each FP has its own flow table)
        Flow& flow = flows_[pkt.tuple];
        
        // Classify (SNI extraction)
        classifyFlow(pkt, flow);
        
        // Check rules
        if (rules_->isBlocked(pkt.tuple.src_ip, flow.app_type, flow.sni)) {
            stats_->dropped++;
        } else {
            // Forward: push to output queue
            output_queue_->push(pkt);
        }
    }
}
```

#### Step 4: Output Writer Thread

```cpp
void outputThread() {
    while (running_ || output_queue_.size() > 0) {
        auto pkt = output_queue_.pop();
        
        // Write to output file
        output_file.write(packet_header);
        output_file.write(pkt.data);
    }
}
```

### Thread-Safe Queue

The magic that makes multi-threading work:

```cpp
template<typename T>
class TSQueue {
    std::queue<T> queue_;
    std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    
    void push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(item);
        not_empty_.notify_one();  // Wake up waiting consumer
    }
    
    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [&]{ return !queue_.empty(); });
        T item = queue_.front();
        queue_.pop();
        return item;
    }
};
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `mutex`: Only one thread can access at a time
- `condition_variable`: Efficient waiting (no busy-loop)

---

## 7. Deep Dive: Each Component

### pcap_reader.h / pcap_reader.cpp

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```cpp
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 identifies PCAP
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    uint32_t snaplen;        // Max packet size captured
    uint32_t network;        // 1 = Ethernet
};

struct PcapPacketHeader {
    uint32_t ts_sec;         // Timestamp (seconds)
    uint32_t ts_usec;        // Timestamp (microseconds)
    uint32_t incl_len;       // Bytes saved in file
    uint32_t orig_len;       // Original packet size
};
```

**Key functions:**
- `open(filename)`: Open PCAP, validate header
- `readNextPacket(raw)`: Read next packet into buffer
- `close()`: Clean up

### packet_parser.h / packet_parser.cpp

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```cpp
bool PacketParser::parse(const RawPacket& raw, ParsedPacket& parsed) {
    parseEthernet(...);  // Extract MACs, EtherType
    parseIPv4(...);      // Extract IPs, protocol, TTL
    parseTCP(...);       // Extract ports, flags, seq numbers
    // OR
    parseUDP(...);       // Extract ports
}
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Your computer might use little-endian. We use `ntohs()` and `ntohl()` to convert:
```cpp
// ntohs = Network TO Host Short (16-bit)
uint16_t port = ntohs(*(uint16_t*)(data + offset));

// ntohl = Network TO Host Long (32-bit)
uint32_t seq = ntohl(*(uint32_t*)(data + offset));
```

### sni_extractor.h / sni_extractor.cpp

**Purpose:** Extract domain names from TLS and HTTP

**For TLS (HTTPS):**
```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, 
    size_t length
) {
    // 1. Verify TLS record header
    // 2. Verify Client Hello handshake
    // 3. Skip to extensions
    // 4. Find SNI extension (type 0x0000)
    // 5. Extract hostname string
}
```

**For HTTP:**
```cpp
std::optional<std::string> HTTPHostExtractor::extract(
    const uint8_t* payload,
    size_t length
) {
    // 1. Verify HTTP request (GET, POST, etc.)
    // 2. Search for "Host: " header
    // 3. Extract value until newline
}
```

### types.h / types.cpp

**Purpose:** Define data structures used throughout

**FiveTuple:**
```cpp
struct FiveTuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    
    bool operator==(const FiveTuple& other) const;
};
```

**AppType:**
```cpp
enum class AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    // ... more apps
};
```

**sniToAppType function:**
```cpp
AppType sniToAppType(const std::string& sni) {
    if (sni.find("youtube") != std::string::npos) 
        return AppType::YOUTUBE;
    if (sni.find("facebook") != std::string::npos) 
        return AppType::FACEBOOK;
    // ... more patterns
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, size_t length
) {
    // Check TLS record header
    if (payload[0] != 0x16) return std::nullopt;  // Not handshake
    if (payload[5] != 0x01) return std::nullopt;  // Not Client Hello
    
    size_t offset = 43;  // Skip to session ID
    
    // Skip Session ID
    uint8_t session_len = payload[offset];
    offset += 1 + session_len;
    
    // Skip Cipher Suites
    uint16_t cipher_len = readUint16BE(payload + offset);
    offset += 2 + cipher_len;
    
    // Skip Compression Methods
    uint8_t comp_len = payload[offset];
    offset += 1 + comp_len;
    
    // Read Extensions Length
    uint16_t ext_len = readUint16BE(payload + offset);
    offset += 2;
    
    // Search for SNI extension
    size_t ext_end = offset + ext_len;
    while (offset + 4 <= ext_end) {
        uint16_t ext_type = readUint16BE(payload + offset);
        uint16_t ext_data_len = readUint16BE(payload + offset + 2);
        offset += 4;
        
        if (ext_type == 0x0000) {  // SNI!
            // Parse SNI structure
            uint16_t sni_len = readUint16BE(payload + offset + 3);
            return std::string(
                (char*)(payload + offset + 5), 
                sni_len
            );
        }
        
        offset += ext_data_len;
    }
    
    return std::nullopt;  // SNI not found
}
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

---

## 10. Building and Running

### Prerequisites

- **Meson** + **Ninja** (package manager or `pip install meson ninja`)
- **C++17 compiler** — GCC, Clang, or MSVC
- **Linux live capture (optional):** `sudo apt install libpcap-dev` (or distro equivalent); then pass `-Dlive_capture=true` to meson

### Build

```bash
meson setup build                # configure (release by default)
meson compile -C build           # build dpi_engine + dpi_cli + packet_analyzer
```

Enable live capture (requires libpcap):
```bash
meson setup build -Dlive_capture=true
meson compile -C build
```

Run tests (included in CI):
```bash
meson test -C build
# → engine_smoke        (replay test_dpi.pcap with --block-app YouTube)
# → rules_cli_persistence (dpi_cli add-rule, verify file written)
```

### Running the Engine

**File replay (original mode):**
```bash
build/dpi_engine test_dpi.pcap output.pcap --block-app YouTube
```

**Live capture from an interface (Linux/libpcap or Windows/Npcap):**
```bash
build/dpi_engine -i eth0 -o live.pcap --block-app YouTube --pcap-buffer 16 --duration 60
```

On Windows, use the interface name printed by `build\\dpi_engine.exe -l`
(Npcap device names are typically shown as `\\Device\\NPF_{...}`). The capture
buffer defaults to 2 MiB; increase `--pcap-buffer <MiB>` when the CAPTURE
STATISTICS report shows drops under load. `--duration <sec>` is useful for
bounded scripts and benchmarks; omit it to run until Ctrl+C.

**List available interfaces:**
```bash
build/dpi_engine -l
```

**Load persistent rules at startup:**
```bash
build/dpi_engine -i eth0 -o live.pcap --rules rules.json
```

**Thread tuning:**
```bash
build/dpi_engine input.pcap output.pcap --lbs 2 --fps 2
# 2 LBs × 2 FPs = 4 FP processing threads
```

### Security Engine Options (Track B)

#### URLhaus Malicious Domain Blocklist
The engine inspects extracted DNS query names, TLS SNIs, and HTTP Host headers against an in-memory bounded domain trie and IP set.
- **On-demand download:**
  ```bash
  build/dpi_engine input.pcap output.pcap --download-urlhaus
  ```
  Fetches the latest online blocklist from `https://urlhaus.abuse.ch/downloads/text/`.
- **Periodic refresh interval & memory bounds:**
  ```bash
  build/dpi_engine -i eth0 -o live.pcap --download-urlhaus --urlhaus-refresh 3600 --urlhaus-max-size 75000
  ```
  `--urlhaus-refresh <sec>` re-fetches blocklist in the background; `--urlhaus-max-size <n>` bounds trie capacity (default: 50,000).
- **Offline fallback & safety guards:**
  - When offline or unreachable, falls back seamlessly to `data/urlhaus_sample.txt` or `data/urlhaus_test_sample.txt`.
  - Checks header `# Generated at:` and filesystem modification time, issuing a warning if the list is older than 7 days.
  - Automatically filters bare TLDs, single labels, RFC1918 private/loopback IPs, and popular platform roots (`google.com`, `github.com`, `microsoft.com`, etc.) to prevent false positives.

#### VPN & Tunneled Traffic Detection
Detects WireGuard (UDP:51820 initial handshake), OpenVPN (TCP/UDP:1194 opcodes & HMAC), IPSec (IP proto 50/51 ESP/AH), and curated VPN IP ranges.
- **Action Policy (`block` vs `flag-only`):**
  - **Block mode:** Drops packets, terminates flow, and records block reason `VPN_DETECTED`:
    ```bash
    build/dpi_engine input.pcap output.pcap --vpn-action block
    # Or using shorthand:
    build/dpi_engine input.pcap output.pcap --block-vpn
    ```
  - **Flag-only mode (default):** Forwards packets, tags connection `CLASSIFIED`, and surfaces telemetry alert without incrementing blocked count:
    ```bash
    build/dpi_engine input.pcap output.pcap --vpn-action flag-only
    # Or using shorthand:
    build/dpi_engine input.pcap output.pcap --flag-vpn
    ```
- **Environment variables:**
  - `VPN_ACTION=block` or `VPN_ACTION=flag-only`
  - `DASHBOARD_BLOCK_VPN=1` (legacy compatibility for block mode)
- **Curated CIDR Range List (`data/vpn_ranges.json`):**
  Includes verified subnets for Mullvad, ProtonVPN, NordVPN, Surfshark, IVPN, Tor Exit nodes, and default tunnel subnets (10.8.0.0/24, 10.66.66.0/24).
  To update provider ranges, append or edit entries in `data/vpn_ranges.json`:
  ```json
  {
    "provider": "ProviderName",
    "protocol": "WireGuard|OpenVPN|Multi",
    "ranges": ["203.0.113.0/24", "198.51.100.0/22"],
    "updated_at": "YYYY-MM-DD",
    "notes": "Verified public exit gateways"
  }
  ```
- **No Double-Counting:** The dashboard cleanly isolates `security_alert` notification events from `app_classified` flow accounting, guaranteeing metrics in `vpn_detections` and `blocked_reasons.VPN_DETECTED` remain accurate.


### Managing Rules (dpi_cli)

The `dpi_cli` tool persists rules to a JSON file so they survive across restarts:

```bash
# Add a blocking rule
build/dpi_cli add-rule --type app --value YouTube
build/dpi_cli add-rule --type domain --value '*.tiktok.com'
build/dpi_cli add-rule --type ip --value 10.0.0.50 --note "known scanner"
build/dpi_cli add-rule --type port --value 443 --disabled

# List all rules (or filter by type)
build/dpi_cli list-rules
build/dpi_cli list-rules --type domain

# Enable / disable / delete
build/dpi_cli disable 3
build/dpi_cli enable 3
build/dpi_cli del-rule 3

# Import / export rule sets
build/dpi_cli import old_rules.json
build/dpi_cli export new_rules.json

# Use a custom store file
build/dpi_cli --store my_rules.json add-rule --type port --value 22
```

### Running the Web Dashboard (Track C)

The Web Dashboard monitors traffic, active connections, blocked rules, and security anomalies in real time with Chart.js visualization and HTML/PDF report export.

1. **Install Python dependencies:**
```bash
pip install -r dashboard/requirements.txt
```

2. **Launch the Dashboard server (UI on port 8000, IPC socket on port 9000):**
```bash
uvicorn dashboard.server:app --host 127.0.0.1 --port 8000
```
> [!NOTE]
> By default, the dashboard binds to localhost (`127.0.0.1`). If binding to all interfaces (`--host 0.0.0.0`) in a network deployment, ensure appropriate reverse-proxy (e.g. Nginx/Caddy) with authentication and TLS encryption is configured to protect traffic telemetry and report export endpoints.

Then open `http://localhost:8000` in your web browser.

#### Dashboard security and environment variables

The dashboard binds to `127.0.0.1` by default. Keep it local unless you put it
behind a hardened reverse proxy. Copy `.env.example` to `.env` and set only the
values you need. The `.env` file is ignored by git.

| Variable | Purpose | Default |
|---|---|---|
| `DASH_API_TOKEN` | Required for rule mutations via `X-API-Token` or bearer authorization | unset (mutations unavailable) |
| `DASH_MODE` | Set to `production` behind a TLS reverse proxy, including proxies that connect over loopback | Local development on loopback |
| `DASH_READER_PASSWORD` | HTTP Basic password for username `reader` on protected HTTP and WebSocket connections | Protected reads denied when unset |
| `DPI_IPC_KEY` | Independent, randomly generated secret shared by the engine and dashboard for signed loopback telemetry. Set it in both service environments. | Production listener denies unsigned sessions |

For authenticated rule management, send the reader's Basic credentials and the independent writer token in `X-API-Token`. Protect both service environments with OS permissions. The dashboard sends a fresh challenge per IPC connection. Each signed frame covers that challenge, a frame counter and the original JSON bytes. IPC uses IPv4 loopback and assumes trusted ownership of the listener port. The payload travels in clear text. Windows uses CNG, macOS uses CommonCrypto and authenticated Linux builds require libcrypto at configure time.

For offline QA, `dpi_engine input.pcap output.pcap --verbose` writes tab-separated `DECISION` rows to standard error. Columns are the row tag, zero-based input record number, directional flow, application, packet anomaly verdict, matched rule bytes in hex, action, reason and disposition. Sort by record number when comparing runs. IDs are scoped to one capture and include records rejected by the packet parser.
| `DASH_DEMO_MODE` | Set to 1 to generate and persist synthetic events while disconnected | off |
| `DASH_CORS_ORIGINS` | Comma-separated allowed browser origins | localhost origins |
| `LLM_PROVIDER` | `groq` or `ollama` | `groq` |
| `LLM_MODEL` | Provider model id override | provider default |
| `GROQ_API_KEY` | Groq API key (never commit) | unset |
| `GROQ_MODEL` | Groq model id if `LLM_MODEL` is unset | `llama-3.1-8b-instant` |
| `OLLAMA_BASE_URL` | Ollama OpenAI-compatible base URL | `http://localhost:11434/v1` |
| `OLLAMA_MODEL` | Ollama model id if `LLM_MODEL` is unset | `llama3.1` |

When `DASH_API_TOKEN` is set, rule mutations such as `POST /api/rules`,
`DELETE /api/rules/{id}`, and `POST /api/rules/approve` require the token.
Read-only endpoints remain open on localhost.

3. **Stream live traffic or PCAP replay from C++ Engine to Dashboard:**
```bash
# Stream stats during file replay:
build/dpi_engine input.pcap output.pcap --export-stats 9000

# Stream stats during live network capture:
build/dpi_engine -i eth0 -o live.pcap --rules rules.json --export-stats 9000
```

4. **Run Dashboard test suite:**
```bash
pytest dashboard/test_dashboard.py dashboard/test_api_fixes.py
```

### AI Analyst Agent

`ai_agent.py` exposes `/api/ai/ask` and read-only AI endpoints. It uses Groq by
default and falls back to a deterministic Python analyst when the LLM is
unavailable. The health endpoint reports the real provider/model and whether the
LLM is reachable instead of always returning healthy.

```bash
# Groq (default)
set GROQ_API_KEY=...
set LLM_MODEL=llama-3.1-8b-instant

# Local Ollama
set LLM_PROVIDER=ollama
set LLM_MODEL=llama3.1
```

If the configured Groq model is not available to the key, `/api/ai/health`
returns `degraded` with the available Llama model names. The agent never applies
a rule automatically: AI suggestions are stored as pending suggestions and need
explicit human approval.

### Windows live capture (Npcap)

Live capture requires the Npcap runtime and the Npcap SDK. The Meson build fails
fast when `-Dlive_capture=true` is requested without the SDK instead of silently
building without capture support.

```powershell
# Install Npcap runtime (with "WinPcap API-compatible mode" during install)
# Download the Npcap SDK and extract it, for example to C:\dev\npcap-sdk

# In an x64 Native Tools Command Prompt, from the repo root:
meson setup build-live -Dtests=true -Dlive_capture=true -Dnpcap_sdk=C:\dev\npcap-sdk
meson compile -C build-live

# Run as Administrator so Npcap can open the adapter:
build-live\dpi_engine.exe -i "\Device\NPF_{...}" --duration 30 -o live.pcap
```

If you already configured a build directory, reconfigure it with
`meson setup --reconfigure build -Dlive_capture=true -Dnpcap_sdk=C:\dev\npcap-sdk`.
See `WINDOWS_SETUP.md` for the complete step-by-step version.

### Creating Test Data

```bash
python3 generate_test_pcap.py   # creates test_dpi.pcap with sample traffic
```

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP1 processed:               0                              ║
║   FP2 processed:               0                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```cpp
   // In types.cpp
   if (sni.find("twitch") != std::string::npos)
       return AppType::TWITCH;
   ```

2. **Add Bandwidth Throttling**
   ```cpp
   // Instead of DROP, delay packets
   if (shouldThrottle(flow)) {
       std::this_thread::sleep_for(10ms);
   }
   ```

3. **Add Live Statistics Dashboard**
   ```cpp
   // Separate thread printing stats every second
   void statsThread() {
       while (running) {
           printStats();
           sleep(1);
       }
   }
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)

5. **Add Persistent Rules**
   - Save rules to file
   - Load on startup

### Phase 3 - planned, not implemented

Machine learning is **not implemented** in this codebase. There is no trained
classifier, anomaly model, or ML runtime in the build. Phase 3 is planned work:

- Optional flow-feature export and offline model training.
- A documented inference interface behind the existing engine/dashboard.
- Evaluation against the current rule-based detectors before any claim of ML
  accuracy.

Until then, the project should be described as rule-based DPI plus statistical
anomaly detection, not as a machine-learning system.

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connections
4. **Multi-threaded Architecture** - Scaling with thread pools
5. **Producer-Consumer Pattern** - Thread-safe queues
6. **Persistent Rules** (Track A) - JSON-backed rule store + `dpi_cli` CRUD, survive restarts
7. **Live Capture** (Track A) - libpcap interface capture with same processing pipeline
8. **Cross-platform CI** - 3-OS matrix (Linux, macOS, Windows) + live-capture job

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing network operators to identify and control application usage.

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`main_working.cpp`) to understand the concepts, then move to the multi-threaded version (`dpi_mt.cpp`) to see how parallelism is added.

Happy learning! 🚀
