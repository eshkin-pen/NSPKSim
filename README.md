# Tiny ISO 8583 Issuer Host Simulator


A lightweight ISO 8583 Issuer Host Simulator written in Go, designed for testing acquirer gateways and payment switches. Built on top of moov-io/iso8583, it supports both TCP client and server modes, configurable rule-based response routing, simulated processing latency, and detailed subfield traffic logging.

**Features**

- Dual Operation Modes: Run as a TCP client (with automatic reconnection and initial 0800 Sign-On) or as a TCP server accepting incoming acquirer connections.
- Supported Message Types (MTI):
    - 0100 -> 0110 (Authorization Request / Response)
    - 0200 -> 0210 (Financial Request / Response)
    - 0400 / 0420 -> 0410 (Reversal Request & Advice / Response)
    - 0800 -> 0810 (Network Management / Echo & Sign-On)
- Rule-Based Response Routing: Override response codes (DE 39), customize latency, or simulate timeouts (drop_response) based on exact PAN, BIN prefix (*), or transaction amount (DE 4).
- Traffic & Hex Dump Logging: Logs raw hex packets alongside parsed Data Elements and subfields to both stdout and a log file, with optional PCI DSS-style PAN masking.

**Prerequisites**

- Go 1.21 or newer

**Installation**

1. Clone or navigate to the project directory

```bash
cd NSPKSim
```

2. Download dependencies
```bash
go mod tidy
```

3. Build the executable
```bash
go build -o NSPKSim .
```

**Configuration**

On first launch, if config.json does not exist, the simulator automatically creates a default configuration file. You can also specify a custom path using the -config flag:
```bash
./NSPKSim -config custom_config.json
```

Example config.json

```json
{
  "mode": "client",
  "listen_addr": ":8583",
  "target_addr": "127.0.0.1:8583",
  "reconnect_interval_sec": 5,
  "response_delay_ms": 200,
  "log_file": "iso8583_traffic.log",
  "send_sign_on": true,
  "forwarding_inst_id": "400001",
  "default_response_code": "00",
  "mask_pan": true,
  "rules": [
    {
      "name": "Insufficient funds on 51.00",
      "amount": "000000005100",
      "response_code": "51"
    },
    {
      "name": "Decline specific test card",
      "pan": "2200120000000005",
      "response_code": "05"
    },
    {
      "name": "Decline BIN range",
      "pan": "220099*",
      "response_code": "14"
    },
    {
      "name": "Simulate issuer timeout on 99.99",
      "amount": "000000009999",
      "drop_response": true
    },
    {
      "name": "Slow response (3s) on 30.00",
      "amount": "000000003000",
      "response_code": "00",
      "delay_ms": 3000
    }
  ]
}
```

**Configuration Parameters**


|Parameter	|Type	|Description |
|-----------|-------|------------|
|mode     |string	|Operation mode: "client" or "server".
|listen_addr    |string	|Local TCP address and port to bind in "server" mode (e.g., ":8583")
|target_addr    |string	|Remote gateway host:port to connect to in "client" mode.|
|reconnect_interval_sec    |int  |Delay in seconds before reconnecting after a dropped connection ("client" mode).|
|response_delay_ms    |int	|Default simulated processing latency in milliseconds before sending a response.|
|log_file    |string	|Output file path for ISO 8583 traffic logs.|
|send_sign_on    |bool	|Sends an 0800 (DE 70 = 001) Sign-On message immediately after connecting ("client" mode).|
|forwarding_inst_id| string | DE 33 value for 0800/0810|
|default_response_code    |string	|Fallback DE 39 response code when no routing rule matches (default "00").|
|mask_pan    |bool	|Masks DE 2 (PAN) in logs (123456******1234) when true.|
|rules    |array	|Ordered list of routing rules evaluated top-to-bottom on 0100 and 0200 requests.|

**Configuration Parameters**

Routing Rule Fields

- name: Descriptive label printed in the log when the rule triggers.
- pan (optional): Exact PAN match or prefix match ending with * (e.g., "220099*").
- amount (optional): Exact 12-digit transaction amount from DE 4 (e.g., "000000005100").
- response_code (optional): Custom 2-character DE 39 code to return.
- delay_ms (optional): Overrides response_delay_ms for matching transactions.
- drop_response (optional): When true, discards the response without replying to test acquirer timeout handling.

**Logging Format**

All incoming and outgoing packets are written to iso8583_traffic.log with microsecond timestamps, raw hex dumps (including the 2-byte MLI header), and parsed fields:
```text
=== [INCOMING] 127.0.0.1:8583 | Total Bytes: 214 ===
RAW HEX: 00d430313030...
  MTI : 0100
  DE 002: 220012******3456
  DE 003: 000000
  DE 004: 000000005100
  DE 011: 123456
  DE 048.01 : ABC
  DE 061.01 : 0
  DE 063.1: 0001
  DE 063.2: 0000123456789012
  DE 063.3: AAA
====================================================
```
