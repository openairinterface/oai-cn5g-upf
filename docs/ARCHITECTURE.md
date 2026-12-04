# OAI UPF — Target Architecture

Status: **proposal** — the target the refactoring in
[REFACTORING_PLAN.md](REFACTORING_PLAN.md) moves the code towards.

## 1. Goal

The UPF is split into two parts with one contract between them:

- **Control** — flavour-agnostic. Loads and validates the configuration,
  starts the configured datapath flavour, terminates N4/PFCP, owns the PFCP
  session state (create / update / remove of PDR, FAR, QER, URR, BAR, MAR),
  allocates SEIDs and F-TEIDs, and talks to the NRF.
- **Datapath** — moves packets. Three **independent** flavours:
  `simple_switch`, `ebpf` (XDP + TC) and `dpdk`.

Hard rules:

1. A flavour never includes a header of another flavour.
2. Control never includes a header of a flavour — only the datapath API.
3. PFCP IEs are parsed and applied **once**, in control. A flavour receives
   an already-validated, flavour-neutral description of the session.
4. Only the composition root (`app/`) knows the concrete flavours.

## 2. Why — what is wrong today

Measured on `feature/dpdk-datapath` (include graph between folders):

| Problem | Evidence |
|---|---|
| The PFCP session model lives inside a flavour | `pfcp_session.hpp`, `pfcp_pdr.hpp`, `pfcp_far.hpp`… are in `simpleswitch/` and included by `control/`, `user/` (eBPF) and `dpdk/` |
| The model contains packet processing | `pfcp_pdr::look_up_pack_in_access/core`, `pfcp_far::apply_forwarding_rules(iphdr*)`, `pfcp_pdr::buffering_requested` |
| PFCP handling is duplicated | `pfcp_switch` (simple-switch + eBPF) and `DpdkDatapath::ApplyCreateIes` (DPDK) both apply IEs |
| PFCP handling lives in a flavour | `pfcp_switch` calls the eBPF `SessionManager` when `enable_bpf_datapath` is set |
| DPDK depends on eBPF | `dpdk/` includes `SessionManager.h`, `RuleConverter.h` (BPF structs), `sdf_types.h` (BPF kernel header) |
| "Control" is eBPF-specific | `control/SessionProgramManager`, `RuleConverter`, `SessionManager` program BPF maps |
| Neutral code emits flavour types | `SdfFilterParser` produces `struct sdf_filtr` from the BPF headers |
| Features are split across flavours inside one class | `framed_routing/FramedRouting` mixes IE parsing (neutral), kernel routes (simple-switch) and BPF keys (eBPF) |
| Two overlapping interfaces | `IUpfDatapath` (raw N4 messages) and `IDatapathBackend` (`pfcp_session`) |
| Shared protocol headers live in the BPF tree | `kernel/protocols/{ip,gtpu,udp,eth}.h` used by `gtpv1u/`, `simpleswitch/`, `common/` |
| Global state | `upf_cfg`, `pfcp_switch_inst`, `g_net_cfg`, `session_manager` reached via `extern` from flavours |
| Global include paths | `include_directories()` in every CMakeLists makes every header visible to every target, so nothing stops a wrong include |

The framed-routing feature showed the cost: the route sync existed only in
`CreatePipeline()` while OAI's SMF sends the Framed-Route in a Session
Modification, the BPF map key type disagreed with userspace, and the sources
ended up duplicated in two folders.

## 3. Target layout

```
src/
├── common/ common-src/ itti/ udp/ pfcp/ gtpv1u/   platform (unchanged for now)
└── upf_app/
    ├── app/                    composition root: main wiring, flavour factory
    ├── net/                    protocol headers (eth, ip, udp, gtpu) — C, BPF-safe
    ├── model/                  flavour-neutral session model (data only)
    ├── control/
    │   ├── config/             config loading + validation, DatapathFlavour
    │   ├── n4/                 N4 endpoint, PFCP association, message handlers
    │   ├── session/            SessionService: applies PFCP IEs to the model
    │   └── nrf/                NRF registration / heartbeat
    └── datapath/
        ├── api/                the contract (interfaces + plain types only)
        ├── common/             neutral helpers any flavour may use
        ├── simple_switch/
        ├── ebpf/
        │   ├── bpf/            kernel programs (today kernel/xdp, kernel/tc, …)
        │   ├── loader/         skeleton loading, map wrappers (today user/)
        │   └── programming/    model -> BPF maps (today SessionProgramManager…)
        └── dpdk/
```

## 4. Dependency rules

Each box is its own CMake library. An arrow means "may include / link".

```mermaid
graph TD
  app --> control
  app --> simple_switch
  app --> ebpf
  app --> dpdk
  control --> api[datapath/api]
  control --> model
  simple_switch --> dpcommon[datapath/common]
  ebpf --> dpcommon
  dpdk --> dpcommon
  simple_switch --> api
  ebpf --> api
  dpdk --> api
  dpcommon --> api
  api --> model
  simple_switch --> net
  ebpf --> net
  dpdk --> net
  model --> platform
  control --> platform
```

| Library | May depend on | Must never depend on |
|---|---|---|
| `net` | nothing (C, no libc — usable from BPF) | everything else |
| `model` | platform (3GPP IE types from `common-src`) | control, datapath |
| `datapath/api` | `model` | control, any flavour |
| `datapath/common` | `api`, `model`, `net`, platform | control, any flavour |
| `datapath/<flavour>` | `api`, `datapath/common`, `model`, `net`, platform | control, **other flavours** |
| `control` | `api`, `model`, platform | any flavour |
| `app` | everything | — |

`datapath/common` is how flavours share code (next-hop / ARP resolution, NIC
information, the SDF filter parser) without depending on each other. Code
moves there only when it produces flavour-neutral output: `SdfFilterParser`
must return a neutral `model::SdfFilter`, and each flavour converts it to its
own representation (`struct sdf_filtr` for eBPF, ACL rules for DPDK).

Enforcement: no global `include_directories()`; each library declares its
public headers with `target_include_directories(... PUBLIC ...)` and its
dependencies with `target_link_libraries(... PRIVATE ...)`. A forbidden
include then fails to compile. A CI script checks the include graph as a
second line of defence (plan, phase 0).

## 5. The model

`model/` holds plain data types — no I/O, no packet handling, no BPF/DPDK
types:

- `Session` — local SEID, CP F-SEID, PDU type (IP / Ethernet), and vectors of
  `Pdr`, `Far`, `Qer`, `Urr`, `Bar`, `Mar`.
- Rule types reuse the 3GPP IE structs from `common-src`
  (`pfcp::pdi`, `pfcp::forwarding_parameters`, …), which are already neutral.
- Derived, pre-parsed values so no flavour re-parses strings:
  `SdfFilter` (parsed flow description), `FramedRoute {ipv4 prefix, length}`
  (parsed and validated once — see the framed-routing fixes).
- `SessionSnapshot` — an immutable copy of a session handed to the datapath.

What moves out of today's `pfcp_*` classes:

| Today | Target |
|---|---|
| fields, `get/set`, `create/update/remove` IE handling | `model/` (data) + `control/session/` (IE logic) |
| `look_up_pack_in_access/core`, `apply_forwarding_rules`, buffering | `datapath/simple_switch/` |

## 6. The datapath API

`datapath/api/` contains only interfaces and plain structs:

```cpp
namespace upf::dp {

struct Capabilities {
  bool qer = false, urr = false, bar = false, mar = false;
  bool eth_pdu = false, framed_routing = false;
  uint32_t max_sessions = 0, max_pdrs_per_session = 0;
};

// Failure of one rule, mapped by control to a PFCP cause / Failed Rule ID.
struct ApplyResult {
  bool ok = true;
  model::RuleType failed_rule_type{};
  uint32_t failed_rule_id = 0;
  uint8_t cause = 0;
  std::string detail;
};

// Cumulative counters of one URR since it was installed. Never reset by
// the datapath: control keeps the baseline of each measurement window.
struct UsageCounters {
  uint64_t ul_bytes = 0, dl_bytes = 0, ul_packets = 0, dl_packets = 0;
  uint64_t dropped_dl_bytes = 0, dropped_dl_packets = 0;
  uint64_t first_packet_ns = 0, last_packet_ns = 0;  // CLOCK_MONOTONIC
};

// What control asks the datapath to enforce for one URR.
struct UsageLimit {
  // Raise one event when a counter reaches its watermark; 0 = not armed.
  // Control sets each to min(window baseline + threshold, quota).
  uint64_t ul_watermark = 0, dl_watermark = 0, total_watermark = 0;
  bool block = false;  // drop the URR's traffic (quota exhausted)
};

// Upcalls from the datapath to control (DDN, usage reporting).
class IDatapathEvents {
 public:
  virtual ~IDatapathEvents() = default;
  virtual void OnDownlinkData(uint64_t seid, uint16_t pdr_id) = 0;
  // A volume of the URR reached its watermark (threshold or quota).
  virtual void OnUsageLimitReached(uint64_t seid, uint32_t urr_id) = 0;
};

class IDatapath {
 public:
  virtual ~IDatapath() = default;
  virtual std::string_view Name() const = 0;
  virtual Capabilities GetCapabilities() const = 0;
  virtual void Start(IDatapathEvents& events) = 0;
  virtual void Stop() = 0;

  // Create or modify: make the datapath match the snapshot. Idempotent.
  virtual ApplyResult ApplySession(const model::SessionSnapshot&) = 0;
  virtual void RemoveSession(uint64_t seid) = 0;

  // Usage reporting (only when Capabilities::urr).
  virtual bool ReadUsage(
      uint64_t seid, uint32_t urr_id, UsageCounters&) const = 0;
  virtual void SetUsageLimit(
      uint64_t seid, uint32_t urr_id, const UsageLimit&) = 0;
};

}  // namespace upf::dp
```

Design decisions:

- **One `ApplySession` instead of Create/Modify.** The flavour reconciles its
  state against the full snapshot. A feature then cannot work on
  establishment but be forgotten on modification (the framed-routing bug),
  and re-applying is safe.
- **No exceptions across the API.** Failures come back as `ApplyResult`;
  control builds the PFCP response (cause, Failed Rule ID) in one place.
- **Capabilities.** Control rejects IEs the active flavour does not support
  with the correct PFCP cause, instead of each flavour ignoring or failing in
  its own way.
- **Threading contract.** Control calls `ApplySession` / `RemoveSession` from
  the N4 context, serialised per session. Each flavour protects its own
  fast-path state. Upcalls may come from any thread; control must not block in
  them.
- **Usage reporting: the datapath counts, control decides.** A flavour only
  counts bytes and packets per (SEID, URR ID), compares the UL / DL / total
  volumes with the watermarks control set, and drops the URR's traffic when
  told to block. Everything TS 29.244 defines — reporting triggers, measurement windows, UR-SEQN,
  periodic / time / quota timers, Query URR, the report in the Session
  Modification and Deletion Responses, the PFCP encoding — lives once in
  `control/usage`. Time-based triggers run on control timers, so they fire
  even when no packet arrives. A flavour that reported complete Usage Reports
  itself would have to re-implement all of this, which is why an earlier
  `OnUsageReport(model::UsageReport)` upcall was dropped from this contract.
- **Configuration.** Each flavour receives its own typed config section
  (`SimpleSwitchConfig`, `EbpfConfig`, `DpdkConfig`) through its factory, not
  through the global `upf_cfg`.

This replaces `IUpfDatapath`, `IDatapathBackend` and `ISessionRegistry`:

| Today | Target |
|---|---|
| `IUpfDatapath` (raw N4 requests per flavour) | PFCP handling in `control/session`; flavours get `ApplySession` |
| `IDatapathBackend` (`pfcp_session`) | `IDatapath::ApplySession(SessionSnapshot)` |
| `ISessionRegistry::AllocateN3Fteid` | `control/session` (F-TEID allocation is control's job) |
| `ISessionRegistry::Register/Unregister*Pdr` | private lookup tables inside each flavour |

## 7. Composition root

`app/` is the only place that names concrete flavours:

```cpp
std::unique_ptr<upf::dp::IDatapath> MakeDatapath(const UpfConfig& cfg) {
  switch (cfg.datapath.flavour) {
    case DatapathFlavour::kSimpleSwitch: return MakeSimpleSwitch(cfg.simple_switch);
#if WITH_EBPF
    case DatapathFlavour::kEbpf:         return MakeEbpf(cfg.ebpf);
#endif
#if WITH_DPDK
    case DatapathFlavour::kDpdk:         return MakeDpdk(cfg.dpdk);
#endif
  }
  throw std::invalid_argument("datapath flavour not built in");
}
```

Configuration replaces the `enable_bpf_datapath` / `enable_dpdk_datapath`
booleans with one value:

```yaml
upf:
  datapath:
    flavour: ebpf          # simple_switch | ebpf | dpdk
```

The old booleans are still read for one release and mapped to `flavour`, with
a deprecation warning.

## 8. Feature placement example — framed routing

| Concern | Location |
|---|---|
| Parse and validate the Framed-Route IE | `control/session` → `model::FramedRoute` |
| Install as kernel route + SNAT | `datapath/simple_switch` (today `LocalRouting`) |
| Install in `m_framed_route_mapping` | `datapath/ebpf/programming` |
| Install in an LPM table | `datapath/dpdk` (`rte_lpm`) |

Usage reporting follows the same split:

| Concern | Location |
|---|---|
| Parse URR IEs | `control/session` → `model::Urr` |
| Triggers, windows, UR-SEQN, timers, Query URR | `control/usage` (`UsageReportingService`) |
| Encode the Usage Report IE, send on N4 | `control/usage` → `control/n4` |
| Count per (SEID, URR ID), watermark event, quota block | each flavour (`ReadUsage`, `SetUsageLimit`, `OnUsageLimitReached`) |
| eBPF | PERCPU counter map + ring buffer for the watermark event |

Until `IDatapath` exists, the usage part of the contract lives alone in
`datapath/api/Usage.h` as `IUsageDatapath` (with `SetUsageEvents()` standing
in for `Start()`) and `IUsageEvents`; `IDatapath` / `IDatapathEvents` will
derive from them.

Every multi-flavour feature follows the same pattern: neutral parsing in
control/model, one implementation per flavour, advertised in `Capabilities`.
